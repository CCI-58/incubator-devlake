/*
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements.  See the NOTICE file distributed with
this work for additional information regarding copyright ownership.
The ASF licenses this file to You under the Apache License, Version 2.0
(the "License"); you may not use this file except in compliance with
the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package jobsnapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"net/http"
	"strings"
	"time"
)

// RecoverRunIdentity reads metadata for an existing ID, never inventing an
// attempt or turning a 404 into a complete empty family. It shares the durable
// queue and HTTP quota with Jobs probes. Its body is a candidate, not publication.
func RecoverRunIdentity(ctx context.Context, db dal.Dal, lease Lease, id Identity, endpoint string, client *http.Client, timeout time.Duration, limit int, recovery ...bool) (Identity, bool, error) {
	parts := strings.Split(id.Repository, "/")
	if id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || id.Run <= 0 || len(parts) != 2 || !safeName(parts[0]) || !safeName(parts[1]) {
		return id, false, fmt.Errorf("invalid legacy GitHub run identity")
	}
	// Attempt zero means unknown only in the scheduling table. Publication and
	// snapshot tables continue to require the full positive identity.
	id.Attempt = 0
	due, prepareErr := prepareIdentityProbe(ctx, db, lease, id, time.Now().UTC())
	if prepareErr != nil {
		return id, false, prepareErr
	}
	record := func(outcome string, status int) error {
		return SaveFamilyDiagnostic(ctx, db, lease, id, "IDENTITY_UNKNOWN", outcome, status)
	}
	if !due {
		return id, false, record("BACKOFF", 0)
	}
	var reason string
	started := false
	var recoveryCursor RecoveryProbeCursor
	fetch, err := NewBudgetedFetch(endpoint, client, timeout, func(ctx context.Context) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if len(recovery) == 1 && recovery[0] {
			return ReserveRecoveryProbe(ctx, db, lease, id, limit, &recoveryCursor, &reason)
		}
		return reserveProbeReason(db, lease.Connection, lease.Request, limit, &id, &started, &reason)
	})
	if err != nil {
		return id, false, err
	}
	status, body, err := fetch(ctx, fmt.Sprintf("repositories/%d/actions/runs/%d", id.RepositoryID, id.Run), nil)
	if err != nil {
		if err == ErrProbeBudget {
			return id, false, record(reason, 0)
		}
		if saveErr := record("REST_ERROR", status); saveErr != nil {
			return id, false, saveErr
		}
		return id, false, err
	}
	if status == http.StatusNotFound || status == http.StatusForbidden {
		if err := deferIdentityProbe(ctx, db, lease, id, time.Now().UTC()); err != nil {
			return id, false, err
		}
		return id, false, record("IDENTITY_PENDING", status)
	}
	if status != http.StatusOK {
		if err := record("REST_ERROR", status); err != nil {
			return id, false, err
		}
		return id, false, fmt.Errorf("GitHub run identity lookup failed")
	}
	var parent listedRun
	if json.Unmarshal(body, &parent) != nil || parent.ID != id.Run || parent.Repository.ID != id.RepositoryID || parent.CreatedAt.IsZero() || !ValidRunStatus(parent.Status) {
		return id, false, fmt.Errorf("GitHub run identity response mismatch")
	}
	id.Repository = parent.Repository.FullName
	id.Attempt, id.Suite, id.SuiteNode = parent.Attempt, parent.Suite, parent.SuiteNode
	if !id.valid() {
		// A partial or malformed parent is still an unknown identity. Keep the
		// same attempt-zero sentinel used by scheduling and diagnostics.
		id.Attempt = 0
		if err := deferIdentityProbe(ctx, db, lease, id, time.Now().UTC()); err != nil {
			return id, false, err
		}
		return id, false, record("IDENTITY_PENDING", status)
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return id, false, err
	}
	// Keep only metadata until ResolveREST validates this exact attempt and all
	// Jobs, including its before/after parent check, and publishes atomically.
	if err := tx.UpdateColumns(&RunWorkItem{}, []dal.DalSet{{ColumnName: "run_body", Value: body}, {ColumnName: "candidate_created_at", Value: parent.CreatedAt}}, worksetWhere(lease), dal.Where("run_id=? AND selected=true", id.Run)); err != nil {
		return id, false, err
	}
	if err := tx.Commit(); err != nil {
		return id, false, err
	}
	return id, true, nil
}

// Preserve due time across collections. A request cannot repeatedly confirm its
// own missing target, even when the UI has made it eligible again.
func prepareIdentityProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity, now time.Time) (bool, error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return false, err
	}
	seed := ProbeTarget{Connection: id.Connection, RepositoryID: id.RepositoryID, Run: id.Run, Repository: id.Repository, PriorityAt: now, NextProbe: time.Unix(0, 0).UTC()}
	if err := tx.CreateIfNotExist(&seed); err != nil {
		return false, err
	}
	var row ProbeTarget
	if err := tx.First(&row, probeWhere(id), dal.Lock(true, false)); err != nil {
		return false, err
	}
	if row.Missing.Principal != lease.Principal {
		row.Missing = GapSchedule{Principal: lease.Principal}
		row.NextProbe = time.Unix(0, 0).UTC()
	}
	row.Attempt = 0
	row.Repository = id.Repository
	if err := tx.UpdateAllColumn(&row, dal.Select("*")); err != nil {
		return false, err
	}
	due := !now.Before(row.NextProbe) && row.Missing.LastRequest != lease.Request
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return due, nil
}

func deferIdentityProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity, at time.Time) error {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	var row ProbeTarget
	if err := tx.First(&row, probeWhere(id), dal.Lock(true, false)); err != nil {
		return err
	}
	next, err := row.Missing.ObserveUnavailable(lease.Principal, lease.Request, at)
	if err != nil {
		return err
	}
	row.Missing = next
	row.NextProbe = *next.NextProbe
	if err := tx.UpdateAllColumn(&row, dal.Select("*")); err != nil {
		return err
	}
	return tx.Commit()
}
