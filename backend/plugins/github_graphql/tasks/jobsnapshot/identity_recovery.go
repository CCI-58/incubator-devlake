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
func RecoverRunIdentity(ctx context.Context, db dal.Dal, lease Lease, id Identity, endpoint string, client *http.Client, timeout time.Duration, limit int) (Identity, bool, error) {
	parts := strings.Split(id.Repository, "/")
	if id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || id.Run <= 0 || len(parts) != 2 || !safeName(parts[0]) || !safeName(parts[1]) {
		return id, false, fmt.Errorf("invalid legacy GitHub run identity")
	}
	// Attempt zero means unknown only in the scheduling table. Publication and
	// snapshot tables continue to require the full positive identity.
	id.Attempt = 0
	if err := queueProbe(ctx, db, lease, id, time.Unix(0, 0).UTC()); err != nil {
		return id, false, err
	}
	started := false
	fetch, err := NewBudgetedFetch(endpoint, client, timeout, func(ctx context.Context) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return reserveProbe(db, lease.Connection, lease.Request, limit, &id, &started)
	})
	if err != nil {
		return id, false, err
	}
	status, body, err := fetch(ctx, fmt.Sprintf("repositories/%d/actions/runs/%d", id.RepositoryID, id.Run), nil)
	if err != nil {
		if err == ErrProbeBudget {
			return id, false, nil
		}
		return id, false, err
	}
	if status == http.StatusNotFound || status == http.StatusForbidden {
		return id, false, nil
	}
	if status != http.StatusOK {
		return id, false, fmt.Errorf("GitHub run identity lookup failed")
	}
	var parent listedRun
	if json.Unmarshal(body, &parent) != nil || parent.ID != id.Run || parent.Repository.ID != id.RepositoryID || parent.CreatedAt.IsZero() || !ValidRunStatus(parent.Status) {
		return id, false, fmt.Errorf("GitHub run identity response mismatch")
	}
	id.Repository = parent.Repository.FullName
	id.Attempt, id.Suite, id.SuiteNode = parent.Attempt, parent.Suite, parent.SuiteNode
	if !id.valid() {
		return id, false, nil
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
