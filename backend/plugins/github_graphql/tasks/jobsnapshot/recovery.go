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
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/google/uuid"
	"time"
)

// RecoveryRequest is a bounded child of a real CCI receipt, not another
// collection or another independent observation. The original task owns all
// writes, cancellation, fixed listing and eventual downstream calculation.
type RecoveryRequest struct {
	Connection uint64 `gorm:"primaryKey;autoIncrement:false"`
	Root       string `gorm:"primaryKey;type:varchar(36)"`
	Ordinal    int    `gorm:"primaryKey;autoIncrement:false"`
	Request    string `gorm:"type:varchar(36);uniqueIndex"`
	Instance   string `gorm:"type:varchar(36)"`
	Pipeline   uint64
	Deadline   time.Time
}

func (RecoveryRequest) TableName() string { return "_tool_github_recovery_requests" }

// ReserveRecoveryProbe preserves 100 requests per durable request and 5% per
// connection/hour. At most three deterministic child identities can be used;
// restart, multiple repositories and concurrent callers cannot reset that cap.
// The caller must stop rather than spin on a deferral and never extend 24 hours.
func ReserveRecoveryProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity, hourlyLimit int, started *bool, reason *string) (bool, errors.Error) {
	if started == nil || reason == nil || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || id.Run <= 0 {
		return false, errors.BadInput.New("invalid recovery target")
	}
	for ordinal := 0; ordinal <= 3; ordinal++ {
		request, err := bindRecoveryRequest(ctx, db, lease, ordinal)
		if err != nil {
			return false, err
		}
		if request == "" {
			*reason = "RECOVERY_EXPIRED"
			return false, nil
		}
		allowed, err := reserveProbeForObservation(db, lease.Connection, request, lease.Request, hourlyLimit, &id, started, reason, true)
		if err != nil || allowed || *reason != "REQUEST_BUDGET" {
			return allowed, err
		}
		// Crossing the original request cap must give other queued families a
		// turn, even when one large family has additional REST pages to fetch.
		*started = false
	}
	*reason = "RECOVERY_EXHAUSTED"
	return false, nil
}

func bindRecoveryRequest(ctx context.Context, db dal.Dal, lease Lease, ordinal int) (string, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if ordinal < 0 || ordinal > 3 {
		return "", errors.BadInput.New("invalid recovery ordinal")
	}
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return "", err
	}
	var pipeline core.Pipeline
	if err := tx.First(&pipeline, dal.Where("id=?", lease.Pipeline)); err != nil {
		return "", err
	}
	deadline := pipeline.CreatedAt.UTC().Add(24 * time.Hour)
	// Read the same database clock used by budget windows.
	clockSQL := "SELECT UTC_TIMESTAMP(6)"
	if tx.Dialect() == "postgres" {
		clockSQL = "SELECT clock_timestamp()"
	}
	cursor, err := tx.RawCursor(clockSQL)
	if err != nil {
		return "", err
	}
	defer cursor.Close()
	var now time.Time
	if !cursor.Next() {
		return "", errors.Default.New("recovery clock unavailable")
	}
	if err := cursor.Scan(&now); err != nil {
		return "", errors.Convert(err)
	}
	if err := cursor.Close(); err != nil {
		return "", errors.Convert(err)
	}
	if !now.Before(deadline) {
		return "", nil
	}
	request := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("cci-github-recovery/%s/%s/%d/%d", lease.Instance, lease.Request, lease.Connection, ordinal))).String()
	if ordinal == 0 {
		request = lease.Request
	}
	row := RecoveryRequest{Connection: lease.Connection, Root: lease.Request, Ordinal: ordinal, Request: request, Instance: lease.Instance, Pipeline: lease.Pipeline, Deadline: deadline}
	if err := tx.CreateIfNotExist(&row); err != nil {
		return "", err
	}
	var prior RecoveryRequest
	if err := tx.First(&prior, dal.Where("connection=? AND root=? AND ordinal=?", lease.Connection, lease.Request, ordinal)); err != nil {
		return "", err
	}
	if prior.Request != request || prior.Instance != lease.Instance || prior.Pipeline != lease.Pipeline || !prior.Deadline.Equal(deadline) {
		return "", errors.Default.New("recovery identity changed")
	}
	if ctx.Err() != nil {
		return "", errors.Convert(ctx.Err())
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return request, nil
}
