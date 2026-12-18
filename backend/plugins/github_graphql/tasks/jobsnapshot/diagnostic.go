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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"time"
)

// FamilyDiagnostic records the latest fallback outcome per task/run. It is
// diagnostic only: neither a publication proof nor a reason to discard history.
// Missing rows from older writers mean UNKNOWN, never successful collection.
type FamilyDiagnostic struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36);index"`
	Pipeline     uint64
	Connection   uint64
	RepositoryID int64
	Generation   uint64
	Attempt      int
	Trigger      string `gorm:"type:varchar(40)"`
	Outcome      string `gorm:"type:varchar(40)"`
	HTTPStatus   int
	ObservedAt   time.Time
	NextProbe    *time.Time
}

func (FamilyDiagnostic) TableName() string { return "_tool_github_family_diagnostics" }

// SaveFamilyDiagnostic is fenced exactly like publication. Only fixed reason
// codes and HTTP status are persisted, never response bodies or credentials.
// A terminal task/cancelled receipt cannot rewrite its diagnostic history.
func SaveFamilyDiagnostic(ctx context.Context, db dal.Dal, lease Lease, id Identity, trigger, outcome string, status int) errors.Error {
	if ctx == nil || db == nil || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || id.Run <= 0 || id.Attempt < 0 || !validDiagnosticTrigger(trigger) || !validDiagnosticOutcome(outcome) || (status != 0 && (status < 100 || status > 599)) {
		return errors.BadInput.New("invalid GitHub family diagnostic")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	row := FamilyDiagnostic{Task: lease.Task, Run: id.Run, Instance: lease.Instance, Request: lease.Request, Pipeline: lease.Pipeline, Connection: lease.Connection, RepositoryID: lease.RepositoryID, Generation: lease.Generation, Attempt: id.Attempt, Trigger: trigger, Outcome: outcome, HTTPStatus: status, ObservedAt: time.Now().UTC()}
	if outcome == "COMPLETE" {
		row.HTTPStatus = 0
	} else {
		var target ProbeTarget
		if err := tx.First(&target, probeWhere(id)); err == nil {
			row.NextProbe = &target.NextProbe
		} else if !tx.IsErrorNotFound(err) {
			return err
		}
	}
	// CreateOrUpdate can omit zero fields. Clear HTTP/next-probe from previous
	// outcomes explicitly (e.g. a resumed family completes after an earlier 404).
	if err := tx.CreateIfNotExist(&row); err != nil {
		return err
	}
	if err := tx.UpdateAllColumn(&row, dal.Select("*")); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.Convert(ctx.Err())
	}
	return tx.Commit()
}

func validDiagnosticTrigger(value string) bool {
	switch value {
	case "PARENT_UPDATED", "GRAPHQL_TARGET_UNAVAILABLE", "NOT_LISTED", "IDENTITY_UNKNOWN", "SUITE_PENDING":
		return true
	}
	return false
}
func validDiagnosticOutcome(value string) bool {
	switch value {
	case "RECOVERY_EXPIRED", "RECOVERY_EXHAUSTED", "COMPLETE", "SOURCE_UNAVAILABLE", "BACKOFF", "REQUEST_BUDGET", "QUOTA_UNCONFIRMED", "CONNECTION_BUDGET", "SCOPE_BUDGET", "QUEUE_WAIT", "REST_ERROR", "IDENTITY_PENDING", "SUITE_PENDING":
		return true
	}
	return false
}

// CompleteFamilyDiagnostic runs in the atomic publication transaction. A crash
// after publication cannot leave a previous deferred outcome as the latest one.
// Healthy families with no fallback history do not create diagnostic rows.
func CompleteFamilyDiagnostic(tx dal.Transaction, lease Lease, id Identity) errors.Error {
	return tx.UpdateColumns(&FamilyDiagnostic{}, []dal.DalSet{
		{ColumnName: "outcome", Value: "COMPLETE"},
		{ColumnName: "attempt", Value: id.Attempt},
		{ColumnName: "generation", Value: lease.Generation + 1},
		{ColumnName: "http_status", Value: 0},
		{ColumnName: "next_probe", Value: nil},
		{ColumnName: "observed_at", Value: time.Now().UTC()},
	}, dal.Where("task=? AND run=?", lease.Task, id.Run))
}
