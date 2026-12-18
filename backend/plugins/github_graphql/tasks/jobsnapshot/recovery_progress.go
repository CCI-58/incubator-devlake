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

// FamilyProgress is task-owned progress, not permission to publish metrics.
// Only a fenced atomic family publication can mark a row complete.
type FamilyProgress struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Connection   uint64
	RepositoryID int64
	Attempt      int
	Generation   uint64
}

func (FamilyProgress) TableName() string { return "_tool_github_family_progress" }

func CompleteFamilyProgress(tx dal.Transaction, lease Lease, id Identity) errors.Error {
	row := FamilyProgress{Task: lease.Task, Run: id.Run, Connection: lease.Connection, RepositoryID: lease.RepositoryID, Attempt: id.Attempt, Generation: lease.Generation + 1}
	if err := tx.CreateIfNotExist(&row); err != nil {
		return err
	}
	return tx.UpdateAllColumn(&row, dal.Select("*"))
}

// PendingFamilyCount counts the sealed union, not a process-local accumulator.
// A proof also requires the corresponding exact-attempt snapshot to remain
// complete in this task; neither a stale progress row nor a retained old family
// can turn an unconfirmed run into success after a restart.
func PendingFamilyCount(ctx context.Context, db dal.Dal, lease Lease) (int64, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return 0, err
	}
	var work RunWorkset
	if err := tx.First(&work, worksetWhere(lease)); err != nil {
		return 0, err
	}
	if !work.Sealed || work.Task != lease.Task || work.Request != lease.Request {
		return 0, errors.Default.New("recovery workset changed")
	}
	return tx.Count(dal.From("_tool_github_run_work_items w"),
		dal.Where("w.connection=? AND w.repository_id=? AND w.selected=true", lease.Connection, lease.RepositoryID),
		dal.Where(`NOT EXISTS (SELECT 1 FROM _tool_github_family_progress p
   JOIN _tool_github_job_snapshots s ON s.connection=p.connection AND s.repository_id=p.repository_id AND s.run=p.run AND s.attempt=p.attempt
   WHERE p.task=? AND p.connection=w.connection AND p.repository_id=w.repository_id AND p.run=w.run_id
   AND s.state='COMPLETE' AND s.complete_task=p.task AND s.complete_pipeline=? AND s.generation=p.generation
   AND NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots n WHERE n.connection=s.connection AND n.repository_id=s.repository_id AND n.run=s.run AND n.attempt>s.attempt))`, lease.Task, lease.Pipeline))
}

func FamilyWasCompleted(ctx context.Context, db dal.Dal, lease Lease, run int64) (bool, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return false, err
	}
	count, err := tx.Count(dal.From("_tool_github_family_progress p"),
		dal.Join("JOIN _tool_github_job_snapshots s ON s.connection=p.connection AND s.repository_id=p.repository_id AND s.run=p.run AND s.attempt=p.attempt"),
		dal.Where("p.task=? AND p.connection=? AND p.repository_id=? AND p.run=? AND s.state='COMPLETE' AND s.complete_task=p.task AND s.complete_pipeline=? AND s.generation=p.generation", lease.Task, lease.Connection, lease.RepositoryID, run, lease.Pipeline),
		dal.Where("NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots n WHERE n.connection=s.connection AND n.repository_id=s.repository_id AND n.run=s.run AND n.attempt>s.attempt)"))
	return count == 1, err
}

// Retry only targets deferred by scheduling/quota. A known unavailable family
// is not re-confirmed repeatedly within the same observation request.
// Two reservation turns go to listed families, one to unknown identities and
// one to older known gaps. Lane selection never certifies metric coverage.
const recoveryLane = "CASE WHEN w.listed=true THEN 0 WHEN p.attempt=0 THEN 1 ELSE 2 END"

func recoveryTargetClauses(connection uint64, repo int64, request string, now time.Time) []dal.Clause {
	return []dal.Clause{
		dal.From("_tool_github_reprobe_targets p"), dal.Select("p.*"),
		dal.Join("JOIN _tool_github_run_work_items w ON w.connection=p.connection AND w.repository_id=p.repository_id AND w.run_id=p.run AND w.selected=true"),
		dal.Join("JOIN _tool_github_run_worksets ws ON ws.connection=w.connection AND ws.repository_id=w.repository_id AND ws.request=?", request),
		dal.Join("LEFT JOIN _tool_github_family_diagnostics d ON d.task=ws.task AND d.run=w.run_id"),
		dal.Where("d.task IS NULL OR d.outcome IN ?", []string{"REQUEST_BUDGET", "CONNECTION_BUDGET", "SCOPE_BUDGET", "QUEUE_WAIT", "BACKOFF"}),
		dal.Where("p.connection=? AND p.repository_id=? AND p.next_probe<=? AND (p.missing_last_request IS NULL OR p.missing_last_request<>?)", connection, repo, now, request),
		dal.Where(`NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots s WHERE s.connection=p.connection AND s.repository_id=p.repository_id AND s.run=p.run AND s.state='SOURCE_UNAVAILABLE' AND s.last_request=?)`, request),
	}
}

func RecoveryCandidates(ctx context.Context, db dal.Dal, lease Lease) ([]RunWorkItem, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return nil, err
	}
	var rows []RunWorkItem
	// Take the oldest member of each lane. A fixed first page of all historical
	// gaps could otherwise hide the eligible head of a different lane forever.
	for lane := 0; lane < 3; lane++ {
		var target ProbeTarget
		clauses := recoveryTargetClauses(lease.Connection, lease.RepositoryID, lease.Request, time.Now().UTC())
		clauses = append(clauses, dal.Where(recoveryLane+"=?", lane), dal.Orderby("p.priority_at ASC,p.run ASC"))
		err := tx.First(&target, clauses...)
		if tx.IsErrorNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var row RunWorkItem
		if err := tx.First(&row, worksetWhere(lease), dal.Where("run_id=? AND selected=true", target.Run)); err != nil {
			return nil, err
		}
		var diagnostic FamilyDiagnostic
		err = tx.First(&diagnostic, dal.Where("task=? AND run=?", lease.Task, target.Run))
		if tx.IsErrorNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		switch diagnostic.Outcome {
		case "REQUEST_BUDGET", "CONNECTION_BUDGET", "SCOPE_BUDGET", "QUEUE_WAIT", "BACKOFF":
			rows = append(rows, row)
		}
	}
	return rows, nil
}
