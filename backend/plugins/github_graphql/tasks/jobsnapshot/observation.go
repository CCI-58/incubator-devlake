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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
)

// TaskObservation retains the plugin's existing table and public Go name.
type TaskObservation = githubfamilies.Observation
type taskObservationPayload = githubfamilies.ObservationPayload

// FreezeTaskObservation is called only after all selected run families have
// been processed. A resume can read the identical outcome, never overwrite it.
// PlannedSubtasks describes the plan, NOT successful stages; only the runner's
// immutable subtask journal can establish which stages actually succeeded.
func FreezeTaskObservation(ctx plugin.SubTaskContext, db dal.Dal, lease Lease, unconfirmed int64) errors.Error {
	execution, ok := collectionjournal.CurrentExecution(ctx)
	if !ok || execution.Task != lease.Task || execution.Pipeline != lease.Pipeline || execution.Plugin != "github_graphql" || unconfirmed < 0 {
		return errors.BadInput.New("invalid GitHub family observation identity")
	}
	return freezeTaskObservation(ctx.GetContext(), db, lease, execution, unconfirmed)
}

func freezeTaskObservation(ctx context.Context, db dal.Dal, lease Lease, execution collectionjournal.Execution, unconfirmed int64) errors.Error {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	var work RunWorkset
	if err := tx.First(&work, worksetWhere(lease)); err != nil {
		return err
	}
	if !work.Sealed || work.Task != lease.Task || work.Request != lease.Request || len(work.Digest) != 64 || unconfirmed < work.UnknownDateCount {
		return errors.Default.New("GitHub family workset is not complete enough to observe")
	}
	var task core.Task
	if err := tx.First(&task, dal.Where("id=?", lease.Task)); err != nil {
		return err
	}
	if err := validateFamilyTask(task); err != nil {
		return err
	}
	selected, err := tx.Count(dal.From(&RunWorkItem{}), worksetWhere(lease), dal.Where("selected=?", true))
	if err != nil {
		return err
	}
	if work.Count > selected || unconfirmed > selected+work.UnknownDateCount {
		return errors.Default.New("GitHub family outcome count changed")
	}
	payload := taskObservationPayload{Version: 1, Instance: lease.Instance, Request: lease.Request,
		Pipeline: lease.Pipeline, Task: lease.Task, Connection: lease.Connection, RepositoryID: lease.RepositoryID,
		OptionsHash: lease.OptionsHash, Generation: lease.Generation, FullSync: execution.FullSync, RequestedSince: execution.RequestedSince,
		From: work.From, Until: work.Until, ListingDigest: work.Digest, Listed: work.Count, Selected: selected,
		UnknownDateCount: work.UnknownDateCount, Unconfirmed: unconfirmed, PlannedSubtasks: task.Subtasks}
	options, _ := json.Marshal(task.Options)
	var configured struct {
		Recovery int `json:"cciJobRecoveryVersion"`
	}
	if err := json.Unmarshal(options, &configured); err != nil {
		return errors.Convert(err)
	}
	if configured.Recovery == 1 {
		summary, err := freezeRecoverySummary(tx, lease, unconfirmed)
		if err != nil {
			return err
		}
		if err := freezeDependencies(tx, lease, summary); err != nil {
			return err
		}
		payload.Recovery = summary
	}
	raw, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		return errors.Convert(marshalErr)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	var prior TaskObservation
	err = tx.First(&prior, dal.Where("task=?", lease.Task), dal.Lock(true, false))
	if err == nil {
		if prior.Instance != lease.Instance || prior.Request != lease.Request || prior.Pipeline != lease.Pipeline || prior.Connection != lease.Connection || prior.RepositoryID != lease.RepositoryID || prior.Generation != lease.Generation || prior.Hash != hash || prior.Payload != string(raw) {
			return errors.Default.New("GitHub family observation is immutable")
		}
		return nil
	}
	if !tx.IsErrorNotFound(err) {
		return err
	}
	row := TaskObservation{Task: lease.Task, Instance: lease.Instance, Request: lease.Request, Pipeline: lease.Pipeline,
		Connection: lease.Connection, RepositoryID: lease.RepositoryID, Generation: lease.Generation,
		Payload: string(raw), Hash: hash, RecordedAt: time.Now().UTC()}
	if err := tx.Create(&row); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.Convert(ctx.Err())
	}
	return tx.Commit()
}

func freezeRecoverySummary(tx dal.Transaction, lease Lease, unconfirmed int64) (*githubfamilies.RecoverySummary, errors.Error) {
	result := &githubfamilies.RecoverySummary{Version: 1, Reasons: map[string]int64{}}
	var requests []RecoveryRequest
	if err := tx.All(&requests, dal.Where("connection=? AND root=?", lease.Connection, lease.Request), dal.Orderby("ordinal ASC")); err != nil {
		return nil, err
	}
	for _, request := range requests {
		if request.Ordinal < 0 || request.Ordinal > 3 || request.Instance != lease.Instance || request.Pipeline != lease.Pipeline {
			return nil, errors.Default.New("recovery lineage changed")
		}
		if request.Ordinal > result.AdditionalRequests {
			result.AdditionalRequests = request.Ordinal
		}
		deadline := request.Deadline
		result.Deadline = &deadline
		var usage ReprobeRequestUsage
		err := tx.First(&usage, dal.Where("connection=? AND request=?", lease.Connection, request.Request))
		if tx.IsErrorNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if usage.Used < 0 || usage.Used > 100 {
			return nil, errors.Default.New("recovery request exceeded its limit")
		}
		result.ReservedRequests += int64(usage.Used)
	}
	cursor, err := tx.RawCursor(`SELECT CASE WHEN d.outcome IS NULL OR d.outcome='COMPLETE' THEN 'UNKNOWN' ELSE d.outcome END AS reason,COUNT(*)
 FROM _tool_github_run_work_items w
 LEFT JOIN _tool_github_family_diagnostics d ON d.task=? AND d.run=w.run_id AND d.connection=w.connection AND d.repository_id=w.repository_id
 WHERE w.connection=? AND w.repository_id=? AND w.selected=true
 AND NOT EXISTS (SELECT 1 FROM _tool_github_family_progress p
 JOIN _tool_github_job_snapshots s ON s.connection=p.connection AND s.repository_id=p.repository_id AND s.run=p.run AND s.attempt=p.attempt
 WHERE p.task=? AND p.connection=w.connection AND p.repository_id=w.repository_id AND p.run=w.run_id
 AND s.state='COMPLETE' AND s.complete_task=p.task AND s.complete_pipeline=? AND s.generation=p.generation
 AND NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots n WHERE n.connection=s.connection AND n.repository_id=s.repository_id AND n.run=s.run AND n.attempt>s.attempt))
 GROUP BY reason`, lease.Task, lease.Connection, lease.RepositoryID, lease.Task, lease.Pipeline)
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	var total int64
	for cursor.Next() {
		var reason string
		var count int64
		if err := cursor.Scan(&reason, &count); err != nil {
			return nil, errors.Convert(err)
		}
		if reason != "UNKNOWN" && !validDiagnosticOutcome(reason) {
			return nil, errors.Default.New("unknown recovery outcome")
		}
		result.Reasons[reason] = count
		total += count
	}
	if err := cursor.Err(); err != nil {
		return nil, errors.Convert(err)
	}
	if total != unconfirmed {
		return nil, errors.Default.New("recovery outcome count changed")
	}
	return result, nil
}
