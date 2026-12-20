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
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
)

// RunWorkset is the current enumeration for a scope, not an immutable collection
// proof. Only its current owner may stage/seal it. Next owners reuse the work
// storage; successful metric proofs must live separately from this mutable row.
type RunWorkset struct {
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID     int64  `gorm:"primaryKey;autoIncrement:false"`
	Task             uint64
	Request          string `gorm:"type:varchar(36)"`
	From             time.Time
	Until            time.Time
	Sealed           bool
	Count            int64
	UnknownDateCount int64  // retained legacy runs with no provable period; never assume coverage
	Digest           string `gorm:"type:varchar(64)"`
}

func (RunWorkset) TableName() string { return "_tool_github_run_worksets" }

// RunWorkItem retains pre-existing runs, unfinished candidates and newly listed
// runs. After a complete enumeration, only listed runs are selected for this
// collection. Missing history is retained for diagnostics and dependency proofs,
// never certified as deleted or complete. RunBody may then be an older candidate.
// This stores at most one candidate body per run, not a payload per collection.
// Normal run/Jobs/domain data stays in place until fenced atomic publication.
type RunWorkItem struct {
	Connection         uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID       int64  `gorm:"primaryKey;autoIncrement:false"`
	RunID              int64  `gorm:"primaryKey;autoIncrement:false"`
	Listed             bool
	Selected           bool
	CandidateCreatedAt *time.Time
	RunBody            []byte `gorm:"type:longblob"`
}

func (RunWorkItem) TableName() string { return "_tool_github_run_work_items" }

// CollectRunWorkset freezes the known ID union BEFORE the first upstream read.
// A failed listing never seals the workset and never changes published data.
// Retrying an interrupted enumeration retains all observed IDs/bodies, but
// requires the complete fixed range again; partial listing is not coverage.
func CollectRunWorkset(ctx context.Context, db dal.Dal, lease Lease, from, until time.Time, fetch Fetch) (RunWorkset, error) {
	if db == nil || ctx == nil || fetch == nil || from.IsZero() || !from.Before(until) || from.Nanosecond() != 0 || until.Nanosecond() != 0 {
		return RunWorkset{}, errors.BadInput.New("invalid GitHub workset interval")
	}
	work, err := beginRunWorkset(ctx, db, lease, from.UTC(), until.UTC())
	if err != nil {
		return RunWorkset{}, err
	}
	if work.Sealed {
		return work, nil
	}
	listing, listErr := ListRunCandidates(ctx, lease.RepositoryID, from, until, fetch, func(rows []json.RawMessage) error {
		return stageRunWorkset(ctx, db, lease, rows)
	})
	if listErr != nil {
		return RunWorkset{}, listErr
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return RunWorkset{}, err
	}
	if err := tx.First(&work, worksetWhere(lease), dal.Lock(true, false)); err != nil {
		return RunWorkset{}, err
	}
	if work.Task != lease.Task || work.Request != lease.Request || work.Sealed || !work.From.Equal(listing.From) || !work.Until.Equal(listing.Until) {
		return RunWorkset{}, errors.Default.New("GitHub workset changed while listing")
	}
	count, err := tx.Count(dal.From(&RunWorkItem{}), worksetWhere(lease), dal.Where("listed=?", true))
	if err != nil {
		return RunWorkset{}, err
	}
	if count != listing.Count {
		return RunWorkset{}, errors.Default.New("GitHub staged listing count changed")
	}
	// A normal collection refreshes the source's current inventory. Historical
	// rows absent from a complete listing must not consume the bounded fallback
	// allowance forever. Keep their data and evidence; freezeDependencies still
	// includes them as unconfirmed, so absence never certifies historical coverage.
	// Do this only after successful enumeration; a partial/failed list cannot
	// withdraw work or make a previous gap disappear.
	if err := tx.UpdateColumns(&RunWorkItem{}, []dal.DalSet{{ColumnName: "selected", Value: false}}, worksetWhere(lease), dal.Where("listed=?", false)); err != nil {
		return RunWorkset{}, err
	}
	// Remove only scheduling rows for targets outside this collection. Retained
	// snapshots and REST checkpoints are not deleted and can be used on reappearance.
	if tx.HasTable(&ProbeTarget{}) {
		if err := tx.Delete(&ProbeTarget{}, worksetWhere(lease), dal.Where(`NOT EXISTS (SELECT 1 FROM _tool_github_run_work_items w WHERE w.connection=_tool_github_reprobe_targets.connection AND w.repository_id=_tool_github_reprobe_targets.repository_id AND w.run_id=_tool_github_reprobe_targets.run AND w.selected=true)`)); err != nil {
			return RunWorkset{}, err
		}
	}
	unknown, err := countUndatedRuns(tx, lease)
	if err != nil {
		return RunWorkset{}, err
	}
	work.UnknownDateCount = unknown
	work.Sealed, work.Count, work.Digest = true, listing.Count, listing.Digest
	if err := tx.UpdateAllColumn(&work, dal.Select("*")); err != nil {
		return RunWorkset{}, err
	}
	if ctx.Err() != nil {
		return RunWorkset{}, ctx.Err()
	}
	if err := tx.Commit(); err != nil {
		return RunWorkset{}, err
	}
	return work, nil
}

func worksetWhere(lease Lease) dal.Clause {
	return dal.Where("connection=? AND repository_id=?", lease.Connection, lease.RepositoryID)
}

func beginRunWorkset(ctx context.Context, db dal.Dal, lease Lease, from, until time.Time) (RunWorkset, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return RunWorkset{}, err
	}
	var prior RunWorkset
	err := tx.First(&prior, worksetWhere(lease), dal.Lock(true, false))
	if err != nil && !tx.IsErrorNotFound(err) {
		return RunWorkset{}, err
	}
	if err == nil && prior.Task == lease.Task {
		if prior.Request != lease.Request || !prior.From.Equal(from) || !prior.Until.Equal(until) {
			return RunWorkset{}, errors.Default.New("GitHub resumed workset interval changed")
		}
		if prior.Sealed {
			return prior, nil
		}
	}
	work := RunWorkset{Connection: lease.Connection, RepositoryID: lease.RepositoryID, Task: lease.Task, Request: lease.Request, From: from, Until: until}
	if err := tx.CreateOrUpdate(&work); err != nil {
		return RunWorkset{}, err
	}
	// Rebuild membership, not payloads. Out-of-period history remains stored,
	// but is not returned to the collection driver as a missing run.
	if err := tx.UpdateColumns(&RunWorkItem{}, []dal.DalSet{{ColumnName: "listed", Value: false}, {ColumnName: "selected", Value: false}}, worksetWhere(lease)); err != nil {
		return RunWorkset{}, err
	}
	unknown, err := countUndatedRuns(tx, lease)
	if err != nil {
		return RunWorkset{}, err
	}
	work.UnknownDateCount = unknown
	if err := tx.UpdateAllColumn(&work, dal.Select("*")); err != nil {
		return RunWorkset{}, err
	}
	// Unresolved gaps and checkpoints retain their own bounded reprobe policy.
	// Interrupted list candidates survive only in their creation-time range.
	query := `INSERT INTO _tool_github_run_work_items (connection,repository_id,run_id,listed,selected)
 SELECT ?,?,known.run_id,false,true FROM (
 SELECT id AS run_id FROM _tool_github_runs WHERE connection_id=? AND repo_id=? AND (github_created_at IS NULL OR (github_created_at>=? AND github_created_at<?))
 UNION SELECT run AS run_id FROM _tool_github_job_snapshots WHERE connection=? AND repository_id=? AND state=?
 UNION SELECT run AS run_id FROM _tool_github_rest_candidates WHERE connection=? AND repository_id=?
 UNION SELECT run_id FROM _tool_github_run_work_items WHERE connection=? AND repository_id=? AND candidate_created_at>=? AND candidate_created_at<?
 ) AS known WHERE true`
	if tx.Dialect() == "postgres" {
		query += " ON CONFLICT (connection,repository_id,run_id) DO UPDATE SET selected=true"
	} else {
		query += " ON DUPLICATE KEY UPDATE selected=true"
	}
	if err := tx.Exec(query, lease.Connection, lease.RepositoryID, lease.Connection, lease.RepositoryID, from, until,
		lease.Connection, lease.RepositoryID, string(SourceUnavailable), lease.Connection, lease.RepositoryID,
		lease.Connection, lease.RepositoryID, from, until); err != nil {
		return RunWorkset{}, err
	}
	if ctx.Err() != nil {
		return RunWorkset{}, errors.Convert(ctx.Err())
	}
	if err := tx.Commit(); err != nil {
		return RunWorkset{}, err
	}
	return work, nil
}

func stageRunWorkset(ctx context.Context, db dal.Dal, lease Lease, rows []json.RawMessage) errors.Error {
	if len(rows) > 30 {
		return errors.BadInput.New("GitHub workset page exceeds limit")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	var work RunWorkset
	if err := tx.First(&work, worksetWhere(lease), dal.Lock(true, false)); err != nil {
		return err
	}
	if work.Task != lease.Task || work.Request != lease.Request || work.Sealed {
		return errors.Default.New("GitHub workset is not writable")
	}
	size := 0
	for _, body := range rows {
		size += len(body)
		var run listedRun
		if len(body) > 16*1024*1024 || size > 32*1024*1024 || json.Unmarshal(body, &run) != nil || run.ID <= 0 || run.Repository.ID != lease.RepositoryID || run.CreatedAt.Before(work.From) || !run.CreatedAt.Before(work.Until) {
			return errors.BadInput.New("invalid GitHub staged run")
		}
		item := RunWorkItem{Connection: lease.Connection, RepositoryID: lease.RepositoryID, RunID: run.ID, Listed: true, Selected: true, CandidateCreatedAt: &run.CreatedAt, RunBody: body}
		if err := tx.CreateOrUpdate(&item); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return errors.Convert(ctx.Err())
	}
	return tx.Commit()
}

// ReadRunWorkset returns bounded keyset pages only after complete enumeration.
// Only current-period runs, unresolved gaps and candidates are returned.
// Undated IDs are included, but remote identity recovery uses the same durable
// quota and FIFO as other missing targets; it is not an unbounded remote scan. Unlisted selected items reconcile their snapshot or
// tool rows; they cannot be skipped or treated as successful zero-job runs.
func ReadRunWorkset(ctx context.Context, db dal.Dal, lease Lease, after int64, limit int, listed ...bool) ([]RunWorkItem, errors.Error) {
	if len(listed) > 1 || db == nil || after < 0 || limit < 1 || limit > 100 {
		return nil, errors.BadInput.New("invalid GitHub workset page")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return nil, err
	}
	var work RunWorkset
	if err := tx.First(&work, worksetWhere(lease)); err != nil {
		return nil, err
	}
	if work.Task != lease.Task || work.Request != lease.Request || !work.Sealed {
		return nil, errors.Default.New("GitHub run enumeration is incomplete")
	}
	membership := dal.Where("selected=?", true)
	if len(listed) == 1 {
		membership = dal.Where("listed=?", listed[0])
	}
	cursor, err := tx.Cursor(dal.From(&RunWorkItem{}), worksetWhere(lease), membership, dal.Where("run_id>? AND selected=?", after, true), dal.Orderby("run_id ASC"), dal.Limit(limit))
	if err != nil {
		return nil, err
	}
	defer func() { _ = cursor.Close() }()
	var rows []RunWorkItem
	size := 0
	for cursor.Next() {
		if ctx.Err() != nil {
			return nil, errors.Convert(ctx.Err())
		}
		var item RunWorkItem
		if err := tx.Fetch(cursor, &item); err != nil {
			return nil, err
		}
		if len(item.RunBody) > 16*1024*1024 {
			return nil, errors.Default.New("GitHub stored run exceeds limit")
		}
		if size+len(item.RunBody) > 32*1024*1024 {
			break
		}
		size += len(item.RunBody)
		rows = append(rows, item)
	}
	if err := cursor.Err(); err != nil {
		return nil, errors.Convert(err)
	}
	return rows, nil
}

// Fresh listing metadata can resolve an old undated row. Retaining the original
// count after that would make repaired history remain permanently unprovable.
func countUndatedRuns(tx dal.Transaction, lease Lease) (int64, errors.Error) {
	return tx.Count(dal.From("_tool_github_runs"), dal.Where(`connection_id=? AND repo_id=? AND github_created_at IS NULL
 AND EXISTS (SELECT 1 FROM _tool_github_run_work_items w
 WHERE w.connection=? AND w.repository_id=? AND w.run_id=_tool_github_runs.id
 AND w.selected=true AND w.candidate_created_at IS NULL)`, lease.Connection, lease.RepositoryID, lease.Connection, lease.RepositoryID))
}

// RefreshUnknownDates runs after bounded identity recovery and before freezing
// evidence. It changes only the current workset's diagnostic count.
func RefreshUnknownDates(ctx context.Context, db dal.Dal, lease Lease) errors.Error {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	var work RunWorkset
	if err := tx.First(&work, worksetWhere(lease), dal.Lock(true, false)); err != nil {
		return err
	}
	if work.Task != lease.Task || work.Request != lease.Request || !work.Sealed {
		return errors.Default.New("GitHub recovery workset changed")
	}
	count, err := countUndatedRuns(tx, lease)
	if err != nil {
		return err
	}
	work.UnknownDateCount = count
	if err := tx.UpdateAllColumn(&work, dal.Select("*")); err != nil {
		return err
	}
	return tx.Commit()
}
