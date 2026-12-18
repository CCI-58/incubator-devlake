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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"sort"
	"time"
)

func freezeDependencies(tx dal.Transaction, lease Lease, summary *githubfamilies.RecoverySummary) errors.Error {
	// Include retained runs outside the workset, too: earlier deployments can be
	// referenced by PR lead time and incident attribution. They are unknown until
	// the current collection proves them, never silently omitted from the closure.
	var items []RunWorkItem
	if err := tx.All(&items, worksetWhere(lease), dal.Orderby("run_id"), dal.Limit(100001)); err != nil {
		return err
	}
	if len(items) > 100000 {
		return errors.Default.New("recovery dependency limit exceeded")
	}
	rows := map[int64]githubfamilies.Dependency{}
	for _, item := range items {
		d := githubfamilies.Dependency{Task: lease.Task, Run: item.RunID}
		if item.Listed {
			var parent struct {
				ID         int64     `json:"id"`
				Created    time.Time `json:"created_at"`
				Updated    time.Time `json:"updated_at"`
				Status     string    `json:"status"`
				Repository struct {
					ID int64 `json:"id"`
				} `json:"repository"`
			}
			if json.Unmarshal(item.RunBody, &parent) == nil && parent.ID == item.RunID && parent.Repository.ID == lease.RepositoryID && parent.Created.UnixMicro() > 0 && !parent.Updated.Before(parent.Created) {
				d.CreatedMicros = parent.Created.UnixMicro()
				if parent.Status == "completed" {
					d.ClosedMicros = parent.Updated.UnixMicro()
				}
			}
		}
		rows[item.RunID] = d
	}
	var retained []struct{ ID int64 }
	if err := tx.All(&retained, dal.From("_tool_github_runs"), dal.Select("id"), dal.Where("connection_id=? AND repo_id=?", lease.Connection, lease.RepositoryID), dal.Limit(100001)); err != nil {
		return err
	}
	if len(retained) > 100000 {
		return errors.Default.New("recovery dependency limit exceeded")
	}
	for _, r := range retained {
		if _, ok := rows[r.ID]; !ok {
			rows[r.ID] = githubfamilies.Dependency{Task: lease.Task, Run: r.ID}
		}
	}
	var completed []FamilyProgress
	if err := tx.All(&completed, dal.From("_tool_github_family_progress f"), dal.Select("f.*"),
		dal.Join("JOIN _tool_github_job_snapshots s ON s.connection=f.connection AND s.repository_id=f.repository_id AND s.run=f.run AND s.attempt=f.attempt"),
		dal.Where("f.task=? AND f.connection=? AND f.repository_id=? AND s.state='COMPLETE' AND s.complete_task=f.task AND s.complete_pipeline=? AND s.generation=f.generation", lease.Task, lease.Connection, lease.RepositoryID, lease.Pipeline),
		dal.Where("NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots n WHERE n.connection=s.connection AND n.repository_id=s.repository_id AND n.run=s.run AND n.attempt>s.attempt)")); err != nil {
		return err
	}
	for _, f := range completed {
		d, ok := rows[f.Run]
		if !ok {
			return errors.Default.New("published family absent from dependency set")
		}
		d.Complete = true
		d.Generation = f.Generation
		rows[f.Run] = d
	}
	if len(rows) > 100000 {
		return errors.Default.New("recovery dependency limit exceeded")
	}
	ordered := make([]githubfamilies.Dependency, 0, len(rows))
	for _, d := range rows {
		ordered = append(ordered, d)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Run < ordered[j].Run })
	hash := sha256.New()
	for _, d := range ordered {
		_, _ = hash.Write([]byte(d.Canonical()))
	}
	summary.DependencyVersion = 1
	summary.DependencyCount = int64(len(ordered))
	summary.DependencyHash = fmt.Sprintf("%x", hash.Sum(nil))
	var existing []githubfamilies.Dependency
	if err := tx.All(&existing, dal.Where("task=?", lease.Task), dal.Orderby("run"), dal.Limit(100001)); err != nil {
		return err
	}
	if len(existing) > 0 {
		if len(existing) != len(ordered) {
			return errors.Default.New("recovery dependencies are immutable")
		}
		for i, d := range existing {
			if d != ordered[i] {
				return errors.Default.New("recovery dependencies are immutable")
			}
		}
		return nil
	}
	for offset := 0; offset < len(ordered); offset += 100 {
		end := offset + 100
		if end > len(ordered) {
			end = len(ordered)
		}
		batch := ordered[offset:end]
		if err := tx.Create(&batch); err != nil {
			return err
		}
	}
	return nil
}

// Resume a frozen finalizer without issuing more requests or mutating its
// immutable result. Ownership and cancellation are still checked first.
func FrozenRecoveryOutcome(ctx context.Context, db dal.Dal, lease Lease) (int64, bool, errors.Error) {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return 0, false, err
	}
	var row githubfamilies.Observation
	err := tx.First(&row, dal.Where("task=?", lease.Task))
	if tx.IsErrorNotFound(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var p githubfamilies.ObservationPayload
	if json.Unmarshal([]byte(row.Payload), &p) != nil || p.Recovery == nil || p.Recovery.Version != 1 || p.Task != lease.Task || p.Pipeline != lease.Pipeline || p.Request != lease.Request || p.Instance != lease.Instance || p.Generation != lease.Generation || p.OptionsHash != lease.OptionsHash || p.Unconfirmed < 0 || row.Hash != fmt.Sprintf("%x", sha256.Sum256([]byte(row.Payload))) {
		return 0, false, errors.Default.New("frozen recovery identity changed")
	}
	return p.Unconfirmed, true, nil
}
