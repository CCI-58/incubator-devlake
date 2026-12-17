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
	"sort"
	"time"
)

// ProbeTarget is one durable FIFO entry per run. Rechecks do not jump the queue.
// Completing a target removes only this scheduling row, never its history.
type ProbeTarget struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt      int
	Repository   string      `gorm:"type:varchar(255)"`
	Missing      GapSchedule `gorm:"embedded;embeddedPrefix:missing_"`
	LastListed   *bool
	PriorityAt   time.Time `gorm:"index"`
	NextProbe    time.Time
}

func (ProbeTarget) TableName() string { return "_tool_github_reprobe_targets" }

type ProbeScopeBudget struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	StartedAt    time.Time
	Allowance    int
	Used         int
}

func (ProbeScopeBudget) TableName() string { return "_tool_github_reprobe_scope_budgets" }

func QueueProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity, next time.Time) errors.Error {
	if !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID {
		return errors.BadInput.New("invalid reprobe target")
	}
	return queueProbe(ctx, db, lease, id, next)
}

func queueProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity, next time.Time) errors.Error {
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	seed := ProbeTarget{Connection: id.Connection, RepositoryID: id.RepositoryID, Run: id.Run, Attempt: id.Attempt, PriorityAt: time.Now().UTC(), NextProbe: next.UTC()}
	if err := tx.CreateIfNotExist(&seed); err != nil {
		return err
	}
	if err := tx.UpdateColumns(&ProbeTarget{}, []dal.DalSet{{ColumnName: "attempt", Value: id.Attempt}, {ColumnName: "next_probe", Value: next.UTC()}}, probeWhere(id)); err != nil {
		return err
	}
	return tx.Commit()
}

func CompleteProbe(ctx context.Context, db dal.Dal, lease Lease, id Identity) errors.Error {
	if !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID {
		return errors.BadInput.New("invalid reprobe cleanup target")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	if err := tx.Delete(&ProbeTarget{}, probeWhere(id)); err != nil {
		return err
	}
	return tx.Commit()
}
func probeWhere(id Identity) dal.Clause {
	return dal.Where("connection=? AND repository_id=? AND run=?", id.Connection, id.RepositoryID, id.Run)
}

// Window allocation is fixed before consuming quota. A busy repository cannot
// consume another repository's share. When there are many scopes, rotate whole
// eight-request slices so resumed pages can make progress after identity checks.
// New repositories wait until the next hour; neither UI clicks nor restarts reset it.
func allocateProbeScopes(tx dal.Transaction, budget *ReprobeBudget, now time.Time) errors.Error {
	var rows []ProbeTarget
	if err := tx.All(&rows, dal.Select("DISTINCT connection,repository_id"), dal.Where("connection=? AND next_probe<=?", budget.Connection, now), dal.Orderby("repository_id"), dal.Limit(10001)); err != nil {
		return err
	}
	if len(rows) > 10000 {
		return errors.Default.New("reprobe scope limit exceeded")
	}
	if len(rows) == 0 || budget.Allowance == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i].RepositoryID, rows[j].RepositoryID
		if (a > budget.CursorRepository) != (b > budget.CursorRepository) {
			return a > budget.CursorRepository
		}
		return a < b
	})
	count := len(rows)
	slots := budget.Allowance / 8
	if slots < 1 {
		slots = 1
	}
	if count > slots {
		count = slots
	}
	for i := 0; i < count; i++ {
		allowance := budget.Allowance / count
		if i < budget.Allowance%count {
			allowance++
		}
		row := ProbeScopeBudget{Connection: budget.Connection, RepositoryID: rows[i].RepositoryID, StartedAt: budget.StartedAt, Allowance: allowance}
		if err := tx.CreateOrUpdate(&row); err != nil {
			return err
		}
	}
	budget.CursorRepository = rows[count-1].RepositoryID
	return nil
}

// started belongs to one resolver invocation. The first reserved HTTP request
// rotates the target; a budget refusal does not move it behind newly queued work.
func ReserveTargetProbe(db dal.Dal, lease Lease, id Identity, hourlyLimit int, started *bool) (bool, errors.Error) {
	return ReserveTargetProbeReason(db, lease, id, hourlyLimit, started, nil)
}

// ReserveTargetProbeReason reports the actual blocking gate without changing quota.
func ReserveTargetProbeReason(db dal.Dal, lease Lease, id Identity, hourlyLimit int, started *bool, reason *string) (bool, errors.Error) {
	if started == nil || !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID {
		return false, errors.BadInput.New("invalid target reservation")
	}
	return reserveProbeReason(db, lease.Connection, lease.Request, hourlyLimit, &id, started, reason)
}

// ObserveProbeListing detects a genuine absent-to-listed transition. A target
// remaining in every list does not get an extra probe every collection.
func ObserveProbeListing(ctx context.Context, db dal.Dal, lease Lease, id Identity, listed bool, at time.Time) (bool, errors.Error) {
	if !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || at.IsZero() {
		return false, errors.BadInput.New("invalid reprobe listing target")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return false, err
	}
	var row ProbeTarget
	if err := tx.First(&row, probeWhere(id), dal.Lock(true, false)); err != nil {
		return false, err
	}
	appeared := listed && (row.LastListed == nil || !*row.LastListed)
	row.LastListed = &listed
	if appeared {
		row.NextProbe = at.UTC().Truncate(time.Millisecond)
		if err := tx.UpdateColumn(&Record{}, "next_probe", row.NextProbe, probeWhere(id), dal.Where("attempt=? AND state=?", id.Attempt, string(SourceUnavailable))); err != nil {
			return false, err
		}
	}
	if err := tx.UpdateAllColumn(&row); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return appeared, nil
}
