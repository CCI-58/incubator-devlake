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
	"fmt"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
)

// GapSchedule is persisted with the target observation. It changes retry policy,
// never completeness. Principal is a non-secret credential-generation identifier.
// Repeated requests in one collection are not independent observations.
type GapSchedule struct {
	Principal        string `gorm:"type:varchar(64)"`
	FirstUnavailable *time.Time
	LastUnavailable  *time.Time
	UnavailableCount int
	LastRequest      string `gorm:"type:varchar(64)"`
	NextProbe        *time.Time
	Persistent       bool
}

func (s GapSchedule) ObserveUnavailable(principal, request string, at time.Time) (GapSchedule, error) {
	if principal == "" || len(principal) > 64 || request == "" || len(request) > 64 || at.IsZero() {
		return s, fmt.Errorf("invalid unavailable observation identity")
	}
	if s.LastUnavailable != nil && at.Before(*s.LastUnavailable) {
		return s, fmt.Errorf("out-of-order unavailable observation")
	}
	if s.Principal != principal {
		s = GapSchedule{Principal: principal}
	}
	if s.LastRequest == request {
		return s, nil
	}
	now := at.UTC()
	if s.FirstUnavailable == nil {
		s.FirstUnavailable = &now
	}
	s.LastUnavailable = &now
	s.LastRequest = request
	// Saturate rather than grow forever; three confirmations across 24h only
	// lower the frequency. They never certify that the external data was deleted.
	if s.UnavailableCount < 3 {
		s.UnavailableCount++
	}
	if s.UnavailableCount >= 3 && now.Sub(*s.FirstUnavailable) >= 24*time.Hour {
		s.Persistent = true
	}
	if s.Persistent {
		next := now.Add(7 * 24 * time.Hour)
		s.NextProbe = &next
	} else {
		// Yield to other targets for one shared budget window after a failed probe.
		next := now.Add(time.Hour)
		s.NextProbe = &next
	}
	return s, nil
}

func (s GapSchedule) Due(at time.Time) bool { return s.NextProbe == nil || !at.Before(*s.NextProbe) }

// Recheck makes a target eligible, without clearing its missing history or quota.
func (s GapSchedule) Recheck(at time.Time) GapSchedule {
	now := at.UTC()
	if s.NextProbe == nil || now.Before(*s.NextProbe) {
		s.NextProbe = &now
	}
	return s
}

// ReprobeBudget is one rolling hour per connection, shared across repositories,
// projects, retries and processes. It uses DB time to avoid client clock resets.
type ReprobeBudget struct {
	CursorRepository int64
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	StartedAt        time.Time
	Used             int
	Allowance        int
}

func (ReprobeBudget) TableName() string { return "_tool_github_reprobe_budgets" }

// ReprobeRequestUsage survives restarts and UI retries within one collection.
// Callers use the durable collection request, not a random ID per HTTP request.
type ReprobeRequestUsage struct {
	Connection uint64 `gorm:"primaryKey;autoIncrement:false"`
	Request    string `gorm:"primaryKey;type:varchar(64)"`
	Used       int
}

func (ReprobeRequestUsage) TableName() string { return "_tool_github_reprobe_request_usage" }

// ReserveProbe reserves exactly one outbound HTTP request BEFORE sending it.
// Reservations are never refunded after timeouts/crashes: the remote request may
// have consumed quota. All pages, permission probes, retries use this function.
// HourlyLimit is the confirmed upstream limit, not remaining quota or a fallback.
func ReserveProbe(db dal.Dal, connection uint64, request string, hourlyLimit int) (bool, errors.Error) {
	return reserveProbe(db, connection, request, hourlyLimit, nil, nil)
}

func reserveProbe(db dal.Dal, connection uint64, request string, hourlyLimit int, target *Identity, started *bool) (bool, errors.Error) {
	return reserveProbeReason(db, connection, request, hourlyLimit, target, started, nil)
}

func reserveProbeReason(db dal.Dal, connection uint64, request string, hourlyLimit int, target *Identity, started *bool, reason *string) (bool, errors.Error) {
	return reserveProbeForObservation(db, connection, request, request, hourlyLimit, target, started, reason)
}

// Recovery requests share their original observation identity: three budget
// slices must never count as three independent confirmations of missing data.
func reserveProbeForObservation(db dal.Dal, connection uint64, request, observationRequest string, hourlyLimit int, target *Identity, started *bool, reason *string, fair ...bool) (bool, errors.Error) {
	if reason != nil {
		*reason = ""
	}
	if db == nil || connection == 0 || request == "" || len(request) > 64 || hourlyLimit < 0 {
		return false, errors.BadInput.New("invalid GitHub reprobe budget")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	seed := ReprobeBudget{Connection: connection, StartedAt: time.Unix(0, 0).UTC()}
	if err := tx.CreateIfNotExist(&seed); err != nil {
		return false, err
	}
	var budget ReprobeBudget
	if err := tx.First(&budget, dal.Where("connection=?", connection), dal.Lock(true, false)); err != nil {
		return false, err
	}
	// Read time after acquiring the row lock. MySQL stores these timestamps as
	// UTC; PostgreSQL CURRENT_TIMESTAMP is transaction-scoped, so use its actual
	// wall clock rather than the transaction start time after a long lock wait.
	clockSQL := "SELECT UTC_TIMESTAMP(6)"
	if tx.Dialect() == "postgres" {
		clockSQL = "SELECT clock_timestamp()"
	}
	cursor, err := tx.RawCursor(clockSQL)
	if err != nil {
		return false, err
	}
	var now time.Time
	if !cursor.Next() {
		_ = cursor.Close()
		return false, errors.Default.New("database clock unavailable")
	}
	scanErr := cursor.Scan(&now)
	closeErr := cursor.Close()
	if scanErr != nil {
		return false, errors.Convert(scanErr)
	}
	if closeErr != nil {
		return false, errors.Convert(closeErr)
	}
	// Match GORM/MySQL timestamp precision so freshly persisted scope windows
	// compare equal before and after a process restart.
	now = now.UTC().Truncate(time.Millisecond)
	if now.IsZero() {
		return false, errors.Default.New("database clock unavailable")
	}
	allowance := hourlyLimit / 20
	if budget.StartedAt.IsZero() || !now.Before(budget.StartedAt.Add(time.Hour)) {
		budget.StartedAt, budget.Used, budget.Allowance = now, 0, allowance
		if target != nil {
			if err := allocateProbeScopes(tx, &budget, now); err != nil {
				return false, err
			}
		}
	} else if allowance < budget.Allowance {
		budget.Allowance = allowance
	}
	// Select all fields explicitly: the DAL struct update otherwise skips zero
	// Used/Allowance on rollover or quota reduction.
	// Persist allocation even when this caller has no turn. Otherwise a refusal
	// would roll back the new window and allow the next caller to redistribute it.
	if err := tx.UpdateAllColumn(&budget, dal.Select("*")); err != nil {
		return false, err
	}
	refused := func(value string) (bool, errors.Error) {
		if reason != nil {
			*reason = value
		}
		return false, tx.Commit()
	}
	// A larger advertised upstream limit cannot reset/increase an active window.
	usage := ReprobeRequestUsage{Connection: connection, Request: request}
	if err := tx.CreateIfNotExist(&usage); err != nil {
		return false, err
	}
	if err := tx.First(&usage, dal.Where("connection=? AND request=?", connection, request), dal.Lock(true, false)); err != nil {
		return false, err
	}
	if usage.Used >= 100 {
		return refused("REQUEST_BUDGET")
	}
	if hourlyLimit == 0 {
		return refused("QUOTA_UNCONFIRMED")
	}
	if budget.Used >= budget.Allowance {
		return refused("CONNECTION_BUDGET")
	}
	if target != nil {
		var scope ProbeScopeBudget
		err := tx.First(&scope, dal.Where("connection=? AND repository_id=?", connection, target.RepositoryID), dal.Lock(true, false))
		if tx.IsErrorNotFound(err) {
			return refused("SCOPE_BUDGET")
		}
		if err != nil {
			return false, err
		}
		if !scope.StartedAt.Equal(budget.StartedAt) || scope.Used >= scope.Allowance {
			return refused("SCOPE_BUDGET")
		}
		if !*started {
			var head ProbeTarget
			var headErr errors.Error
			if len(fair) == 1 && fair[0] {
				clauses := recoveryTargetClauses(connection, target.RepositoryID, observationRequest, now)
				lane := []int{0, 0, 1, 2}[scope.Used%4]
				clauses = append(clauses, dal.Orderby(fmt.Sprintf("CASE WHEN %s=%d THEN 0 ELSE 1 END,p.priority_at ASC,p.run ASC", recoveryLane, lane)), dal.Lock(true, false))
				headErr = tx.First(&head, clauses...)
			} else {
				headErr = tx.First(&head, dal.Where("connection=? AND repository_id=? AND next_probe<=? AND (missing_last_request IS NULL OR missing_last_request<>?)", connection, target.RepositoryID, now, observationRequest), dal.Orderby("priority_at ASC,run ASC"), dal.Lock(true, false))
			}
			if err := headErr; err != nil {
				if tx.IsErrorNotFound(err) {
					return refused("QUEUE_WAIT")
				}
				return false, err
			}
			if head.Run != target.Run || head.Attempt != target.Attempt {
				return refused("QUEUE_WAIT")
			}
			head.PriorityAt = now
			if err := tx.UpdateAllColumn(&head); err != nil {
				return false, err
			}
		}
		scope.Used++
		if err := tx.UpdateAllColumn(&scope); err != nil {
			return false, err
		}
	}
	budget.Used++
	usage.Used++
	if err := tx.UpdateAllColumn(&budget, dal.Select("*")); err != nil {
		return false, err
	}
	if err := tx.UpdateAllColumn(&usage); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if started != nil {
		*started = true
	}
	return true, nil
}
