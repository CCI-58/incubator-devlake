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
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
)

// Record retains one last complete snapshot per run attempt. A later absence
// changes observation state, not the saved payload or its successful timestamp.
// It is not itself a metric coverage certificate.
type Record struct {
	GapSchedule      `gorm:"embedded"`
	Generation       uint64 // last complete publication; absence does not advance it
	RunBody          []byte `gorm:"type:longblob"`
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID     int64  `gorm:"primaryKey;autoIncrement:false"`
	Run              int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt          int    `gorm:"primaryKey;autoIncrement:false"`
	Repository       string `gorm:"type:varchar(255)"`
	Suite            int64
	SuiteNode        string `gorm:"type:varchar(255)"`
	Pipeline         uint64
	Task             uint64
	State            string `gorm:"type:varchar(40)"`
	ObservedAt       time.Time
	CompleteAt       *time.Time
	CompletePipeline uint64
	CompleteTask     uint64
	Jobs             []byte `gorm:"type:longblob"`
}

func (Record) TableName() string { return "_tool_github_job_snapshots" }

// Publish writes domain/tool rows with the same transaction as the snapshot.
// It must neither commit the transaction nor publish outside it. It is never
// called on absence. Unknown legacy data is not promoted to complete evidence.
type Publish func(dal.Transaction, Snapshot) errors.Error

// Private signal: the enclosing transaction (including its ownership revision)
// rolls back; SaveOwned returns the already-current lease without republishing.
var alreadyPublished = errors.Default.New("GitHub family already published by this task")

// save is also exercised directly by the storage regression tests. Runtime
// publication must use SaveOwned to validate the existing collection receipt.
func save(db dal.Dal, snapshot Snapshot, pipeline, task uint64, publish Publish, guard func(dal.Transaction) errors.Error, ctx context.Context) errors.Error {
	// MySQL stores these timestamps at millisecond precision. Normalize BEFORE
	// inserting the seed and comparing it: database rounding upward must not make
	// a first publication appear older than the row it has just created.
	snapshot.ObservedAt = snapshot.ObservedAt.UTC().Truncate(time.Millisecond)
	identity := snapshot.Identity
	if db == nil || !identity.valid() || pipeline == 0 || task == 0 || snapshot.ObservedAt.IsZero() ||
		snapshot.State != Complete && snapshot.State != SourceUnavailable ||
		snapshot.State == SourceUnavailable && snapshot.Jobs != nil ||
		snapshot.State == Complete && (snapshot.Jobs == nil || publish == nil) || len(snapshot.Run) > 16*1024*1024 {
		return errors.BadInput.New("invalid Jobs snapshot publication")
	}
	var payload []byte
	if snapshot.State == Complete {
		var err error
		payload, err = json.Marshal(snapshot.Jobs)
		if err != nil || len(payload) > 16*1024*1024 {
			return errors.BadInput.New("Jobs snapshot exceeds publication limit")
		}
		if err := ValidateJobs(identity, snapshot.Jobs); err != nil {
			return errors.BadInput.New(err.Error())
		}
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if guard != nil {
		if err := guard(tx); err != nil {
			return err
		}
	}
	seed := Record{Connection: identity.Connection, RepositoryID: identity.RepositoryID, Run: identity.Run, Attempt: identity.Attempt,
		Repository: identity.Repository, Suite: identity.Suite, SuiteNode: identity.SuiteNode, ObservedAt: snapshot.ObservedAt.UTC()}
	if err := tx.CreateIfNotExist(&seed); err != nil {
		return err
	}
	var current Record
	if err := tx.First(&current, dal.Where("connection=? AND repository_id=? AND run=? AND attempt=?", identity.Connection, identity.RepositoryID, identity.Run, identity.Attempt), dal.Lock(true, false)); err != nil {
		return err
	}
	if current.Suite != identity.Suite || current.SuiteNode != identity.SuiteNode ||
		current.Pipeline > pipeline || current.Pipeline == pipeline && current.Task > task || current.ObservedAt.After(snapshot.ObservedAt) {
		return errors.Default.New("Jobs snapshot ownership or identity changed")
	}
	if snapshot.State == Complete && snapshot.principal != "" && current.State == string(Complete) && current.CompletePipeline == pipeline && current.CompleteTask == task {
		if samePublishedFamily(current, snapshot) {
			return alreadyPublished
		}
		return errors.Default.New("GitHub family changed after publication by the same task")
	}
	// Re-observing the same missing family during a task resume must not
	// advance the scope revision or invalidate its frozen final observation.
	// A new request still records an independent probe and updates the schedule.
	if snapshot.State == SourceUnavailable && snapshot.principal != "" && current.State == string(SourceUnavailable) &&
		current.Pipeline == pipeline && current.Task == task && current.Principal == snapshot.principal && current.LastRequest == snapshot.request {
		return alreadyPublished
	}
	// The numeric repository key is stable across rename/transfer.
	current.Repository = identity.Repository
	current.Pipeline, current.Task = pipeline, task
	current.State, current.ObservedAt = string(snapshot.State), snapshot.ObservedAt.UTC()
	if snapshot.principal != "" && snapshot.State == SourceUnavailable {
		next, err := current.GapSchedule.ObserveUnavailable(snapshot.principal, snapshot.request, snapshot.ObservedAt)
		if err != nil {
			return errors.Convert(err)
		}
		current.GapSchedule = next
	}
	if snapshot.State == Complete {
		if err := publish(tx, snapshot); err != nil {
			return err
		}
		current.Generation = snapshot.generation
		current.Jobs = payload
		current.RunBody = append([]byte(nil), snapshot.Run...)
		current.GapSchedule = GapSchedule{}
		stamp := snapshot.ObservedAt.UTC()
		current.CompleteAt = &stamp
		current.CompletePipeline, current.CompleteTask = pipeline, task
	}
	if err := tx.UpdateAllColumn(&current, dal.Select("*")); err != nil {
		return err
	}
	if ctx != nil && ctx.Err() != nil {
		return errors.Convert(ctx.Err())
	}
	return tx.Commit()
}

func samePublishedFamily(current Record, next Snapshot) bool {
	if !bytes.Equal(current.RunBody, next.Run) {
		before, err := runPublicationHash(current.RunBody)
		if err != nil {
			return false
		}
		after, err := runPublicationHash(next.Run)
		if err != nil || before != after {
			return false
		}
	}
	var previous []Job
	if json.Unmarshal(current.Jobs, &previous) != nil || previous == nil {
		return false
	}
	candidate := append([]Job{}, next.Jobs...)
	sort.Slice(previous, func(i, j int) bool { return previous[i].CheckRunID < previous[j].CheckRunID })
	sort.Slice(candidate, func(i, j int) bool { return candidate[i].CheckRunID < candidate[j].CheckRunID })
	before, err := json.Marshal(previous)
	if err != nil {
		return false
	}
	after, err := json.Marshal(candidate)
	return err == nil && bytes.Equal(before, after)
}
