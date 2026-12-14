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
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
)

// TaskObservation freezes the collector's outcome. It is NOT terminal pipeline
// or metric coverage proof: the consumer must additionally verify receipt/task
// termination, writer drain, journal success, configuration and scope generation.
// Payloads are run/Jobs metadata only; raw Jobs and credentials are not copied.
type TaskObservation struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36);index"`
	Pipeline     uint64
	Connection   uint64
	RepositoryID int64
	Generation   uint64
	Payload      string `gorm:"type:longtext"`
	Hash         string `gorm:"type:varchar(64)"`
	RecordedAt   time.Time
}

func (TaskObservation) TableName() string { return "_tool_github_family_observations" }

type taskObservationPayload struct {
	Version          int        `json:"version"`
	Instance         string     `json:"instance"`
	Request          string     `json:"request"`
	Pipeline         uint64     `json:"pipeline"`
	Task             uint64     `json:"task"`
	Connection       uint64     `json:"connection"`
	RepositoryID     int64      `json:"repositoryId"`
	OptionsHash      string     `json:"optionsHash"`
	Generation       uint64     `json:"generation"`
	FullSync         bool       `json:"fullSync"`
	RequestedSince   *time.Time `json:"requestedSince"`
	From             time.Time  `json:"from"`
	Until            time.Time  `json:"until"`
	ListingDigest    string     `json:"listingDigest"`
	Listed           int64      `json:"listed"`
	Selected         int64      `json:"selected"`
	UnknownDateCount int64      `json:"unknownDateCount"`
	Unconfirmed      int64      `json:"unconfirmed"`
	PlannedSubtasks  []string   `json:"plannedSubtasks"`
}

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
