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

package services

import (
	"context"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/google/uuid"
	"regexp"
	"sync"
	"time"
)

// Like source-control this relies on DevLake's one backend process per database.
// Resolve drains any in-flight admission before creating a permanent tombstone.
var collectionReceiptLock sync.Mutex
var receiptIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type collectionReceiptRow struct {
	CancelRequested bool   `gorm:"not null;default:false"`
	Request         string `gorm:"type:varchar(36);primaryKey;comment:Immutable CCI request identity"`
	Blueprint       uint64 `gorm:"not null;comment:Exact protected blueprint"`
	Pipeline        uint64 `gorm:"not null;comment:Atomically created pipeline or zero for retired request"`
}

func (collectionReceiptRow) TableName() string { return "_devlake_cci_collection_receipts" }

type collectionInstance struct {
	ID       uint64 `gorm:"primaryKey"`
	Instance string `gorm:"type:varchar(36);not null"`
}

func (collectionInstance) TableName() string { return "_devlake_cci_collection_instance" }
func initCollectionInstance() {
	errors.Must(db.AutoMigrate(&collectionInstance{}))
	var row collectionInstance
	err := db.First(&row, dal.Where("id = ?", 1))
	if db.IsErrorNotFound(err) {
		errors.Must(db.Create(&collectionInstance{ID: 1, Instance: uuid.NewString()}))
	} else {
		errors.Must(err)
	}
}
func CollectionInstanceID() (string, errors.Error) {
	var row collectionInstance
	if err := db.First(&row, dal.Where("id = ?", 1)); err != nil {
		return "", err
	}
	if !receiptIDPattern.MatchString(row.Instance) {
		return "", errors.HttpStatus(503).New("collection instance unavailable")
	}
	return row.Instance, nil
}

type CollectionReceipt struct {
	Recovery  *GithubRecoveryStatus `json:"recovery,omitempty"`
	Instance  string                `json:"instance"`
	Protocol  int                   `json:"protocol"`
	Request   string                `json:"request"`
	Blueprint uint64                `json:"blueprintId"`
	Pipeline  uint64                `json:"pipelineId"`
	State     string                `json:"state"`
	Ended     bool                  `json:"ended"`
	Succeeded bool                  `json:"succeeded"`
}

// resolve=true never starts work: a missing request becomes permanently RETIRED.
// Late or duplicate POSTs can never create a second pipeline for this identity.
func ResolveOrStartCollection(request string, blueprint uint64, resolve bool, instance string, familyVersion ...int) (CollectionReceipt, errors.Error) {
	var empty CollectionReceipt
	actual, identityErr := CollectionInstanceID()
	if identityErr != nil {
		return empty, identityErr
	}
	if instance != actual {
		return empty, errors.HttpStatus(409).New("collection instance mismatch")
	}
	if !receiptIDPattern.MatchString(request) || blueprint == 0 {
		return empty, errors.BadInput.New("invalid collection identity")
	}
	collectionReceiptLock.Lock()
	defer collectionReceiptLock.Unlock()
	var row collectionReceiptRow
	err := db.First(&row, dal.Where("request = ?", request))
	if err == nil {
		if row.Blueprint != blueprint {
			return empty, errors.HttpStatus(409).New("collection identity conflict")
		}
		return observeCollectionReceipt(row)
	}
	if !db.IsErrorNotFound(err) {
		return empty, errors.HttpStatus(503).New("collection receipt unavailable")
	}
	row = collectionReceiptRow{Request: request, Blueprint: blueprint}
	if resolve {
		if err = db.Create(&row); err != nil {
			return empty, errors.HttpStatus(503).New("collection retirement unavailable")
		}
		return observeCollectionReceipt(row)
	}
	bp, err := GetBlueprint(blueprint, false)
	if err != nil {
		return empty, err
	}
	// 変更理由(C59-2009): native fallback 有効時は増分(FullSync:false)で起動し、原生 stateful 収集を
	// 増分化する(毎回全量=約3時間の解消)。既定(false)は従来どおり FullSync:true。
	receiptFullSync := !githubFamilyNativeFallback()
	_, err = createPipelineByBlueprintWithReceipt(bp, &models.SyncPolicy{TriggerSyncPolicy: models.TriggerSyncPolicy{FullSync: receiptFullSync, SkipCollectors: false}},
		func(tx dal.Dal, pipeline uint64) errors.Error {
			row.Pipeline = pipeline
			return tx.Create(&row)
		}, familyVersion...)
	if err != nil {
		return empty, err
	}
	return observeCollectionReceipt(row)
}
func receiptView(row collectionReceiptRow) CollectionReceipt {
	state := "BOUND"
	if row.Pipeline == 0 {
		state = "RETIRED"
	}
	return CollectionReceipt{Protocol: 1, Request: row.Request, Blueprint: row.Blueprint, Pipeline: row.Pipeline, State: state}
}

// A cancel acknowledgement or a pipeline status alone is not an end certificate.
func observeCollectionReceipt(row collectionReceiptRow) (CollectionReceipt, errors.Error) {
	collectionDequeueLock.Lock()
	defer collectionDequeueLock.Unlock()
	result := receiptView(row)
	instance, identityErr := CollectionInstanceID()
	if identityErr != nil {
		return result, identityErr
	}
	result.Instance = instance
	if row.Pipeline == 0 {
		return result, nil
	}
	pipeline, err := GetDbPipeline(row.Pipeline)
	// 変更理由(C59-2009): native fallback 有効時は増分(FullSync:false)起動を許容する。既定は FullSync 必須。
	if err != nil || pipeline.BlueprintId != row.Blueprint || (!pipeline.FullSync && !githubFamilyNativeFallback()) {
		return CollectionReceipt{}, errors.HttpStatus(503).New("collection receipt mismatch")
	}
	result.Recovery = githubRecoveryStatus(row, pipeline)
	if receiptPipelineWriters[row.Pipeline] {
		return result, nil
	}
	if pipeline.FinishedAt == nil {
		return result, nil
	}
	terminal := []string{models.TASK_COMPLETED, models.TASK_FAILED, models.TASK_CANCELLED, models.TASK_PARTIAL}
	terminalState := false
	for _, state := range terminal {
		if pipeline.Status == state {
			terminalState = true
		}
	}
	if !terminalState {
		return result, nil
	}
	if pipeline.Status != models.TASK_COMPLETED {
		if err := finalizeReceiptFailure(pipeline); err != nil {
			return result, err
		}
	}
	total, err := db.Count(dal.From(&models.Task{}), dal.Where("pipeline_id = ?", row.Pipeline))
	if err != nil {
		return result, err
	}
	unfinished, err := db.Count(dal.From(&models.Task{}), dal.Where("pipeline_id = ? AND (status IS NULL OR status NOT IN ? OR finished_at IS NULL)", row.Pipeline, terminal))
	if err != nil {
		return result, err
	}
	unfinishedSubs, err := db.Count(dal.From(&models.Subtask{}), dal.Join("JOIN _devlake_tasks t ON t.id=_devlake_subtasks.task_id"), dal.Where("t.pipeline_id=? AND _devlake_subtasks.finished_at IS NULL", row.Pipeline))
	if err != nil {
		return result, err
	}
	if total <= 0 || total != int64(pipeline.TotalTasks) || unfinished != 0 || unfinishedSubs != 0 {
		return result, nil
	}
	result.Ended = true
	result.Succeeded = pipeline.Status == models.TASK_COMPLETED
	if result.Succeeded {
		badTasks, err := db.Count(dal.From(&models.Task{}), dal.Where("pipeline_id=? AND (status<>? OR NOT EXISTS (SELECT 1 FROM _devlake_subtasks s WHERE s.task_id=_devlake_tasks.id))", row.Pipeline, models.TASK_COMPLETED))
		if err != nil {
			return CollectionReceipt{}, err
		}
		badSubs, err := db.Count(dal.From(&models.Subtask{}), dal.Join("JOIN _devlake_tasks t ON t.id=_devlake_subtasks.task_id"), dal.Where("t.pipeline_id=? AND (_devlake_subtasks.is_failed IS NULL OR _devlake_subtasks.is_failed<>0)", row.Pipeline))
		if err != nil {
			return CollectionReceipt{}, err
		}
		if badTasks != 0 || badSubs != 0 {
			result.Ended = false
			result.Succeeded = false
		}
	}
	return result, nil
}

// Covers the dequeue decision through its commit. A queued receipt cancellation
// may certify termination only when no task/subtask has ever started.
var collectionDequeueLock sync.Mutex

// Guarded by collectionDequeueLock; entries live across all stages and progress
// drains. Single backend writer per DB (Recreate), not a distributed lease.
var receiptPipelineWriters = make(map[uint64]bool)

// Caller holds collectionDequeueLock. Public task rerun goes through
// RerunPipeline, which rejects receipt pipelines; this also fences direct starts.
func allowReceiptTaskStart(taskID uint64) errors.Error {
	task, err := GetTask(taskID)
	if err != nil {
		return err
	}
	var receipt collectionReceiptRow
	err = db.First(&receipt, dal.Where("pipeline = ?", task.PipelineId))
	if db.IsErrorNotFound(err) {
		_, admissionErr := checkGithubSnapshotPlan(db, models.PipelinePlan{{&models.PipelineTask{Plugin: task.Plugin, Subtasks: task.Subtasks, Options: task.Options}}}, false, githubSnapshotEnabled())
		return admissionErr
	}
	if err != nil {
		return err
	}
	if _, admissionErr := checkGithubSnapshotPlan(db, models.PipelinePlan{{&models.PipelineTask{Plugin: task.Plugin, Subtasks: task.Subtasks, Options: task.Options}}}, true, githubSnapshotEnabled()); admissionErr != nil {
		return admissionErr
	}
	if receipt.CancelRequested {
		if err := finishCancelledInterruptedTasks(task.PipelineId, false); err != nil {
			return err
		}
		return errors.Convert(context.Canceled)
	}
	pipeline, err := GetDbPipeline(task.PipelineId)
	if err != nil {
		return err
	}
	if !receiptPipelineWriters[task.PipelineId] || pipeline.Status != models.TASK_RUNNING || pipeline.FinishedAt != nil {
		return errors.HttpStatus(409).New("receipt task cannot restart")
	}
	return nil
}

func CancelReceiptPipeline(id uint64) (err errors.Error) {
	collectionDequeueLock.Lock()
	defer collectionDequeueLock.Unlock()
	if err = db.UpdateColumn(&collectionReceiptRow{}, "cancel_requested", true, dal.Where("pipeline = ?", id)); err != nil {
		return err
	}
	pipeline, err := GetDbPipeline(id)
	if err != nil {
		return err
	}
	if pipeline.Status != models.TASK_CREATED || pipeline.BeganAt != nil {
		return cancelPipelineWithoutReceipt(id)
	}
	tx := db.Begin()
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}()
	var total, started, subtasks int64
	total, err = tx.Count(dal.From(&models.Task{}), dal.Where("pipeline_id=?", id))
	if err != nil {
		return err
	}
	started, err = tx.Count(dal.From(&models.Task{}), dal.Where("pipeline_id=? AND (status<>? OR began_at IS NOT NULL OR finished_at IS NOT NULL)", id, models.TASK_CREATED))
	if err != nil {
		return err
	}
	subtasks, err = tx.Count(dal.From(&models.Subtask{}), dal.Join("JOIN _devlake_tasks t ON t.id=_devlake_subtasks.task_id"), dal.Where("t.pipeline_id=?", id))
	if err != nil {
		return err
	}
	if total <= 0 || total != int64(pipeline.TotalTasks) || started != 0 || subtasks != 0 {
		return errors.HttpStatus(503).New("queued collection termination unconfirmed")
	}
	now := time.Now()
	err = tx.UpdateColumns(&models.Task{}, []dal.DalSet{{ColumnName: "status", Value: models.TASK_CANCELLED}, {ColumnName: "finished_at", Value: now}}, dal.Where("pipeline_id=?", id))
	if err != nil {
		return err
	}
	return tx.UpdateColumns(&models.Pipeline{}, []dal.DalSet{{ColumnName: "status", Value: models.TASK_CANCELLED}, {ColumnName: "finished_at", Value: now}}, dal.Where("id=?", id))
}
