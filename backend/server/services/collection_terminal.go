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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"time"
)

const receiptNotStartedMessage = "Not started: receipt pipeline terminated"

// Called with collectionDequeueLock held, only after the pipeline runner and all
// its workers have exited. Startup resume finishes before the API becomes ready.
// Do not wait for workers while holding a transaction or this lock.
func finalizeReceiptFailure(pipeline *models.Pipeline) (err errors.Error) {
	tx := db.Begin()
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}()
	var tasks []models.Task
	if err = tx.All(&tasks, dal.Select("id,pipeline_id,pipeline_row,pipeline_col,status,began_at,finished_at"), dal.Where("pipeline_id=?", pipeline.ID)); err != nil {
		return err
	}
	var subs []models.Subtask
	if err = tx.All(&subs, dal.Select("_devlake_subtasks.*"), dal.Join("JOIN _devlake_tasks t ON t.id=_devlake_subtasks.task_id"), dal.Where("t.pipeline_id=?", pipeline.ID)); err != nil {
		return err
	}
	taskIDs, subIDs, valid := receiptFailureResiduals(pipeline, tasks, subs)
	if !valid {
		return errors.HttpStatus(503).New("collection terminal evidence inconsistent")
	}
	if len(taskIDs) > 0 {
		if err = tx.UpdateColumns(&models.Task{}, []dal.DalSet{
			{ColumnName: "status", Value: models.TASK_CANCELLED},
			{ColumnName: "finished_at", Value: pipeline.FinishedAt},
			{ColumnName: "message", Value: receiptNotStartedMessage},
		}, dal.Where("id IN ?", taskIDs)); err != nil {
			return err
		}
	}
	if len(subIDs) > 0 {
		if err = tx.UpdateColumns(&models.Subtask{}, []dal.DalSet{
			{ColumnName: "is_failed", Value: true},
			{ColumnName: "finished_at", Value: pipeline.FinishedAt},
			{ColumnName: "message", Value: receiptNotStartedMessage},
		}, dal.Where("id IN ?", subIDs)); err != nil {
			return err
		}
	}
	return nil
}

// Pure evidence validation: never fabricate completion of started work. A
// partial failure keeps completed tasks intact and only closes untouched rows.
func receiptFailureResiduals(p *models.Pipeline, tasks []models.Task, subs []models.Subtask) ([]uint64, []uint64, bool) {
	if p.FinishedAt == nil || (p.Status != models.TASK_FAILED && p.Status != models.TASK_CANCELLED && p.Status != models.TASK_PARTIAL) || len(tasks) == 0 || len(tasks) != p.TotalTasks {
		return nil, nil, false
	}
	taskByID := make(map[uint64]models.Task)
	slots := make(map[[2]int]bool)
	var taskIDs, subIDs []uint64
	for _, t := range tasks {
		slot := [2]int{t.PipelineRow, t.PipelineCol}
		if t.ID == 0 || t.PipelineId != p.ID || slots[slot] {
			return nil, nil, false
		}
		if _, exists := taskByID[t.ID]; exists {
			return nil, nil, false
		}
		slots[slot] = true
		taskByID[t.ID] = t
		switch t.Status {
		case models.TASK_CREATED:
			if t.BeganAt != nil || t.FinishedAt != nil {
				return nil, nil, false
			}
			taskIDs = append(taskIDs, t.ID)
		case models.TASK_COMPLETED, models.TASK_FAILED, models.TASK_CANCELLED, models.TASK_PARTIAL:
			if t.FinishedAt == nil {
				return nil, nil, false
			}
		default:
			return nil, nil, false
		}
	}
	names := make(map[uint64]map[string]bool)
	for _, s := range subs {
		t, exists := taskByID[s.TaskID]
		if !exists || s.ID == 0 || s.Name == "" {
			return nil, nil, false
		}
		if names[s.TaskID] == nil {
			names[s.TaskID] = make(map[string]bool)
		}
		if names[s.TaskID][s.Name] {
			return nil, nil, false
		}
		names[s.TaskID][s.Name] = true
		// A never-started task cannot have executed or pre-existing subtask evidence.
		if t.Status == models.TASK_CREATED {
			return nil, nil, false
		}
		if s.FinishedAt == nil {
			if t.Status == models.TASK_COMPLETED || s.BeganAt != nil || s.FinishedRecords != 0 || s.SpentSeconds != 0 || s.IsFailed || s.Message != "" {
				return nil, nil, false
			}
			subIDs = append(subIDs, s.ID)
		}
	}
	return taskIDs, subIDs, true
}

// Startup is the only caller allowed to close TASK_RUNNING evidence: the database
// writer lock is already held and the old process is gone. At runtime only
// TASK_RESUME (created by startup) without a registered worker is eligible.
// Caller holds collectionDequeueLock, or runs before pipeline/API startup.
func finishCancelledInterruptedTasks(pipelineID uint64, startup bool) (err errors.Error) {
	tx := db.Begin()
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}()
	statuses := []string{models.TASK_RESUME}
	if startup {
		statuses = append(statuses, models.TASK_RUNNING)
	}
	var tasks []models.Task
	if err = tx.All(&tasks, dal.Select("id,status"), dal.Where("pipeline_id=? AND status IN ? AND finished_at IS NULL", pipelineID, statuses)); err != nil {
		return err
	}
	now := time.Now()
	for _, task := range tasks {
		if getRunningTaskById(task.ID) != nil {
			continue
		}
		if err = tx.UpdateColumns(&models.Subtask{}, []dal.DalSet{
			{ColumnName: "finished_at", Value: now}, {ColumnName: "is_failed", Value: true},
			{ColumnName: "message", Value: dal.Expr("CASE WHEN message IS NULL OR message = '' THEN 'Interrupted by restart; cancelled before resume' ELSE message END")},
		}, dal.Where("task_id=? AND finished_at IS NULL", task.ID)); err != nil {
			return err
		}
		if err = tx.UpdateColumns(&models.Task{}, []dal.DalSet{
			{ColumnName: "status", Value: models.TASK_FAILED}, {ColumnName: "finished_at", Value: now},
			{ColumnName: "message", Value: dal.Expr("CASE WHEN message IS NULL OR message = '' THEN 'Interrupted by restart; cancelled before resume' ELSE message END")},
		}, dal.Where("id=?", task.ID)); err != nil {
			return err
		}
	}
	return nil
}

// Called before markInterruptedPipelineAs and before any new worker/API exists.
// Also handles RESUME_PIPELINES=false without leaving a terminal pipeline without
// finished_at. Ordinary interrupted work and unexplained evidence are unchanged.
func finishCancelledReceiptsAtStartup() errors.Error {
	var pipelines []models.Pipeline
	if err := db.All(&pipelines, dal.Select("_devlake_pipelines.*"),
		dal.Join("JOIN _devlake_cci_collection_receipts r ON r.pipeline=_devlake_pipelines.id"),
		dal.Where("r.cancel_requested=true AND _devlake_pipelines.status IN ?", []string{models.TASK_RUNNING, models.TASK_RESUME})); err != nil {
		return err
	}
	for _, p := range pipelines {
		if err := finishCancelledInterruptedTasks(p.ID, true); err != nil {
			return err
		}
		if err := db.UpdateColumns(&models.Pipeline{}, []dal.DalSet{
			{ColumnName: "status", Value: models.TASK_CANCELLED}, {ColumnName: "finished_at", Value: time.Now()},
		}, dal.Where("id=?", p.ID)); err != nil {
			return err
		}
	}
	return nil
}
