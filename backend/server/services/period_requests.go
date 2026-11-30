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

// Package collectionjournal records immutable execution observations. It does not
// assert API pagination completeness, domain-event coverage, or snapshot consistency.
package services

import (
	"encoding/json"
	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/periodcoverage"
	"github.com/apache/incubator-devlake/core/version"
	"strconv"
	"time"
)

type PeriodReceipt struct {
	Protocol    int                    `json:"protocol"`
	Request     periodcoverage.Request `json:"request"`
	PipelineID  uint64                 `json:"pipelineId"`
	State       string                 `json:"state"`
	Ended       bool                   `json:"ended"`
	Succeeded   bool                   `json:"succeeded"`
	Version     string                 `json:"version"`
	EvidenceID  string                 `json:"evidenceId,omitempty"`
	PayloadHash string                 `json:"payloadHash,omitempty"`
	SourceHash  string                 `json:"sourceHash,omitempty"`
	ConfigHash  string                 `json:"configHash,omitempty"`
	Snapshot    json.RawMessage        `json:"snapshot,omitempty"`
}

func JiraPeriodEnabled() bool { return config.GetConfig().GetBool("CCI_JIRA_PERIOD_ENABLED") }
func PeriodRequest(request periodcoverage.Request, action string) (PeriodReceipt, errors.Error) {
	var empty PeriodReceipt
	if action != "start" && action != "resolve" && action != "cancel" {
		return empty, errors.BadInput.New("Invalid period action")
	}
	if err := request.Validate(time.Now()); err != nil {
		return empty, errors.BadInput.Wrap(err, "Invalid period request")
	}
	instance, err := CollectionInstanceID()
	if err != nil {
		return empty, err
	}
	if instance != request.Instance {
		return empty, errors.HttpStatus(409).New("Period instance mismatch")
	}
	// Disabling admission must still allow receipt resolution and cancellation.
	if action == "start" && !JiraPeriodEnabled() {
		return empty, errors.HttpStatus(409).New("Jira period collection unavailable")
	}
	collectionReceiptLock.Lock()
	defer collectionReceiptLock.Unlock()
	var row models.PeriodRequest
	err = db.First(&row, dal.Where("request_id = ?", request.ID))
	if err == nil {
		if row.Instance != request.Instance || row.Revision != request.Revision || row.BlueprintID != request.Blueprint || row.ConnectionID != request.Connection || row.BoardID != request.Board || !row.From.Equal(request.From) || !row.Until.Equal(request.Until) {
			return empty, errors.HttpStatus(409).New("Period request identity conflict")
		}
	} else {
		if !db.IsErrorNotFound(err) {
			return empty, err
		}
		row = models.PeriodRequest{RequestID: request.ID, Instance: request.Instance, Revision: request.Revision, BlueprintID: request.Blueprint, ConnectionID: request.Connection, BoardID: request.Board, From: request.From, Until: request.Until, CreatedAt: time.Now().UTC()}
		if action != "start" {
			if err = db.Create(&row); err != nil {
				return empty, err
			}
		} else {
			release, e := sourcePipeline(request.Blueprint)
			if e != nil {
				return empty, e
			}
			defer release()
			bp, e := GetBlueprint(request.Blueprint, false)
			if e != nil {
				return empty, e
			}
			// This capability certifies only one Jira board, not a partially supported mixed plan.
			if !bp.Enable || bp.Mode != models.BLUEPRINT_MODE_NORMAL || len(bp.BeforePlan) != 0 || len(bp.AfterPlan) != 0 || len(bp.Connections) != 1 {
				return empty, errors.BadInput.New("Jira-only period blueprint required")
			}
			c := bp.Connections[0]
			if c.PluginName != "jira" || c.ConnectionId != request.Connection || len(c.Scopes) != 1 || c.Scopes[0].ScopeId != strconv.FormatUint(request.Board, 10) {
				return empty, errors.BadInput.New("Jira period scope mismatch")
			}
			plan := models.PipelinePlan{{&models.PipelineTask{Plugin: "jira", Subtasks: append([]string(nil), periodcoverage.JiraSubtasks...), Options: map[string]interface{}{"connectionId": request.Connection, "boardId": request.Board, periodcoverage.Option: request}}}}
			next := &models.NewPipeline{Name: bp.Name, BlueprintId: bp.ID, Labels: bp.Labels, Priority: bp.Priority, Plan: plan, SyncPolicy: models.SyncPolicy{TimeAfter: &request.From}}
			_, err = createDbPipelineWithReceipt(next, func(tx dal.Dal, id uint64) errors.Error { row.PipelineID = id; return tx.Create(&row) })
			if err != nil {
				return empty, err
			}
		}
	}
	result, err := observePeriodReceipt(row, request)
	if err != nil {
		return empty, err
	}
	if action == "cancel" && result.PipelineID > 0 && !result.Ended {
		if err = CancelReceiptPipeline(result.PipelineID); err != nil {
			return empty, err
		}
	}
	return result, nil
}

func observePeriodReceipt(row models.PeriodRequest, request periodcoverage.Request) (PeriodReceipt, errors.Error) {
	result := PeriodReceipt{Protocol: periodcoverage.Protocol, Request: request, PipelineID: row.PipelineID, State: "BOUND", Version: version.Version}
	if row.PipelineID == 0 {
		result.State = "RETIRED"
		return result, nil
	}
	p, err := GetDbPipeline(row.PipelineID)
	if err != nil {
		return result, err
	}
	if p.BlueprintId != request.Blueprint || p.FullSync || p.SkipCollectors || p.TimeAfter == nil || !p.TimeAfter.Equal(request.From) {
		return result, errors.HttpStatus(503).New("Period pipeline mismatch")
	}
	if p.FinishedAt == nil {
		return result, nil
	}
	switch p.Status {
	case models.TASK_FAILED, models.TASK_CANCELLED, models.TASK_PARTIAL, models.TASK_COMPLETED:
	default:
		return result, nil
	}
	var tasks []models.Task
	if err = db.All(&tasks, dal.Where("pipeline_id = ?", p.ID)); err != nil {
		return result, err
	}
	if p.TotalTasks != 1 || len(tasks) != 1 || tasks[0].Plugin != "jira" || tasks[0].FinishedAt == nil {
		return result, nil
	}
	task := tasks[0]
	switch task.Status {
	case models.TASK_FAILED, models.TASK_CANCELLED, models.TASK_PARTIAL, models.TASK_COMPLETED:
	default:
		return result, nil
	}
	result.Ended = true
	if p.Status != models.TASK_COMPLETED || task.Status != models.TASK_COMPLETED {
		return result, nil
	}
	var stages []models.Subtask
	if err = db.All(&stages, dal.Where("task_id = ?", task.ID)); err != nil {
		return result, err
	}
	required := map[string]bool{}
	for _, name := range periodcoverage.JiraSubtasks {
		required[name] = true
	}
	if len(stages) != len(required) {
		return result, nil
	}
	for _, stage := range stages {
		if !required[stage.Name] || stage.FinishedAt == nil || stage.IsFailed {
			return result, nil
		}
		delete(required, stage.Name)
		// Snapshot insertion precedes subtask success; journal failure must not certify it.
		n, e := db.Count(dal.From(&models.CollectionObservation{}), dal.Where("pipeline_id = ? AND task_id = ? AND subtask = ? AND event = ?", p.ID, task.ID, stage.Name, "SUBTASK_SUCCEEDED"))
		if e != nil {
			return result, e
		}
		if n != 1 {
			return result, nil
		}
	}
	if len(required) != 0 {
		return result, nil
	}
	var snapshot models.PeriodSnapshot
	if err = db.First(&snapshot, dal.Where("request_id = ?", row.RequestID)); err != nil {
		return result, err
	}
	if snapshot.PipelineID != p.ID || snapshot.TaskID != task.ID || snapshot.Contract != periodcoverage.Contract || snapshot.PayloadHash != periodcoverage.Hash([]byte(snapshot.Payload)) {
		return result, errors.HttpStatus(503).New("Period evidence mismatch")
	}
	result.Succeeded = true
	result.EvidenceID = snapshot.EvidenceID
	result.PayloadHash = snapshot.PayloadHash
	result.SourceHash = snapshot.SourceHash
	result.ConfigHash = snapshot.ConfigHash
	result.Snapshot = json.RawMessage(snapshot.Payload)
	return result, nil
}
