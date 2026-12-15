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
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
)

// GithubFamilyStageExecution binds the latest invocation to immutable journal
// events. It certifies this task only, never downstream tasks or metric coverage.
type GithubFamilyStageExecution struct {
	Name             string `json:"name"`
	Attempt          string `json:"attempt"`
	Started          string `json:"started"`
	Finished         string `json:"finished"`
	SourceIncomplete string `json:"sourceIncomplete,omitempty"`
}

func readGithubFamilyJournal(task models.Task, payload githubfamilies.ObservationPayload) ([]GithubFamilyStageExecution, errors.Error) {
	var stages []models.Subtask
	if err := db.All(&stages, dal.Where("task_id=?", task.ID), dal.Limit(1001)); err != nil {
		return nil, err
	}
	var events []models.CollectionObservation
	if err := db.All(&events, dal.Where("task_id=? AND event LIKE ?", task.ID, "SUBTASK_%"), dal.Limit(6001)); err != nil {
		return nil, err
	}
	return validateGithubFamilyJournal(task, payload, stages, events)
}

func validateGithubFamilyJournal(task models.Task, payload githubfamilies.ObservationPayload, stages []models.Subtask, events []models.CollectionObservation) ([]GithubFamilyStageExecution, errors.Error) {
	invalid := func() ([]GithubFamilyStageExecution, errors.Error) {
		return nil, errors.HttpStatus(503).New("GitHub task execution is unconfirmed")
	}
	if task.ID != payload.Task || task.PipelineId != payload.Pipeline || task.Plugin != "github_graphql" || task.FinishedAt == nil ||
		len(stages) == 0 || len(stages) > 1000 || len(events) == 0 || len(events) > 6000 || len(stages) != len(payload.PlannedSubtasks) {
		return invalid()
	}
	incomplete := payload.Unconfirmed > 0
	if (incomplete && task.Status != models.TASK_FAILED) || (!incomplete && task.Status != models.TASK_COMPLETED) {
		return invalid()
	}
	actual := map[string]models.Subtask{}
	for _, stage := range stages {
		if _, exists := actual[stage.Name]; exists {
			return invalid()
		}
		if stage.TaskID != task.ID || stage.BeganAt == nil || stage.FinishedAt == nil || stage.FinishedAt.Before(*stage.BeganAt) || stage.FinishedAt.After(*task.FinishedAt) ||
			stage.IsFailed != (incomplete && stage.Name == githubfamilies.Finalizer) {
			return invalid()
		}
		actual[stage.Name] = stage
	}
	type invocation struct{ start, finish, gap *models.CollectionObservation }
	attempts := map[string]*invocation{}
	ids := map[string]bool{}
	for i := range events {
		event := &events[i]
		_, exists := actual[event.Subtask]
		sameSince := event.RequestedSince == nil && payload.RequestedSince == nil || event.RequestedSince != nil && payload.RequestedSince != nil && event.RequestedSince.Equal(*payload.RequestedSince)
		if !exists || event.FormatVersion != 1 || event.TaskID != task.ID || event.PipelineID != task.PipelineId || event.Plugin != task.Plugin ||
			!receiptIDPattern.MatchString(event.ID) || !receiptIDPattern.MatchString(event.AttemptID) || ids[event.ID] || event.HelperID != "" ||
			event.FullSync != payload.FullSync || !sameSince || event.RecordedAt.Before(task.CreatedAt) || event.RecordedAt.After(*task.FinishedAt) {
			return invalid()
		}
		ids[event.ID] = true
		invocationKey := event.Subtask + ":" + event.AttemptID
		v := attempts[invocationKey]
		if v == nil {
			v = &invocation{}
			attempts[invocationKey] = v
		}
		switch event.Event {
		case "SUBTASK_STARTED":
			if v.start != nil {
				return invalid()
			}
			v.start = event
		case "SUBTASK_SUCCEEDED", "SUBTASK_FAILED":
			if v.finish != nil {
				return invalid()
			}
			v.finish = event
		case "SUBTASK_SOURCE_INCOMPLETE":
			if v.gap != nil {
				return invalid()
			}
			v.gap = event
		default:
			return invalid()
		}
	}
	latest := map[string]*invocation{}
	latestStarts := map[string]int{}
	for _, v := range attempts {
		if v.start == nil {
			return invalid()
		}
		if v.finish != nil && v.finish.RecordedAt.Before(v.start.RecordedAt) {
			return invalid()
		}
		if v.gap != nil && (v.finish == nil || v.finish.Event != "SUBTASK_FAILED" || v.gap.RecordedAt.Before(v.finish.RecordedAt)) {
			return invalid()
		}
		previous := latest[v.start.Subtask]
		// Millisecond timestamps may tie across distinct retries. Do not invent an
		// ordering from UUIDs when the latest invocation cannot be established.
		if previous != nil && previous.start.RecordedAt.Equal(v.start.RecordedAt) {
			latestStarts[v.start.Subtask]++
		}
		if previous == nil || previous.start.RecordedAt.Before(v.start.RecordedAt) {
			latest[v.start.Subtask] = v
			latestStarts[v.start.Subtask] = 1
		}
	}
	result := make([]GithubFamilyStageExecution, 0, len(stages))
	seen := map[string]bool{}
	var lastFinished time.Time
	for _, name := range payload.PlannedSubtasks {
		if seen[name] {
			return invalid()
		}
		seen[name] = true
		stage, exists := actual[name]
		v := latest[name]
		if !exists || v == nil || latestStarts[name] != 1 || v.finish == nil || v.start.RecordedAt.Before(*stage.BeganAt) || v.finish.RecordedAt.After(*stage.FinishedAt) {
			return invalid()
		}
		gap := incomplete && name == githubfamilies.Finalizer
		if gap && (v.finish.Event != "SUBTASK_FAILED" || v.gap == nil) || !gap && (v.finish.Event != "SUBTASK_SUCCEEDED" || v.gap != nil) {
			return invalid()
		}
		proof := GithubFamilyStageExecution{Name: name, Attempt: v.start.AttemptID, Started: v.start.ID, Finished: v.finish.ID}
		if gap {
			if v.gap.RecordedAt.After(*stage.FinishedAt) {
				return invalid()
			}
			proof.SourceIncomplete = v.gap.ID
		}
		if name != githubfamilies.Finalizer && v.finish.RecordedAt.After(lastFinished) {
			lastFinished = v.finish.RecordedAt
		}
		result = append(result, proof)
	}
	final := latest[githubfamilies.Finalizer]
	if final == nil || final.start.RecordedAt.Before(lastFinished) {
		return invalid()
	}
	return result, nil
}
