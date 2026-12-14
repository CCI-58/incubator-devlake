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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
)

// GithubFamilyObservationView exposes an immutable collector outcome, never
// permission to calculate metrics. GenerationCurrent is a point-in-time generation check;
// the CCI consumer must recheck it under its existing calculation/source fence.
type GithubFamilyObservationView struct {
	Task              uint64                       `json:"task"`
	Hash              string                       `json:"hash"`
	Payload           string                       `json:"payload"`
	RecordedAt        time.Time                    `json:"recordedAt"`
	GenerationCurrent bool                         `json:"generationCurrent"`
	Execution         []GithubFamilyStageExecution `json:"execution"`
}

type GithubFamilyObservationPage struct {
	UnsuccessfulTasks int64                         `json:"unsuccessfulTasks"`
	Protocol          int                           `json:"protocol"`
	Receipt           CollectionReceipt             `json:"receipt"`
	Items             []GithubFamilyObservationView `json:"items"`
	NextTask          uint64                        `json:"nextTask"`
}

// ReadGithubFamilyObservations never starts a collection or invents a receipt.
// Only drained, terminal requests may expose outcomes. An empty page is not
// evidence that every task succeeded: the caller must match the actual plan,
// subtask journal (including typed incomplete events), and metric dependencies.
func ReadGithubFamilyObservations(instance, request string, after uint64) (GithubFamilyObservationPage, errors.Error) {
	return readGithubFamilyObservations(instance, request, after, 25)
}

func readGithubFamilyObservations(instance, request string, after uint64, limit int) (GithubFamilyObservationPage, errors.Error) {
	var empty GithubFamilyObservationPage
	if limit < 1 || limit > 25 {
		return empty, errors.BadInput.New("invalid observation page size")
	}
	if !receiptIDPattern.MatchString(request) || !receiptIDPattern.MatchString(instance) {
		return empty, errors.BadInput.New("invalid GitHub observation identity")
	}
	currentInstance, err := CollectionInstanceID()
	if err != nil {
		return empty, err
	}
	if currentInstance != instance {
		return empty, errors.HttpStatus(409).New("GitHub observation instance changed")
	}
	var row collectionReceiptRow
	if err := db.First(&row, dal.Where("request=?", request)); err != nil {
		return empty, err
	}
	if row.Pipeline == 0 || row.CancelRequested {
		return empty, errors.HttpStatus(409).New("GitHub observation request is retired or cancelled")
	}
	receipt, err := observeCollectionReceipt(row)
	if err != nil {
		return empty, err
	}
	if !receipt.Ended {
		return empty, errors.HttpStatus(409).New("GitHub observation writers have not stopped")
	}
	if !db.HasTable(&githubfamilies.Observation{}) {
		return empty, errors.HttpStatus(409).New("GitHub observations are unavailable")
	}
	pipeline, err := GetDbPipeline(row.Pipeline)
	if err != nil {
		return empty, err
	}
	if pipeline.Status == models.TASK_CANCELLED {
		return empty, errors.HttpStatus(409).New("GitHub observation pipeline was cancelled")
	}
	var records []githubfamilies.Observation
	if err := db.All(&records, dal.Where("request=? AND task>?", request, after), dal.Orderby("task ASC"), dal.Limit(limit+1)); err != nil {
		return empty, err
	}
	// Count independent failures across the drained pipeline, not only this page.
	// Downstream tasks closed by receipt finalization without ever starting are
	// consequences of the preceding failure. Excluding them is diagnostic only:
	// it does not prove downstream execution or permit metric publication.
	unsuccessful, err := db.Count(dal.From(&models.Task{}), dal.Where(`
        pipeline_id=?
        AND NOT (status=? AND began_at IS NULL AND COALESCE(message,'')=?
            AND NOT EXISTS (SELECT 1 FROM _devlake_subtasks s WHERE s.task_id=_devlake_tasks.id))
        AND (status<>?
            OR NOT EXISTS (SELECT 1 FROM _devlake_subtasks s WHERE s.task_id=_devlake_tasks.id)
            OR EXISTS (SELECT 1 FROM _devlake_subtasks s WHERE s.task_id=_devlake_tasks.id
                AND (s.is_failed IS NULL OR s.is_failed<>0)))`,
		row.Pipeline, models.TASK_CANCELLED, receiptNotStartedMessage, models.TASK_COMPLETED))
	if err != nil {
		return empty, err
	}
	result := GithubFamilyObservationPage{Protocol: 1, Receipt: receipt, Items: []GithubFamilyObservationView{}, UnsuccessfulTasks: unsuccessful}
	size := 0
	for i, record := range records {
		if i == limit || size+len(record.Payload) > 1024*1024 {
			if len(result.Items) == 0 {
				return empty, errors.HttpStatus(503).New("GitHub observation exceeds read limit")
			}
			result.NextTask = result.Items[len(result.Items)-1].Task
			break
		}
		var task models.Task
		if err := db.First(&task, dal.Where("id=?", record.Task)); err != nil {
			return empty, err
		}
		payload, err := validateGithubObservation(record, task, *pipeline, receipt)
		if err != nil {
			return empty, err
		}
		execution, err := readGithubFamilyJournal(task, payload)
		if err != nil {
			return empty, err
		}
		var scope struct {
			Instance   string
			Request    string
			Task       uint64
			Generation uint64
		}
		if err := db.First(&scope, dal.From(githubSnapshotScopeTable), dal.Where("connection=? AND repository_id=?", record.Connection, record.RepositoryID)); err != nil {
			return empty, err
		}
		result.Items = append(result.Items, GithubFamilyObservationView{Task: record.Task, Hash: record.Hash,
			Payload: record.Payload, RecordedAt: record.RecordedAt, Execution: execution,
			GenerationCurrent: scope.Instance == record.Instance && scope.Request == record.Request && scope.Task == record.Task && scope.Generation == record.Generation})
		size += len(record.Payload)
	}
	return result, nil
}

func validateGithubObservation(record githubfamilies.Observation, task models.Task, pipeline models.Pipeline, receipt CollectionReceipt) (githubfamilies.ObservationPayload, errors.Error) {
	var p githubfamilies.ObservationPayload
	invalid := func() (githubfamilies.ObservationPayload, errors.Error) {
		return p, errors.HttpStatus(503).New("GitHub observation binding is unconfirmed")
	}
	if len(record.Payload) == 0 || len(record.Payload) > 65536 || record.Hash != fmt.Sprintf("%x", sha256.Sum256([]byte(record.Payload))) || json.Unmarshal([]byte(record.Payload), &p) != nil {
		return invalid()
	}
	if p.Version != 1 || !receipt.Ended || record.Instance != receipt.Instance || record.Request != receipt.Request || record.Pipeline != receipt.Pipeline ||
		task.ID != record.Task || task.PipelineId != receipt.Pipeline || task.Plugin != "github_graphql" || task.FinishedAt == nil ||
		pipeline.ID != receipt.Pipeline || pipeline.BlueprintId != receipt.Blueprint || pipeline.FinishedAt == nil || pipeline.SkipCollectors ||
		record.Task != p.Task || record.Pipeline != p.Pipeline || record.Instance != p.Instance || record.Request != p.Request ||
		record.Connection != p.Connection || record.RepositoryID != p.RepositoryID || record.Generation != p.Generation ||
		record.RecordedAt.IsZero() || record.RecordedAt.Before(task.CreatedAt) || record.RecordedAt.After(*task.FinishedAt) {
		return invalid()
	}
	if (task.Status != models.TASK_COMPLETED && task.Status != models.TASK_FAILED) ||
		(pipeline.Status != models.TASK_COMPLETED && pipeline.Status != models.TASK_FAILED) {
		return invalid()
	}
	raw, err := json.Marshal(task.Options)
	if err != nil || p.OptionsHash != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		return invalid()
	}
	var options githubSnapshotTask
	if json.Unmarshal(raw, &options) != nil || options.Version != 1 || options.Connection != record.Connection || options.Repository != record.RepositoryID || options.Connection == 0 || options.Repository <= 0 {
		return invalid()
	}
	from := time.Unix(0, 0).UTC()
	if pipeline.TimeAfter != nil {
		from = pipeline.TimeAfter.UTC().Truncate(time.Second)
		if from.Before(*pipeline.TimeAfter) {
			from = from.Add(time.Second)
		}
	}
	sameSince := p.RequestedSince == nil && pipeline.TimeAfter == nil || p.RequestedSince != nil && pipeline.TimeAfter != nil && p.RequestedSince.Equal(*pipeline.TimeAfter)
	if p.FullSync != pipeline.FullSync || !sameSince || !p.From.Equal(from) || !p.Until.Equal(task.CreatedAt.UTC().Truncate(time.Second)) || !p.From.Before(p.Until) ||
		len(p.ListingDigest) != 64 || p.Listed < 0 || p.Selected < p.Listed || p.UnknownDateCount < 0 || p.Unconfirmed < p.UnknownDateCount || p.Unconfirmed > p.Selected+p.UnknownDateCount ||
		!reflect.DeepEqual(p.PlannedSubtasks, task.Subtasks) {
		return invalid()
	}
	selected := map[string]bool{}
	for _, name := range task.Subtasks {
		if selected[name] {
			return invalid()
		}
		selected[name] = true
	}
	for _, name := range githubfamilies.RequiredStages() {
		if !selected[name] {
			return invalid()
		}
	}
	return p, nil
}
