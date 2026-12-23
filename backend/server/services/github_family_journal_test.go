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
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func githubJournalFixture(incomplete bool) (models.Task, githubfamilies.ObservationPayload, []models.Subtask, []models.CollectionObservation) {
	stamp := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	done := stamp.Add(time.Hour)
	task := models.Task{Plugin: "github_graphql", PipelineId: 10, Status: models.TASK_COMPLETED, FinishedAt: &done}
	task.ID, task.CreatedAt = 20, stamp
	p := githubfamilies.ObservationPayload{Task: 20, Pipeline: 10, FullSync: true, PlannedSubtasks: githubfamilies.RequiredStages()}
	if incomplete {
		task.Status = models.TASK_FAILED
		p.Unconfirmed = 1
	}
	var stages []models.Subtask
	var events []models.CollectionObservation
	for i, name := range p.PlannedSubtasks {
		begin, end := stamp.Add(time.Duration(i*3)*time.Second), stamp.Add(time.Duration(i*3+2)*time.Second)
		failed := incomplete && name == githubfamilies.Finalizer
		stages = append(stages, models.Subtask{TaskID: 20, Name: name, BeganAt: &begin, FinishedAt: &end, IsFailed: failed})
		names := []string{"SUBTASK_STARTED", "SUBTASK_SUCCEEDED"}
		if failed {
			names = []string{"SUBTASK_STARTED", "SUBTASK_FAILED", "SUBTASK_SOURCE_INCOMPLETE"}
		}
		attempt := uuid.NewString()
		for j, event := range names {
			events = append(events, models.CollectionObservation{ID: uuid.NewString(), FormatVersion: 1, AttemptID: attempt, PipelineID: 10, TaskID: 20, Plugin: "github_graphql", Subtask: name, Event: event, FullSync: true, RecordedAt: begin.Add(time.Duration(j) * time.Second)})
		}
	}
	return task, p, stages, events
}

func TestReceiptGithubFamilyJournalBinding(t *testing.T) {
	for _, incomplete := range []bool{false, true} {
		task, p, stages, events := githubJournalFixture(incomplete)
		result, err := validateGithubFamilyJournal(task, p, stages, events)
		require.NoError(t, err)
		require.Len(t, result, 7)
		require.Equal(t, incomplete, result[6].SourceIncomplete != "")
	}
	for _, scenario := range []string{"no-marker", "ordinary-failure", "other-attempt", "other-pipeline", "other-period", "missing-stage", "duplicate-stage", "future-event", "retry-crash", "ambiguous-retry", "helper-only", "incorrect-actual-status", "wrong-task-state", "finalizer-first", "duplicate-event"} {
		t.Run(scenario, func(t *testing.T) {
			task, p, stages, events := githubJournalFixture(true)
			switch scenario {
			case "no-marker":
				events = events[:len(events)-1]
			case "ordinary-failure":
				events[1].Event = "SUBTASK_FAILED"
			case "other-attempt":
				events[len(events)-1].AttemptID = uuid.NewString()
			case "other-pipeline":
				events[0].PipelineID++
			case "other-period":
				events[0].FullSync = false
			case "missing-stage":
				stages = stages[1:]
			case "duplicate-stage":
				stages[1] = stages[0]
			case "future-event":
				events[0].RecordedAt = task.FinishedAt.Add(time.Hour)
			case "retry-crash", "ambiguous-retry":
				e := events[0]
				e.ID, e.AttemptID = uuid.NewString(), uuid.NewString()
				if scenario == "retry-crash" {
					e.RecordedAt = e.RecordedAt.Add(time.Millisecond)
				}
				events = append(events, e)
			case "helper-only":
				events[1].Event = "HELPER_SUCCEEDED"
			case "incorrect-actual-status":
				stages[6].IsFailed = false
			case "wrong-task-state":
				task.Status = models.TASK_COMPLETED
			case "finalizer-first":
				for i := range events {
					if events[i].Subtask == githubfamilies.Finalizer {
						events[i].RecordedAt = task.CreatedAt
					}
				}
				stages[6].BeganAt = &task.CreatedAt
			case "duplicate-event":
				events = append(events, events[0])
			}
			_, err := validateGithubFamilyJournal(task, p, stages, events)
			require.Error(t, err)
		})
	}
}

func TestReceiptGithubFamilyJournalIgnoresAmbiguousOlderStartsAfterVerifiedRetry(t *testing.T) {
	task, p, stages, events := githubJournalFixture(false)
	first := events[0]
	for i := 0; i < 2; i++ {
		older := first
		older.ID, older.AttemptID = uuid.NewString(), uuid.NewString()
		events = append(events, older)
	}
	events[0].RecordedAt = events[0].RecordedAt.Add(time.Second)
	events[1].RecordedAt = events[1].RecordedAt.Add(time.Second)
	// Map iteration order cannot decide whether the uniquely newest attempt is
	// usable. Older crash attempts do not acquire a synthetic completion event.
	for i := 0; i < 100; i++ {
		proof, err := validateGithubFamilyJournal(task, p, stages, events)
		require.NoError(t, err)
		require.Equal(t, first.AttemptID, proof[0].Attempt)
	}
}

// 変更理由: 完全性ゲート除去後の新形式を検証。TASK_COMPLETED・全ステージ成功・marker 無しなら
// unconfirmed>0 でも受理する。
func TestReceiptGithubFamilyJournalAcceptsCompletedWithUnconfirmed(t *testing.T) {
	task, p, stages, events := githubJournalFixture(false)
	p.Unconfirmed = 5
	result, err := validateGithubFamilyJournal(task, p, stages, events)
	require.NoError(t, err)
	require.Len(t, result, 7)
	require.Empty(t, result[6].SourceIncomplete, "new form carries no source-incomplete marker on the finalizer")
}

// 変更理由: 後方互換(A)の束ね整合ガード。通常失敗や「COMPLETED と失敗/marker の混在」を
// 有効な観測として通さないことを担保する。
func TestReceiptGithubFamilyJournalDualAcceptGuards(t *testing.T) {
	t.Run("ordinary-failure-zero-unconfirmed", func(t *testing.T) {
		task, p, stages, events := githubJournalFixture(true)
		p.Unconfirmed = 0 // unconfirmed==0 の FAILED は通常失敗であり source-incomplete ではない
		_, err := validateGithubFamilyJournal(task, p, stages, events)
		require.Error(t, err)
	})
	t.Run("completed-with-failed-finalizer", func(t *testing.T) {
		task, p, stages, events := githubJournalFixture(true)
		task.Status = models.TASK_COMPLETED // COMPLETED なのに finalizer が失敗/marker 付き
		_, err := validateGithubFamilyJournal(task, p, stages, events)
		require.Error(t, err)
	})
	t.Run("completed-unconfirmed-with-stray-marker", func(t *testing.T) {
		task, p, stages, events := githubJournalFixture(false)
		p.Unconfirmed = 2
		last := events[len(events)-1] // finalizer の SUBTASK_SUCCEEDED
		last.ID, last.Event = uuid.NewString(), "SUBTASK_SOURCE_INCOMPLETE"
		events = append(events, last) // 新形式に紛れ込んだ marker は弾く
		_, err := validateGithubFamilyJournal(task, p, stages, events)
		require.Error(t, err)
	})
}
