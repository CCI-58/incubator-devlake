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
	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/stretchr/testify/require"
)

func TestReceiptGithubObservationBinding(t *testing.T) {
	for _, scenario := range []string{"valid", "hash", "request", "instance", "pipeline", "task", "scope", "options", "period", "generation", "pending", "cancelled", "pipeline-cancelled", "missing-stage", "counts", "version", "time"} {
		t.Run(scenario, func(t *testing.T) {
			stamp := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
			since, finished := stamp.Add(-24*time.Hour), stamp.Add(time.Hour)
			receipt := CollectionReceipt{Instance: "11111111-1111-4111-8111-111111111111", Request: "22222222-2222-4222-8222-222222222222", Pipeline: 10, Blueprint: 159, Ended: true}
			task := models.Task{Plugin: "github_graphql", PipelineId: 10, Subtasks: githubfamilies.RequiredStages(), Options: map[string]interface{}{"connectionId": uint64(1), "githubId": int64(100), githubfamilies.Option: 1}, FinishedAt: &finished, Status: models.TASK_COMPLETED}
			task.ID, task.CreatedAt = 20, stamp
			pipeline := models.Pipeline{BlueprintId: 159, FinishedAt: &finished, Status: models.TASK_COMPLETED}
			pipeline.ID, pipeline.FullSync, pipeline.TimeAfter = 10, true, &since
			rawOptions, err := json.Marshal(task.Options)
			require.NoError(t, err)
			p := githubfamilies.ObservationPayload{Version: 1, Instance: receipt.Instance, Request: receipt.Request, Pipeline: 10, Task: 20, Connection: 1, RepositoryID: 100, Generation: 7,
				OptionsHash: fmt.Sprintf("%x", sha256.Sum256(rawOptions)), FullSync: true, RequestedSince: &since, From: since, Until: stamp, ListingDigest: strings.Repeat("a", 64), Listed: 2, Selected: 3, Unconfirmed: 1, PlannedSubtasks: append([]string(nil), task.Subtasks...)}
			row := githubfamilies.Observation{Task: 20, Instance: receipt.Instance, Request: receipt.Request, Pipeline: 10, Connection: 1, RepositoryID: 100, Generation: 7, RecordedAt: stamp.Add(time.Minute)}
			switch scenario {
			case "request":
				row.Request = "33333333-3333-4333-8333-333333333333"
			case "instance":
				row.Instance = "33333333-3333-4333-8333-333333333333"
			case "pipeline":
				task.PipelineId++
			case "task":
				row.Task++
			case "scope":
				p.RepositoryID++
			case "options":
				task.Options["githubId"] = 101
			case "period":
				p.From = p.From.Add(time.Hour)
			case "generation":
				row.Generation++
			case "pending":
				receipt.Ended = false
			case "cancelled":
				task.Status = models.TASK_CANCELLED
			case "pipeline-cancelled":
				pipeline.Status = models.TASK_CANCELLED
			case "missing-stage":
				task.Subtasks = task.Subtasks[:6]
				p.PlannedSubtasks = p.PlannedSubtasks[:6]
			case "counts":
				p.Unconfirmed = p.Selected + 1
			case "version":
				p.Version++
			case "time":
				row.RecordedAt = finished.Add(time.Second)
			}
			raw, err := json.Marshal(p)
			require.NoError(t, err)
			row.Payload, row.Hash = string(raw), fmt.Sprintf("%x", sha256.Sum256(raw))
			if scenario == "hash" {
				row.Hash = strings.Repeat("0", 64)
			}
			actual, validateErr := validateGithubObservation(row, task, pipeline, receipt)
			if scenario == "valid" {
				require.NoError(t, validateErr)
				require.Equal(t, p, actual)
			} else {
				require.Error(t, validateErr)
			}
		})
	}
}

func TestReceiptGithubObservationRejectsUnboundReadBeforeDatabase(t *testing.T) {
	_, err := ReadGithubFamilyObservations("invalid", "invalid", 0)
	require.Error(t, err)
	require.Equal(t, 400, err.GetType().GetHttpCode())
}

type githubObservationScopeFixture struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Instance     string
	Request      string
	Task         uint64
	Generation   uint64
}

func (githubObservationScopeFixture) TableName() string { return githubSnapshotScopeTable }

func TestReceiptGithubObservationReadMysql(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-collection-test-secret")
	g, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := g.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var database string
	require.NoError(t, g.Raw("SELECT DATABASE()").Scan(&database).Error)
	require.Equal(t, "lake_sourcecontrol_test", database)
	old, oldRes := db, basicRes
	db = dalgorm.NewDalgorm(g)
	basicRes = contextimpl.NewDefaultBasicRes(nil, nil, db)
	t.Cleanup(func() { db, basicRes = old, oldRes })
	tables := []interface{}{&models.Pipeline{}, &models.DbPipelineLabel{}, &models.Task{}, &models.Subtask{}, &collectionReceiptRow{}, &collectionInstance{}, &githubfamilies.Observation{}, &githubObservationScopeFixture{}, &models.CollectionObservation{}}
	require.NoError(t, g.Migrator().DropTable(tables...))
	require.NoError(t, g.AutoMigrate(tables...))
	t.Cleanup(func() {
		require.NoError(t, g.Migrator().DropTable(&githubObservationScopeFixture{}, &githubfamilies.Observation{}))
	})
	stamp := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	finished := stamp.Add(time.Hour)
	instance, request := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	require.NoError(t, g.Create(&collectionInstance{ID: 1, Instance: instance}).Error)
	require.NoError(t, g.Create(&collectionReceiptRow{Request: request, Blueprint: 159, Pipeline: 10}).Error)
	pipeline := models.Pipeline{BlueprintId: 159, Status: models.TASK_COMPLETED, TotalTasks: 26, FinishedAt: &finished}
	pipeline.ID, pipeline.CreatedAt, pipeline.FullSync = 10, stamp, true
	require.NoError(t, g.Create(&pipeline).Error)
	for id := uint64(1); id <= 26; id++ {
		task := models.Task{Plugin: "github_graphql", PipelineId: 10, PipelineRow: 1, PipelineCol: int(id), Status: models.TASK_COMPLETED, FinishedAt: &finished,
			Subtasks: githubfamilies.RequiredStages(), Options: map[string]interface{}{"connectionId": 1, "githubId": id, githubfamilies.Option: 1}}
		task.ID, task.CreatedAt = id, stamp
		require.NoError(t, g.Create(&task).Error)
		for i, name := range task.Subtasks {
			attempt := uuid.NewString()
			for j, event := range []string{"SUBTASK_STARTED", "SUBTASK_SUCCEEDED"} {
				require.NoError(t, g.Create(&models.CollectionObservation{FormatVersion: 1, ID: uuid.NewString(), AttemptID: attempt, PipelineID: 10, TaskID: id, Plugin: "github_graphql", Subtask: name, Event: event, FullSync: true, RecordedAt: stamp.Add(time.Duration(i*2+j) * time.Minute)}).Error)
			}
			require.NoError(t, g.Create(&models.Subtask{TaskID: id, Name: name, BeganAt: &stamp, FinishedAt: &finished}).Error)
		}
		options, e := json.Marshal(task.Options)
		require.NoError(t, e)
		p := githubfamilies.ObservationPayload{Version: 1, Instance: instance, Request: request, Pipeline: 10, Task: id, Connection: 1, RepositoryID: int64(id), Generation: 7,
			OptionsHash: fmt.Sprintf("%x", sha256.Sum256(options)), FullSync: true, From: time.Unix(0, 0).UTC(), Until: stamp, ListingDigest: strings.Repeat("a", 64), Listed: 2, Selected: 2, PlannedSubtasks: task.Subtasks}
		payload, e := json.Marshal(p)
		require.NoError(t, e)
		require.NoError(t, g.Create(&githubfamilies.Observation{Task: id, Instance: instance, Request: request, Pipeline: 10, Connection: 1, RepositoryID: int64(id), Generation: 7,
			Payload: string(payload), Hash: fmt.Sprintf("%x", sha256.Sum256(payload)), RecordedAt: stamp.Add(time.Minute)}).Error)
		require.NoError(t, g.Create(&githubObservationScopeFixture{Connection: 1, RepositoryID: int64(id), Instance: instance, Request: request, Task: id, Generation: 7}).Error)
	}
	require.NoError(t, g.Exec("DROP TABLE IF EXISTS _tool_github_job_snapshots").Error)
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_job_snapshots (connection BIGINT,repository_id BIGINT,run BIGINT,attempt INT,repository VARCHAR(255),state VARCHAR(40),observed_at DATETIME(3),complete_at DATETIME(3),next_probe DATETIME(3),persistent BOOLEAN,PRIMARY KEY(connection,repository_id,run,attempt))").Error)
	t.Cleanup(func() { require.NoError(t, g.Exec("DROP TABLE IF EXISTS _tool_github_job_snapshots").Error) })
	for _, name := range []string{"_tool_github_reprobe_targets", "_tool_github_run_work_items"} {
		require.NoError(t, g.Exec("DROP TABLE IF EXISTS "+name).Error)
	}
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_reprobe_targets(connection BIGINT,repository_id BIGINT,run BIGINT,attempt INT,repository VARCHAR(255),missing_last_unavailable DATETIME(3),next_probe DATETIME(3),missing_persistent BOOLEAN)").Error)
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_run_work_items(connection BIGINT,repository_id BIGINT,run_id BIGINT,selected BOOLEAN)").Error)
	t.Cleanup(func() {
		require.NoError(t, g.Exec("DROP TABLE IF EXISTS _tool_github_reprobe_targets,_tool_github_run_work_items").Error)
	})
	for run := 1; run <= 101; run++ {
		require.NoError(t, g.Exec("INSERT INTO _tool_github_job_snapshots VALUES(1,1,?,1,'owner/repo','SOURCE_UNAVAILABLE',?,?,?,true)", run, stamp, stamp, finished).Error)
	}
	gaps, gapErr := ReadGithubFamilyGaps(instance, request, 0, 0, 0)
	require.NoError(t, gapErr)
	require.Len(t, gaps.Items, 100)
	require.EqualValues(t, 1, gaps.NextTask)
	require.EqualValues(t, 100, gaps.NextRun)
	end, gapErr := ReadGithubFamilyGaps(instance, request, gaps.NextTask, gaps.NextRun, gaps.NextAttempt)
	require.NoError(t, gapErr)
	require.Len(t, end.Items, 1)
	require.EqualValues(t, 2, end.NextTask)
	require.NoError(t, RecheckGithubFamilyGap(instance, request, 1, 101, 1))
	end, gapErr = ReadGithubFamilyGaps(instance, request, 1, 100, 1)
	require.NoError(t, gapErr)
	require.True(t, end.Items[0].Persistent)
	require.Equal(t, stamp, *end.Items[0].CompleteAt)
	require.Equal(t, time.Unix(0, 0).UTC(), *end.Items[0].NextProbe, "recheck changes scheduling only")
	require.Error(t, RecheckGithubFamilyGap(instance, request, 2, 101, 1), "another task cannot recheck this repository")
	require.NoError(t, g.Model(&githubObservationScopeFixture{}).Where("repository_id=1").Update("generation", 8).Error)
	require.Error(t, RecheckGithubFamilyGap(instance, request, 1, 101, 1), "stale generation cannot schedule")
	require.NoError(t, g.Model(&githubObservationScopeFixture{}).Where("repository_id=1").Update("generation", 7).Error)
	// A persistent unknown identity is visible, pageable and recheckable without
	// pretending attempt zero is an actual GitHub snapshot.
	require.NoError(t, g.Exec("INSERT INTO _tool_github_reprobe_targets VALUES(1,1,102,0,'owner/repo',?,?,true)", stamp, finished).Error)
	require.NoError(t, g.Exec("INSERT INTO _tool_github_run_work_items VALUES(1,1,102,true)").Error)
	unknownPage, unknownErr := ReadGithubFamilyGaps(instance, request, 1, 101, 1)
	require.NoError(t, unknownErr)
	require.Len(t, unknownPage.Items, 1)
	require.Zero(t, unknownPage.Items[0].Attempt)
	require.True(t, unknownPage.Items[0].Persistent)
	require.Nil(t, unknownPage.Items[0].CompleteAt)
	require.Error(t, RecheckGithubFamilyGap(instance, request, 2, 102, 0))
	require.NoError(t, RecheckGithubFamilyGap(instance, request, 1, 102, 0))
	unknownPage, unknownErr = ReadGithubFamilyGaps(instance, request, 1, 101, 1)
	require.NoError(t, unknownErr)
	require.Equal(t, time.Unix(0, 0).UTC(), *unknownPage.Items[0].NextProbe)
	require.True(t, unknownPage.Items[0].Persistent)
	receiptPipelineWriters[10] = true
	_, readErr := ReadGithubFamilyObservations(instance, request, 0)
	delete(receiptPipelineWriters, 10)
	require.Error(t, readErr, "active writer must prevent observation read")
	first, readErr := ReadGithubFamilyObservations(instance, request, 0)
	require.NoError(t, readErr)
	require.True(t, first.Receipt.Ended)
	require.True(t, first.Receipt.Succeeded)
	require.Len(t, first.Items, 25)
	require.Equal(t, uint64(25), first.NextTask)
	require.True(t, first.Items[0].GenerationCurrent)
	require.Len(t, first.Items[0].Execution, 7)
	last, readErr := ReadGithubFamilyObservations(instance, request, first.NextTask)
	require.NoError(t, readErr)
	require.Len(t, last.Items, 1)
	require.Equal(t, uint64(26), last.Items[0].Task)
	require.Zero(t, last.NextTask)
	require.Zero(t, last.UnsuccessfulTasks)
	// Failures outside the observation page/plugin must not disappear from diagnostics.
	for _, plugin := range []string{"github_graphql", "jira", "sonarqube"} {
		extra := models.Task{Plugin: plugin, PipelineId: 10, Status: models.TASK_FAILED, FinishedAt: &finished}
		require.NoError(t, g.Create(&extra).Error)
		require.NoError(t, g.Model(&models.Pipeline{}).Where("id=?", 10).Updates(map[string]interface{}{"status": models.TASK_FAILED, "total_tasks": 27}).Error)
		mixed, mixedErr := ReadGithubFamilyObservations(instance, request, 25)
		require.NoError(t, mixedErr)
		require.EqualValues(t, 1, mixed.UnsuccessfulTasks)
		require.False(t, mixed.Receipt.Succeeded)
		require.Len(t, mixed.Items, 1)
		require.NoError(t, g.Delete(&extra).Error)
	}
	require.NoError(t, g.Model(&models.Pipeline{}).Where("id=?", 10).Updates(map[string]interface{}{"status": models.TASK_COMPLETED, "total_tasks": 26}).Error)

	require.NoError(t, g.Model(&githubObservationScopeFixture{}).Where("repository_id=?", 26).Update("generation", 8).Error)
	stale, readErr := ReadGithubFamilyObservations(instance, request, 25)
	require.NoError(t, readErr)
	require.False(t, stale.Items[0].GenerationCurrent)
	require.Equal(t, last.Items[0].Payload, stale.Items[0].Payload, "current scope cannot rewrite historical observation")
	require.NoError(t, g.Model(&collectionReceiptRow{}).Where("request=?", request).Update("cancel_requested", true).Error)
	_, readErr = ReadGithubFamilyObservations(instance, request, 0)
	require.Error(t, readErr)
	require.NoError(t, g.Model(&collectionReceiptRow{}).Where("request=?", request).Update("cancel_requested", false).Error)
	require.NoError(t, g.Model(&githubfamilies.Observation{}).Where("task=?", 26).Update("hash", strings.Repeat("0", 64)).Error)
	_, readErr = ReadGithubFamilyObservations(instance, request, 25)
	require.Error(t, readErr, "corruption must not return partial evidence")

	// Real staged failure: the family finalizer fails, then receipt finalization
	// closes unstarted DORA/refdiff tasks. Only the source failure is diagnostic.
	var incomplete githubfamilies.Observation
	require.NoError(t, g.First(&incomplete, "task=?", 26).Error)
	var outcome githubfamilies.ObservationPayload
	require.NoError(t, json.Unmarshal([]byte(incomplete.Payload), &outcome))
	outcome.Unconfirmed = 1
	frozen, marshalErr := json.Marshal(outcome)
	require.NoError(t, marshalErr)
	require.NoError(t, g.Model(&incomplete).Updates(map[string]interface{}{
		"payload": string(frozen), "hash": fmt.Sprintf("%x", sha256.Sum256(frozen)),
	}).Error)
	require.NoError(t, g.Model(&githubObservationScopeFixture{}).Where("repository_id=?", 26).Update("generation", 7).Error)
	require.NoError(t, g.Model(&models.Task{}).Where("id=?", 26).Update("status", models.TASK_FAILED).Error)
	require.NoError(t, g.Model(&models.Subtask{}).Where("task_id=? AND name=?", 26, githubfamilies.Finalizer).Update("is_failed", true).Error)
	var failedEvent models.CollectionObservation
	require.NoError(t, g.First(&failedEvent, "task_id=? AND subtask=? AND event=?", 26, githubfamilies.Finalizer, "SUBTASK_SUCCEEDED").Error)
	require.NoError(t, g.Model(&failedEvent).Update("event", "SUBTASK_FAILED").Error)
	failedEvent.ID, failedEvent.Event = uuid.NewString(), "SUBTASK_SOURCE_INCOMPLETE"
	require.NoError(t, g.Create(&failedEvent).Error)
	downstream := []models.Task{
		{Plugin: "dora", PipelineId: 10, PipelineRow: 2, PipelineCol: 1, Status: models.TASK_CREATED},
		{Plugin: "refdiff", PipelineId: 10, PipelineRow: 3, PipelineCol: 1, Status: models.TASK_CREATED},
	}
	require.NoError(t, g.Create(&downstream).Error)
	require.NoError(t, g.Model(&models.Pipeline{}).Where("id=?", 10).Updates(map[string]interface{}{"status": models.TASK_FAILED, "total_tasks": 28}).Error)
	staged, stagedErr := ReadGithubFamilyObservations(instance, request, 25)
	require.NoError(t, stagedErr)
	require.EqualValues(t, 1, staged.UnsuccessfulTasks)
	require.True(t, staged.Receipt.Ended)
	require.False(t, staged.Receipt.Succeeded)
	require.True(t, staged.Items[0].GenerationCurrent)
	require.NotEmpty(t, staged.Items[0].Execution[6].SourceIncomplete)
	for _, task := range downstream {
		var closed models.Task
		require.NoError(t, g.First(&closed, task.ID).Error)
		require.Equal(t, models.TASK_CANCELLED, closed.Status)
		require.Equal(t, receiptNotStartedMessage, closed.Message)
		require.Nil(t, closed.BeganAt)
	}
	// Real same-stage failures and cancellations with execution evidence still count.
	for _, status := range []string{models.TASK_FAILED, models.TASK_CANCELLED} {
		extra := models.Task{Plugin: "jira", PipelineId: 10, PipelineRow: 1, PipelineCol: 27,
			Status: status, BeganAt: &stamp, FinishedAt: &finished, Message: receiptNotStartedMessage}
		require.NoError(t, g.Create(&extra).Error)
		require.NoError(t, g.Model(&models.Pipeline{}).Where("id=?", 10).Update("total_tasks", 29).Error)
		mixed, mixedErr := ReadGithubFamilyObservations(instance, request, 25)
		require.NoError(t, mixedErr)
		require.EqualValues(t, 2, mixed.UnsuccessfulTasks)
		require.NoError(t, g.Delete(&extra).Error)
	}
	require.NoError(t, g.Model(&models.Pipeline{}).Where("id=?", 10).Update("total_tasks", 28).Error)
	require.NoError(t, g.Create(&models.Subtask{TaskID: downstream[0].ID, Name: "unexpected", BeganAt: &stamp, FinishedAt: &finished}).Error)
	withSubtask, withSubtaskErr := ReadGithubFamilyObservations(instance, request, 25)
	require.NoError(t, withSubtaskErr)
	require.EqualValues(t, 2, withSubtask.UnsuccessfulTasks, "subtask evidence prevents unstarted exclusion")
	require.NoError(t, g.Model(&collectionReceiptRow{}).Where("request=?", request).Update("cancel_requested", true).Error)
	_, readErr = ReadGithubFamilyObservations(instance, request, 25)
	require.Error(t, readErr, "user cancellation remains rejected")
}
