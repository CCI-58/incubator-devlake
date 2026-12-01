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

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	coremodels "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/domainlayer/ticket"
	"github.com/apache/incubator-devlake/core/models/migrationscripts"
	"github.com/apache/incubator-devlake/core/periodcoverage"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/core/runner"
	"github.com/apache/incubator-devlake/helpers/e2ehelper"
	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/plugins/jira/impl"
	"github.com/apache/incubator-devlake/plugins/jira/models"
	"github.com/apache/incubator-devlake/plugins/jira/tasks"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// This fixture serves source HTTP responses; it never seeds tool/raw/domain issue
// records or a calculated metric. The production collector/extractor/converter
// must produce 1440 and 4320 minute facts from created/resolution timestamps.
func TestPeriodActualJiraAcquisition(t *testing.T) {
	dalgorm.Init(strings.Repeat("1", 32))
	tester := e2ehelper.NewDataFlowTester(t, "jira", impl.Jira{})
	basic := runner.CreateBasicRes(tester.Cfg, tester.Log, tester.Db)
	// Unlike CSV dataflow tests, the HTTP collector also needs connection and
	// task tables. Seed schema/configuration only, never issue result records.
	require.NoError(t, tester.Db.AutoMigrate(
		&models.JiraConnection{}, &models.JiraIssueField{}, &models.JiraIssueType{},
		&models.JiraIssue{}, &models.JiraBoardIssue{}, &models.JiraSprintIssue{},
		&models.JiraIssueComment{}, &models.JiraIssueChangelogs{}, &models.JiraIssueChangelogItems{},
		&models.JiraWorklog{}, &models.JiraAccount{}, &models.JiraIssueLabel{}, &models.JiraIssueRelationship{},
		&models.JiraBoard{}, &models.JiraStatus{}, &ticket.Board{}, &coremodels.Pipeline{}, &coremodels.Subtask{},
		&ticket.Issue{}, &ticket.IssueAssignee{}, &ticket.BoardIssue{}, &coremodels.Task{},
		&coremodels.CollectorLatestState{}, &coremodels.SubtaskState{}, &coremodels.CollectionObservation{},
	))
	var migrated bool
	for _, migration := range migrationscripts.All() {
		if migration.Version() == 20261201000001 {
			require.NoError(t, migration.Up(basic))
			migrated = true
		}
	}
	require.True(t, migrated, "period migration must be registered")
	const connection = uint64(921)
	const board = uint64(922)
	r := periodcoverage.Request{ID: uuid.NewString(), Instance: uuid.NewString(), Revision: uuid.NewString(),
		Blueprint: 923, Connection: connection, Board: board,
		From: time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)}
	issue := func(id, created, resolved string) map[string]interface{} {
		return map[string]interface{}{"id": id, "key": "PER-" + id, "self": "https://jira.invalid/rest/api/2/issue/" + id,
			"fields": map[string]interface{}{"created": created, "updated": resolved, "resolutiondate": resolved,
				"summary": "period fixture", "issuetype": map[string]interface{}{"id": "1", "name": "Bug"},
				"status":  map[string]interface{}{"id": "6", "name": "Closed", "statusCategory": map[string]interface{}{"key": "done"}},
				"project": map[string]interface{}{"id": "7", "name": "Period"}},
			"changelog": map[string]interface{}{"total": 0, "histories": []interface{}{}}}
	}
	rows := []map[string]interface{}{
		issue("931", "2026-11-15T00:00:00.000+0000", "2026-11-16T00:00:00.000+0000"),
		issue("932", "2026-11-16T00:00:00.000+0000", "2026-11-19T00:00:00.000+0000"),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/api/2/serverInfo":
			fmt.Fprint(w, `{"deploymentType":"Server","version":"9.0.0"}`)
		case "/api/2/status":
			fmt.Fprint(w, `[{"id":"6","name":"Closed","statusCategory":{"key":"done"}}]`)
		case "/agile/1.0/board/922":
			fmt.Fprint(w, `{"id":922,"name":"Period","type":"scrum","self":"https://jira.invalid/board/922"}`)
		case "/api/2/myself", "/api/2/user":
			fmt.Fprint(w, `{"timeZone":"UTC"}`)
		case "/agile/1.0/board/922/issue", "/agile/1.0/board/923/issue":
			if req.URL.Query().Get("jql") != "ORDER BY created ASC" && req.URL.Query().Get("jql") != "resolutiondate >= '2026/11/16 00:00' AND resolutiondate < '2026/11/21 00:00' ORDER BY created ASC, id ASC" {
				w.WriteHeader(400)
				return
			}
			pageRows := rows
			if req.URL.Path == "/agile/1.0/board/923/issue" {
				pageRows = []map[string]interface{}{issue("933", "2026-11-15T00:00:00.000+0000", "2026-11-16T00:00:00.000+0000")}
			}
			offset, _ := strconv.Atoi(req.URL.Query().Get("startAt"))
			size, _ := strconv.Atoi(req.URL.Query().Get("maxResults"))
			end := offset + size
			if end > len(pageRows) {
				end = len(pageRows)
			}
			if offset < 0 || offset > end || size <= 0 {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"startAt": offset, "total": len(pageRows), "issues": pageRows[offset:end]})
		case "/agile/1.0/board/922/configuration":
			fmt.Fprint(w, `{"id":922,"filter":{"id":"923"}}`)
		case "/api/2/filter/923":
			fmt.Fprint(w, `{"id":"923","jql":"project = Period"}`)
		case "/api/2/issuetype":
			fmt.Fprint(w, `[{"id":"1","name":"Bug"}]`)
		case "/api/2/field":
			fmt.Fprint(w, `[]`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	conn := models.JiraConnection{}
	conn.ID = connection
	conn.Name = "period fixture"
	conn.Endpoint = server.URL + "/"
	conn.AuthMethod = plugin.AUTH_METHOD_TOKEN
	conn.Token = "fixture-token"
	conn.RateLimitPerHour = 100000
	require.NoError(t, tester.Db.Save(&conn).Error)
	// Run the actual durable runner first, with no FULL history and no domain issues.
	// This exercises PrepareTaskData, every contracted subtask and success journals,
	// rather than calling only the issue helpers that the ownership regression uses below.
	oldPeriodFlag := tester.Cfg.GetBool("CCI_JIRA_PERIOD_ENABLED")
	tester.Cfg.Set("CCI_JIRA_PERIOD_ENABLED", true)
	defer tester.Cfg.Set("CCI_JIRA_PERIOD_ENABLED", oldPeriodFlag)
	first := r
	first.ID = uuid.NewString()
	pipeline := coremodels.Pipeline{BlueprintId: first.Blueprint, TotalTasks: 1, Status: coremodels.TASK_CREATED, SyncPolicy: coremodels.SyncPolicy{TimeAfter: &first.From}}
	require.NoError(t, tester.Db.Create(&pipeline).Error)
	running := coremodels.Task{Plugin: "jira", PipelineId: pipeline.ID, Status: coremodels.TASK_CREATED, PipelineRow: 1,
		Subtasks: append([]string(nil), periodcoverage.JiraSubtasks...), Options: map[string]interface{}{
			"connectionId": connection, "boardId": board, "pageSize": 1, periodcoverage.Option: first}}
	require.NoError(t, tester.Db.Create(&running).Error)
	require.NoError(t, tester.Db.Create(&coremodels.PeriodRequest{RequestID: first.ID, Instance: first.Instance, Revision: first.Revision,
		BlueprintID: first.Blueprint, ConnectionID: first.Connection, BoardID: first.Board, From: first.From, Until: first.Until,
		PipelineID: pipeline.ID, CreatedAt: time.Now().UTC()}).Error)
	require.NoError(t, runner.RunTask(context.Background(), basic, nil, running.ID))
	require.NoError(t, tester.Db.First(&running, running.ID).Error)
	require.Equal(t, coremodels.TASK_COMPLETED, running.Status)
	var stages []coremodels.Subtask
	require.NoError(t, tester.Db.Where("task_id = ?", running.ID).Find(&stages).Error)
	require.Len(t, stages, len(periodcoverage.JiraSubtasks))
	for _, stage := range stages {
		require.NotNil(t, stage.FinishedAt, stage.Name)
		require.False(t, stage.IsFailed, stage.Name)
		var success int64
		require.NoError(t, tester.Db.Model(&coremodels.CollectionObservation{}).Where("task_id = ? AND subtask = ? AND event = ?", running.ID, stage.Name, "SUBTASK_SUCCEEDED").Count(&success).Error)
		require.Equal(t, int64(1), success, stage.Name)
	}
	var firstSnapshot coremodels.PeriodSnapshot
	require.NoError(t, tester.Db.Where("request_id = ?", first.ID).First(&firstSnapshot).Error)
	var firstFacts periodcoverage.Snapshot
	require.NoError(t, json.Unmarshal([]byte(firstSnapshot.Payload), &firstFacts))
	require.Len(t, firstFacts.Issues, 2)
	require.Equal(t, uint(1440), *firstFacts.Issues[0].LeadMinutes)
	require.Equal(t, uint(4320), *firstFacts.Issues[1].LeadMinutes)
	var sharedCount int64
	require.NoError(t, tester.Db.Model(&ticket.Issue{}).Where("id LIKE ?", "jira:JiraIssue:921:%").Count(&sharedCount).Error)
	require.Zero(t, sharedCount)
	// A resumed attempt must not join old successful stages to a new observation.
	require.Error(t, runner.RunPluginSubTasks(context.Background(), basic, &running, impl.Jira{}, nil, &pipeline.SyncPolicy))

	data := &tasks.JiraTaskData{Options: &tasks.JiraOptions{ConnectionId: connection, BoardId: board, PageSize: 1, ScopeConfig: &models.JiraScopeConfig{}}, Period: &r}
	data.JiraServerInfo.DeploymentType = models.DeploymentServer
	policy := &coremodels.SyncPolicy{TimeAfter: &r.From}
	ctx := func(name string) plugin.SubTaskContext {
		return contextimpl.NewStandaloneSubTaskContext(context.Background(), basic, name, data, "jira", policy)
	}
	client, err := tasks.NewJiraApiClient(ctx("prepare").TaskContext(), &conn)
	require.NoError(t, err)
	data.ApiClient = client

	runFull := func(boardID uint64) {
		ordinary := &tasks.JiraTaskData{Options: &tasks.JiraOptions{ConnectionId: connection, BoardId: boardID, PageSize: 1, ScopeConfig: &models.JiraScopeConfig{}}, ApiClient: client}
		ordinary.JiraServerInfo.DeploymentType = models.DeploymentServer
		policy := &coremodels.SyncPolicy{TriggerSyncPolicy: coremodels.TriggerSyncPolicy{FullSync: true}}
		for _, meta := range []plugin.SubTaskMeta{tasks.CollectIssueFieldsMeta, tasks.ExtractIssueFieldsMeta, tasks.CollectIssueTypesMeta, tasks.ExtractIssueTypesMeta, tasks.CollectIssuesMeta, tasks.ExtractIssuesMeta, tasks.ConvertIssuesMeta} {
			c := contextimpl.NewStandaloneSubTaskContext(context.Background(), basic, meta.Name, ordinary, "jira", policy)
			require.NoError(t, meta.EntryPoint(c), meta.Name)
		}
	}
	runFull(board)
	runFull(923) // A different project/board shares this connection.
	var originalTools []models.JiraIssue
	var originalIssues []ticket.Issue
	var originalBoards []ticket.BoardIssue
	require.NoError(t, tester.Db.Where("connection_id = ?", connection).Order("issue_id").Find(&originalTools).Error)
	require.NoError(t, tester.Db.Where("id LIKE ?", "jira:JiraIssue:921:%").Order("id").Find(&originalIssues).Error)
	require.NoError(t, tester.Db.Where("board_id LIKE ?", "jira:JiraBoard:921:%").Order("board_id, issue_id").Find(&originalBoards).Error)
	assertSharedUnchanged := func() {
		var tools []models.JiraIssue
		var issues []ticket.Issue
		var boards []ticket.BoardIssue
		require.NoError(t, tester.Db.Where("connection_id = ?", connection).Order("issue_id").Find(&tools).Error)
		require.NoError(t, tester.Db.Where("id LIKE ?", "jira:JiraIssue:921:%").Order("id").Find(&issues).Error)
		require.NoError(t, tester.Db.Where("board_id LIKE ?", "jira:JiraBoard:921:%").Order("board_id, issue_id").Find(&boards).Error)
		require.Equal(t, originalTools, tools)
		require.Equal(t, originalIssues, issues)
		require.Equal(t, originalBoards, boards)
	}
	for _, meta := range []plugin.SubTaskMeta{tasks.CollectBoardFilterBeginMeta, tasks.CollectIssueFieldsMeta, tasks.ExtractIssueFieldsMeta, tasks.CollectIssueTypesMeta, tasks.ExtractIssueTypesMeta, tasks.CollectIssuesMeta, tasks.ExtractIssuesMeta, tasks.ConvertIssuesMeta} {
		require.NoError(t, meta.EntryPoint(ctx(meta.Name)), meta.Name)
		require.False(t, policy.FullSync, "period acquisition must never promote to FULL")
		assertSharedUnchanged()
	}
	task := coremodels.Task{Plugin: "jira", PipelineId: 924}
	require.NoError(t, tester.Db.Create(&task).Error)
	admission := coremodels.PeriodRequest{RequestID: r.ID, Instance: r.Instance, Revision: r.Revision, BlueprintID: r.Blueprint, ConnectionID: r.Connection, BoardID: r.Board, From: r.From, Until: r.Until, PipelineID: 924, CreatedAt: time.Now().UTC()}
	require.NoError(t, tester.Db.Create(&admission).Error)
	require.NoError(t, tasks.CaptureIssuePeriod(ctx("captureIssuePeriod")))
	var snapshot coremodels.PeriodSnapshot
	require.NoError(t, tester.Db.Where("request_id = ?", r.ID).First(&snapshot).Error)
	var facts periodcoverage.Snapshot
	require.NoError(t, json.Unmarshal([]byte(snapshot.Payload), &facts))
	require.Len(t, facts.Issues, 2)
	require.Equal(t, uint(1440), *facts.Issues[0].LeadMinutes)
	require.Equal(t, uint(4320), *facts.Issues[1].LeadMinutes)
	require.Equal(t, "DONE", facts.Issues[0].Status)
	require.True(t, strings.HasPrefix(facts.Issues[0].ID, "jira:JiraIssue:921:"))
	require.Equal(t, snapshot.PayloadHash, periodcoverage.Hash([]byte(snapshot.Payload)))
	// Append-only evidence cannot be replaced by rerunning capture.
	require.Error(t, tasks.CaptureIssuePeriod(ctx("captureIssuePeriod")))
	assertSharedUnchanged() // Failure/duplicate capture cannot rewrite shared ownership either.
	rows = rows[1:]         // Remove issue 931 from the first board, then use the unchanged legacy FULL path.
	runFull(board)
	var remaining []ticket.BoardIssue
	require.NoError(t, tester.Db.Where("board_id LIKE ?", "jira:JiraBoard:921:%").Order("board_id, issue_id").Find(&remaining).Error)
	require.Len(t, remaining, 2)
	require.Equal(t, "jira:JiraIssue:921:932", remaining[0].IssueId)
	require.Equal(t, "jira:JiraIssue:921:933", remaining[1].IssueId)
	var removed int64
	require.NoError(t, tester.Db.Model(&ticket.Issue{}).Where("id = ?", "jira:JiraIssue:921:931").Count(&removed).Error)
	require.Zero(t, removed)
	var retained coremodels.PeriodSnapshot
	require.NoError(t, tester.Db.Where("request_id = ?", r.ID).First(&retained).Error)
	require.Equal(t, snapshot.Payload, retained.Payload)
}
