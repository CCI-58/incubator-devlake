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

package tasks

import (
	"context"
	"encoding/json"
	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	coreerrors "github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/log"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/plugin"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/impls/logruslog"
	doratasks "github.com/apache/incubator-devlake/plugins/dora/tasks"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/merico-dev/graphql"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBatchJobsNativeMissingClassification(t *testing.T) {
	for _, tc := range []struct {
		name, kind, path  string
		null, batch, want bool
	}{
		{"batch", "NOT_FOUND", `["node__1"]`, true, true, true},
		{"single", "NOT_FOUND", `["node"]`, true, false, true},
		{"absent path", "NOT_FOUND", `[]`, true, false, false},
		{"outside", "NOT_FOUND", `["node__9"]`, true, true, false},
		{"nested", "NOT_FOUND", `["node","checkRuns"]`, true, false, false},
		{"nonnull", "NOT_FOUND", `["node"]`, false, false, false},
		{"rate", "RATE_LIMITED", `["node"]`, true, false, false},
		{"auth", "FORBIDDEN", `["node"]`, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := helper.GraphqlDataError{Type: tc.kind, NodeNull: tc.null}
			require.NoError(t, json.Unmarshal([]byte(tc.path), &e.Path))
			_, ok := classifyNativeMissing(e, []string{"s1", "s2"}, tc.batch)
			require.Equal(t, tc.want, ok)
			e.Extensions.Code = "INTERNAL"
			_, ok = classifyNativeMissing(e, []string{"s1", "s2"}, tc.batch)
			require.False(t, ok)
		})
	}
}

type nativeGapContext struct {
	familySubContext
	db dal.Dal
}

func (c nativeGapContext) GetDal() dal.Dal       { return c.db }
func (c nativeGapContext) GetLogger() log.Logger { return logruslog.Global }

func TestBatchJobsNativeMissingMysqlAndRecovery(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	sqlDB, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	require.NoError(t, database.Migrator().DropTable(&NativeJobGap{}, &models.GithubRun{}))
	require.NoError(t, database.AutoMigrate(&NativeJobGap{}, &models.GithubRun{}))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(&NativeJobGap{})) })
	db := dalgorm.NewDalgorm(database)
	require.Nil(t, db.Create(&models.GithubRun{ConnectionId: 1, RepoId: 100, ID: 1, CheckSuiteNodeID: "s1"}))
	missing := true
	batchReplay := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if batchReplay {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "node__") {
				w.Write([]byte(`{"data":{"node__0":null,"node__1":{"id":"s2","__typename":"CheckSuite","workflowRun":{"databaseId":2},"checkRuns":{"totalCount":2,"pageInfo":{"endCursor":"next","hasNextPage":true},"nodes":[{"id":"j2","databaseId":22,"name":"retained page","startedAt":"2026-12-20T00:00:00Z"}]}}},"errors":[{"type":"NOT_FOUND","path":["node__0"],"message":"opaque"}]}`))
			} else {
				w.Write([]byte(`{"data":{"node":null},"errors":[{"type":"NOT_FOUND","path":["node"],"message":"opaque"}]}`))
			}
			return
		}
		if missing {
			w.Write([]byte(`{"data":{"node":null},"errors":[{"type":"NOT_FOUND","path":["node"],"message":"opaque"}]}`))
		} else {
			w.Write([]byte(`{"data":{"node":{"id":"s1","__typename":"CheckSuite","workflowRun":{"databaseId":1},"checkRuns":{"totalCount":0,"pageInfo":{"endCursor":"","hasNextPage":false},"nodes":[]}}}}`))
		}
	}))
	defer server.Close()
	h := server.Client()
	h.Transport = helper.GraphqlMetadataTransport{Base: h.Transport}
	graph, e := helper.CreateAsyncGraphqlClient(familyTestContext{}, graphql.NewClient(server.URL, h), logruslog.Global, nil)
	require.Nil(t, e)
	defer graph.Release()
	data := &githubTasks.GithubTaskData{Options: &githubTasks.GithubOptions{ConnectionId: 1, GithubId: 100}, GraphqlClient: graph}
	// No cursor/state restart is necessary: a later FULL simply visits this ID again.
	for step := 0; step < 3; step++ {
		task := uint64(10 + step)
		err := collectionjournal.Run(nativeGapContext{db: db}, 1, task, func(ctx plugin.SubTaskContext) coreerrors.Error {
			n := newNativeJobQueries(ctx, data)
			if step != 1 { // an incremental task that does not revisit old IDs must preserve the gap
				q := &GraphqlQueryCheckRunWrapperSingle{}
				details, err := n.query(q, map[string]interface{}{"id": graphql.ID("s1"), "pageSize": graphql.Int(20), "skipCursor": (*graphql.String)(nil)})
				require.NoError(t, err)
				require.Empty(t, details)
				require.Equal(t, missing, n.unavailable(q))
			}
			return n.complete()
		}, func(*core.CollectionObservation) coreerrors.Error { return nil })
		require.Nil(t, err)
		count, e := nativeJobGapCount(db, 1, 100)
		require.Nil(t, e)
		if step < 2 {
			require.EqualValues(t, 1, count)
		} else {
			require.Zero(t, count)
		}
		if step == 1 {
			missing = false
		}
	}

	// The batch retains its healthy first page even when its follow-up disappears.
	batchReplay = true
	require.Nil(t, db.Create(&models.GithubRun{ConnectionId: 1, RepoId: 100, ID: 2, CheckSuiteNodeID: "s2"}))
	require.Nil(t, collectionjournal.Run(nativeGapContext{db: db}, 1, 20, func(ctx plugin.SubTaskContext) coreerrors.Error {
		n := newNativeJobQueries(ctx, data)
		q := &GraphqlQueryCheckRunWrapperBatch{}
		details, err := n.query(q, map[string]interface{}{"node": []map[string]interface{}{{"id": graphql.ID("s1")}, {"id": graphql.ID("s2")}}, "pageSize": graphql.Int(20), "skipCursor": (*graphql.String)(nil)})
		require.NoError(t, err)
		require.Empty(t, details)
		parser := createJobResponseParser(&JobCollectionConfig{Mode: JOB_COLLECTION_MODE_BATCHING, PageSize: 20}, nil, n.query, logruslog.Global, n.unavailable)
		rows, parseErr := parser(q)
		require.Nil(t, parseErr)
		require.Len(t, rows, 1)
		var job DbCheckRun
		require.NoError(t, json.Unmarshal(rows[0], &job))
		require.Equal(t, 22, job.DatabaseId)
		return n.complete()
	}, func(*core.CollectionObservation) coreerrors.Error { return nil }))
	count, e := nativeJobGapCount(db, 1, 100)
	require.Nil(t, e)
	require.EqualValues(t, 2, count)
	// The extractor's opt-in divider must retain jobs omitted by a partial FULL.
	require.NoError(t, database.Migrator().DropTable(&models.GithubJob{}))
	require.NoError(t, database.AutoMigrate(&models.GithubJob{}))
	old := &models.GithubJob{ConnectionId: 1, RepoId: 100, RunID: 1, ID: 11, Name: "retained"}
	old.RawDataOrigin = common.RawDataOrigin{RawDataTable: "raw_jobs", RawDataParams: "scope"}
	require.Nil(t, db.Create(old))
	divider := helper.NewBatchSaveDivider(nativeGapContext{db: db}, 10, "raw_jobs", "scope")
	divider.SetIncrementalMode(true)
	batch, err2 := divider.ForType(reflect.TypeOf(old))
	require.Nil(t, err2)
	fresh := &models.GithubJob{ConnectionId: 1, RepoId: 100, RunID: 2, ID: 22, Name: "fresh"}
	fresh.RawDataOrigin = old.RawDataOrigin
	require.Nil(t, batch.Add(fresh))
	require.Nil(t, divider.Close())
	var kept models.GithubJob
	require.Nil(t, db.First(&kept, dal.Where("id=?", 11)))
	require.Equal(t, "retained", kept.Name)
	require.Nil(t, db.First(&models.GithubJob{}, dal.Where("id=?", 22)))

	// Use the production run converter and DORA generator on retained/available
	// history: the failed deployment remains failed, never a synthetic success/zero.
	require.NoError(t, database.Migrator().DropTable(&devops.CICDPipeline{}, &devops.CICDTask{}, &devops.CiCDPipelineCommit{}, &devops.CICDDeployment{}))
	require.NoError(t, database.AutoMigrate(&devops.CICDPipeline{}, &devops.CICDTask{}, &devops.CiCDPipelineCommit{}, &devops.CICDDeployment{}))
	stamp := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for id := 1; id <= 2; id++ {
		conclusion := "success"
		if id == 1 {
			conclusion = "failure"
		}
		run := &models.GithubRun{ConnectionId: 1, RepoId: 100, ID: id, Type: devops.DEPLOYMENT, Environment: devops.PRODUCTION, Status: "completed", Conclusion: conclusion, GithubCreatedAt: &stamp, RunStartedAt: &stamp, GithubUpdatedAt: &stamp}
		rows, e := githubTasks.ConvertGithubRun(data, run, &models.GithubRepo{})
		require.Nil(t, e)
		for _, value := range rows {
			require.Nil(t, db.Create(value))
		}
	}
	scope := "github:GithubRepo:1:100"
	res := contextimpl.NewDefaultBasicRes(viper.New(), logruslog.Global, db)
	task := contextimpl.NewDefaultTaskContext(context.Background(), res, "dora", map[string]bool{doratasks.DeploymentGeneratorMeta.Name: true}, nil)
	task.SetSyncPolicy(&core.SyncPolicy{TriggerSyncPolicy: core.TriggerSyncPolicy{FullSync: true}})
	task.SetData(&doratasks.DoraTaskData{Options: &doratasks.DoraOptions{ScopeId: &scope}})
	sub, e := task.SubTaskContext(doratasks.DeploymentGeneratorMeta.Name)
	require.Nil(t, e)
	require.Nil(t, doratasks.GenerateDeployment(sub))
	var deployments []devops.CICDDeployment
	require.Nil(t, db.All(&deployments))
	require.Len(t, deployments, 2)
	results := map[string]int{}
	for _, d := range deployments {
		results[d.Result]++
	}
	require.Equal(t, 1, results[devops.RESULT_FAILURE])
	require.Equal(t, 1, results[devops.RESULT_SUCCESS])
	var row NativeJobGap
	require.Nil(t, db.First(&row))
	require.EqualValues(t, 1, row.Run)
	require.Nil(t, row.ResolvedAt)
	require.WithinDuration(t, time.Now(), row.ObservedAt, time.Minute)
}
