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
	"fmt"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/dal"
	coreerrors "github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/plugin"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
	"github.com/merico-dev/graphql"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

type familyTestContext struct{ plugin.TaskContext }

func (familyTestContext) GetConfigReader() config.ConfigReader { return viper.New() }

func (familyTestContext) GetContext() context.Context { return context.Background() }
func (familyTestContext) GetConfig(key string) string {
	if key == "API_RETRY" {
		return "1"
	}
	return ""
}

func (familyTestContext) GetName() string { return "github_graphql" }
func (familyTestContext) SyncPolicy() *core.SyncPolicy {
	return &core.SyncPolicy{TriggerSyncPolicy: core.TriggerSyncPolicy{FullSync: true}}
}

type familySubContext struct{ plugin.SubTaskContext }

func (familySubContext) GetName() string                 { return "Collect Workflow Runs" }
func (familySubContext) GetContext() context.Context     { return context.Background() }
func (familySubContext) TaskContext() plugin.TaskContext { return familyTestContext{} }

type recoveryDeadlineContext struct {
	familySubContext
	ctx context.Context
}

func (c recoveryDeadlineContext) GetContext() context.Context { return c.ctx }

type familyPluginFixture struct{}

func (familyPluginFixture) Name() string        { return "github" }
func (familyPluginFixture) Description() string { return "test GitHub family publication" }
func (familyPluginFixture) RootPkgPath() string {
	return "github.com/apache/incubator-devlake/plugins/github"
}

func TestBatchJobsPublicationMysqlRecoversThenRetainsOnMissingAndBudget(t *testing.T) {
	for _, newerParent := range []bool{false, true} {
		t.Run(fmt.Sprintf("newer-parent=%v", newerParent), func(t *testing.T) {
			testBatchJobsPublicationMysqlRecovery(t, newerParent, false)
		})
	}
}

func TestBatchJobsRecoveryModeMysqlPublicationAndFrozenRestart(t *testing.T) {
	for _, newerParent := range []bool{false, true} {
		t.Run(fmt.Sprintf("newer-parent=%v", newerParent), func(t *testing.T) { testBatchJobsPublicationMysqlRecovery(t, newerParent, true) })
	}
}

func testBatchJobsPublicationMysqlRecovery(t *testing.T, newerParent, recovery bool) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-family-publication-test-secret")
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name, "refusing to modify a non-test database")
	tables := []interface{}{&jobsnapshot.RecoveryRequest{}, &jobsnapshot.FamilyProgress{}, &githubfamilies.Dependency{}, &jobsnapshot.FamilyDiagnostic{}, &jobsnapshot.TaskObservation{}, &jobsnapshot.RunWorkset{}, &jobsnapshot.RunWorkItem{}, &jobsnapshot.Record{}, &jobsnapshot.ScopeFence{}, &jobsnapshot.RESTCandidate{}, &jobsnapshot.ReprobeBudget{}, &jobsnapshot.ProbeTarget{}, &jobsnapshot.ProbeScopeBudget{}, &jobsnapshot.ReprobeRequestUsage{}, &core.Task{}, &core.Pipeline{}, &models.GithubConnection{}, &models.GithubRepo{}, &models.GithubRun{}, &models.GithubJob{}, &devops.CICDPipeline{}, &devops.CICDTask{}, &devops.CiCDPipelineCommit{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	for _, sql := range []string{
		"DROP TABLE IF EXISTS _devlake_cci_source_control",
		"CREATE TABLE _devlake_cci_source_control(id BIGINT PRIMARY KEY,held BOOLEAN,blueprints TEXT)",
		"INSERT INTO _devlake_cci_source_control VALUES(1,false,'[]')",
		"DROP TABLE IF EXISTS _devlake_cci_collection_instance",
		"CREATE TABLE _devlake_cci_collection_instance(id BIGINT PRIMARY KEY,instance VARCHAR(36))",
		"INSERT INTO _devlake_cci_collection_instance VALUES(1,'11111111-1111-4111-8111-111111111111')",
		"DROP TABLE IF EXISTS _devlake_cci_collection_receipts",
		"CREATE TABLE _devlake_cci_collection_receipts(request VARCHAR(36) PRIMARY KEY,blueprint BIGINT,pipeline BIGINT,cancel_requested BOOLEAN)",
		"INSERT INTO _devlake_cci_collection_receipts VALUES('22222222-2222-4222-8222-222222222222',159,10,false)",
	} {
		require.NoError(t, database.Exec(sql).Error)
	}
	t.Cleanup(func() {
		for _, table := range []string{"_devlake_cci_source_control", "_devlake_cci_collection_instance", "_devlake_cci_collection_receipts"} {
			require.NoError(t, database.Migrator().DropTable(table))
		}
	})
	require.Nil(t, plugin.RegisterPlugin("github", familyPluginFixture{}))
	db := dalgorm.NewDalgorm(database)
	connection := models.GithubConnection{}
	connection.ID, connection.Token = 1, "family-test-principal"
	require.Nil(t, db.Create(&connection))
	repo := models.GithubRepo{GithubId: 100, FullName: "owner/repo"}
	repo.ConnectionId = 1
	require.Nil(t, db.Create(&repo))
	options := map[string]interface{}{"cciJobSnapshotVersion": 1, "connectionId": 1, "githubId": 100, "pipelineId": 999, "taskId": 999}
	if recovery {
		options["cciJobRecoveryVersion"] = 1
	}
	hash, err := jobsnapshot.OptionsHash(options)
	require.NoError(t, err)
	require.Nil(t, db.Create(&core.Pipeline{Model: common.Model{ID: 10}, BlueprintId: 159, Status: core.TASK_RUNNING}))
	require.Nil(t, db.Create(&core.Task{Model: common.Model{ID: 20}, PipelineId: 10, Plugin: "github_graphql", Status: core.TASK_RUNNING, Options: options, Subtasks: githubfamilies.RequiredStages()}))
	lease := jobsnapshot.Lease{Instance: "11111111-1111-4111-8111-111111111111", Request: "22222222-2222-4222-8222-222222222222", Pipeline: 10, Task: 20, Connection: 1, RepositoryID: 100, OptionsHash: hash}

	input, _ := familyFixture(t, 1, 1)
	if newerParent {
		var parent map[string]interface{}
		require.NoError(t, json.Unmarshal(input.Run, &parent))
		parent["updated_at"] = familyTime.Add(-time.Minute)
		input.Run, err = json.Marshal(parent)
		require.NoError(t, err)
	}
	var missing atomic.Bool
	var restCalls atomic.Int32
	endpoint := ""
	fullRun := `{"id":1,"run_attempt":2,"check_suite_id":1001,"check_suite_node_id":"suite-1","status":"completed","conclusion":"success","created_at":"2026-12-14T00:00:00Z","updated_at":"2026-12-14T00:00:00Z","run_started_at":"2026-12-14T00:00:00Z","head_sha":"commit-a","repository":{"id":100,"full_name":"owner/repo"}}`
	listedRun := fullRun
	if newerParent {
		var parent map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(fullRun), &parent))
		parent["updated_at"] = familyTime.Add(-time.Minute)
		body, marshalErr := json.Marshal(parent)
		require.NoError(t, marshalErr)
		listedRun = string(body)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/graphql" {
			if newerParent {
				var request struct {
					Variables map[string]json.RawMessage `json:"variables"`
				}
				if json.NewDecoder(r.Body).Decode(&request) != nil {
					w.WriteHeader(400)
					return
				}
				checks := map[string]interface{}{"totalCount": 1}
				if _, paged := request.Variables["pageSize"]; paged {
					checks["pageInfo"] = map[string]interface{}{"hasNextPage": false, "endCursor": ""}
					checks["nodes"] = []interface{}{map[string]interface{}{
						"id": "check-101", "databaseId": 101, "name": "deploy",
						"status": "COMPLETED", "conclusion": "SUCCESS",
						"startedAt": familyTime, "completedAt": familyTime,
						"steps": map[string]interface{}{"totalCount": 0, "nodes": []interface{}{}},
					}}
				}
				node := map[string]interface{}{
					"id": "suite-1", "__typename": "CheckSuite", "databaseId": 1001,
					"repository":  map[string]interface{}{"databaseId": 100},
					"workflowRun": map[string]interface{}{"databaseId": 1, "runAttempt": 2, "updatedAt": familyTime},
					"checkRuns":   checks,
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"node__0": node, "rateLimit": map[string]interface{}{"cost": 1}}})
				return
			}
			_, _ = w.Write([]byte(`{"data":{"node__0":null,"rateLimit":{"cost":1}},"errors":[{"type":"NOT_FOUND","path":["node__0"],"message":"target unavailable"}]}`))
			return
		}
		restCalls.Add(1)
		switch r.URL.Path {
		case "/repositories/100/actions/runs/997", "/repositories/100/actions/runs/998":
			run, attempt := 997, 1
			if strings.HasSuffix(r.URL.Path, "/998") {
				run, attempt = 998, -1
			}
			_, _ = fmt.Fprintf(w, `{"id":%d,"run_attempt":%d,"status":"queued","created_at":"2026-12-14T00:00:00Z","check_suite_id":0,"check_suite_node_id":"","repository":{"id":100,"full_name":"owner/repo"}}`, run, attempt)
		case "/repositories/100/actions/runs/999":
			w.WriteHeader(404)
		case "/repositories/100/actions/runs/1":
			_, _ = w.Write([]byte(fullRun))
		case "/repositories/100":
			_, _ = w.Write([]byte(`{"id":100,"full_name":"owner/repo"}`))
		case "/rate_limit":
			_, _ = w.Write([]byte(`{"resources":{"core":{"limit":5000}}}`))
		case "/repos/owner/repo/actions/runs":
			if r.URL.Query().Get("per_page") == "30" {
				_, _ = fmt.Fprintf(w, `{"total_count":1,"workflow_runs":[%s]}`, listedRun)
			} else {
				_, _ = w.Write([]byte(`{"total_count":1,"workflow_runs":[]}`))
			}
		case "/repos/owner/repo/actions/runs/1/attempts/2":
			if missing.Load() {
				w.WriteHeader(404)
				return
			}
			_, _ = w.Write([]byte(fullRun))
		case "/repos/owner/repo/actions/runs/1/attempts/2/jobs":
			payload, _ := json.Marshal(map[string]interface{}{"total_count": 1, "jobs": []map[string]interface{}{{"id": 7, "run_id": 1, "run_attempt": 2, "check_run_url": "https://" + r.Host + "/repos/owner/repo/check-runs/101", "name": "deploy", "status": "completed", "conclusion": "success", "started_at": familyTime, "completed_at": familyTime, "steps": []interface{}{}}}})
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(500)
			_, _ = fmt.Fprint(w, "unexpected test endpoint")
		}
	}))
	defer server.Close()
	endpoint = server.URL
	connection.Endpoint = endpoint
	require.Nil(t, db.UpdateAllColumn(&connection))
	lease.Principal = jobsnapshot.PrincipalHash(connection.Endpoint, connection.Token)
	_, ownerErr := jobsnapshot.AcquireTaskScope(familySubContext{}, db, 1, 100, lease.Principal)
	require.NotNil(t, ownerErr, "public options cannot replace runner-issued identity")
	var owned jobsnapshot.Lease
	journalErr := collectionjournal.Run(familySubContext{}, 10, 20, func(ctx plugin.SubTaskContext) coreerrors.Error {
		var acquireErr coreerrors.Error
		owned, acquireErr = jobsnapshot.AcquireTaskScope(ctx, db, 1, 100, lease.Principal)
		return acquireErr
	}, func(*core.CollectionObservation) coreerrors.Error { return nil })
	require.Nil(t, journalErr)
	require.EqualValues(t, 10, owned.Pipeline)
	require.EqualValues(t, 20, owned.Task)
	require.Equal(t, hash, owned.OptionsHash)
	lease = owned
	httpClient := server.Client()
	httpClient.Transport = helper.GraphqlMetadataTransport{Base: httpClient.Transport}
	graph, graphErr := helper.CreateAsyncGraphqlClient(familyTestContext{}, graphql.NewClient(endpoint+"/graphql", httpClient), logruslog.Global, nil)
	require.Nil(t, graphErr)
	defer graph.Release()
	publication := &FamilyPublication{DB: db, Lease: lease, Data: &githubTasks.GithubTaskData{Options: &githubTasks.GithubOptions{ConnectionId: 1, GithubId: 100}, RegexEnricher: helper.NewRegexEnricher(), GraphqlClient: graph}, Origin: common.RawDataOrigin{RawDataTable: "_raw_github_snapshot_candidates", RawDataParams: "connection1/repo100"}, RESTEndpoint: endpoint, RESTClient: httpClient, RESTTimeout: time.Second, RESTLimit: 5000}
	outcome, err := publication.PublishBatch(context.Background(), []FamilyInput{input}, 20, familyTime)
	require.NoError(t, err)
	require.Equal(t, 1, outcome.Complete)
	require.Empty(t, outcome.Unavailable)
	var original jobsnapshot.Record
	require.Nil(t, db.First(&original))
	var job models.GithubJob
	require.Nil(t, db.First(&job))
	require.Equal(t, 101, job.ID)
	var domain devops.CICDTask
	require.Nil(t, db.First(&domain))
	require.Equal(t, "github:GithubJob:1:1:101", domain.Id)
	previousRevision := publication.Lease.Generation
	outcome, err = publication.PublishBatch(context.Background(), []FamilyInput{input}, 20, familyTime.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, 1, outcome.Complete)
	require.Equal(t, previousRevision, publication.Lease.Generation, "same task retry must not publish the family twice")
	var repeated jobsnapshot.Record
	require.Nil(t, db.First(&repeated))
	require.Equal(t, original, repeated, "retry must preserve original successful timestamp and generation")
	missing.Store(true)
	outcome, err = publication.PublishBatch(context.Background(), []FamilyInput{input}, 20, familyTime.Add(time.Hour))
	require.NoError(t, err)
	require.Zero(t, outcome.Complete)
	require.Len(t, outcome.Unavailable, 1)
	var after jobsnapshot.Record
	require.Nil(t, db.First(&after))
	require.Equal(t, original.Jobs, after.Jobs)
	require.Equal(t, original.CompleteAt, after.CompleteAt)
	require.Equal(t, original.Generation, after.Generation, "an absence observation is not a new complete publication")
	require.Greater(t, publication.Lease.Generation, original.Generation, "ownership revision still fences late writers")
	var diagnostic jobsnapshot.FamilyDiagnostic
	diagnostic = jobsnapshot.FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Equal(t, "SOURCE_UNAVAILABLE", diagnostic.Outcome)
	require.Equal(t, 404, diagnostic.HTTPStatus)
	require.NotNil(t, diagnostic.NextProbe)
	require.EqualValues(t, 20, diagnostic.Task)
	require.Equal(t, lease.Request, diagnostic.Request)
	missingRevision := publication.Lease.Generation
	repeatedMissing, repeatedMissingErr := publication.PublishBatch(context.Background(), []FamilyInput{input}, 20, familyTime.Add(90*time.Minute))
	require.NoError(t, repeatedMissingErr)
	require.Len(t, repeatedMissing.Deferred, 1)
	require.Equal(t, missingRevision, publication.Lease.Generation)
	var missingReplay jobsnapshot.Record
	require.Nil(t, db.First(&missingReplay))
	require.Equal(t, after, missingReplay, "same request cannot create another absence observation during resume")
	generation := publication.Lease.Generation
	calls := restCalls.Load()
	publication.RESTLimit = 0
	outcome, err = publication.PublishBatch(context.Background(), []FamilyInput{input}, 20, familyTime.Add(2*time.Hour))
	require.NoError(t, err)
	require.Len(t, outcome.Deferred, 1)
	require.Empty(t, outcome.Unavailable)
	require.Equal(t, calls, restCalls.Load(), "exhausted budget must send no HTTP")
	require.Equal(t, generation, publication.Lease.Generation, "deferred is not a new observation or publication")
	var exhausted jobsnapshot.ReprobeBudget
	require.NoError(t, db.First(&exhausted, dal.Where("connection=?", 1)))
	require.Zero(t, exhausted.Allowance, "unconfirmed upstream quota must persist a zero allowance")
	diagnostic = jobsnapshot.FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Equal(t, "QUOTA_UNCONFIRMED", diagnostic.Outcome)
	require.Zero(t, diagnostic.HTTPStatus, "deferral must not retain an old HTTP error")
	count, countErr := db.Count(dal.From(&devops.CICDTask{}))
	require.Nil(t, countErr)
	require.EqualValues(t, 1, count)
	// A not-yet-due confirmed gap uses no REST budget and is still incomplete.
	nextProbe := familyTime.Add(7 * 24 * time.Hour)
	require.Nil(t, db.UpdateColumns(&jobsnapshot.Record{}, []dal.DalSet{{ColumnName: "next_probe", Value: nextProbe}}, dal.Where("connection=?", 1)))
	beforeDeferred := restCalls.Load()
	deferred, deferredErr := publication.PublishMissing(context.Background(), input.Identity, familyTime.Add(3*time.Hour))
	require.NoError(t, deferredErr)
	require.Len(t, deferred.Deferred, 1)
	require.Equal(t, beforeDeferred, restCalls.Load())
	diagnostic = jobsnapshot.FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Equal(t, "NOT_LISTED", diagnostic.Trigger)
	require.Equal(t, "BACKOFF", diagnostic.Outcome)

	// Exercise the actual stage driver against the isolated DB and authenticated
	// test HTTP path, including restart from the same sealed durable workset.
	missing.Store(false)
	// Quota was deliberately reduced to zero above. A successful rate-limit
	// read must not replenish that same window; recovery starts in a new one.
	require.NoError(t, database.Exec("UPDATE _tool_github_reprobe_budgets SET started_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 2 HOUR) WHERE connection=1").Error)
	require.Nil(t, db.Delete(&jobsnapshot.Record{}, dal.Where("connection=?", 1)))
	normal, normalErr := jobsnapshot.NewBudgetedFetch(endpoint, httpClient, time.Second, func(context.Context) (bool, error) { return true, nil })
	require.NoError(t, normalErr)
	publication.Recovery = recovery
	makeDriver := func() *runFamilyCollector {
		return &runFamilyCollector{publication: *publication, normal: normal, principal: lease.Principal}
	}
	driver := makeDriver()
	runStage := func(entry plugin.SubTaskEntryPoint) coreerrors.Error {
		return collectionjournal.Run(familySubContext{}, 10, 20, entry, func(*core.CollectionObservation) coreerrors.Error { return nil })
	}
	require.NoError(t, runStage(driver.CollectRuns))
	require.True(t, driver.work.Sealed)
	require.EqualValues(t, 1, driver.work.Count)
	require.NoError(t, runStage(driver.CollectJobs))
	require.NoError(t, runStage(driver.Finalize))
	diagnostic = jobsnapshot.FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Equal(t, "COMPLETE", diagnostic.Outcome)
	require.Zero(t, diagnostic.HTTPStatus)
	require.Nil(t, diagnostic.NextProbe)
	var frozen jobsnapshot.TaskObservation
	require.Nil(t, db.First(&frozen))
	require.NotEmpty(t, frozen.Hash)
	require.NotContains(t, frozen.Payload, "family-test-principal")
	require.True(t, driver.jobsDone)
	var retained jobsnapshot.Record
	require.Nil(t, db.First(&retained))
	restarted := makeDriver()
	require.NoError(t, runStage(restarted.Finalize))
	var frozenReplay jobsnapshot.TaskObservation
	require.Nil(t, db.First(&frozenReplay))
	require.Equal(t, frozen, frozenReplay)
	var replayed jobsnapshot.Record
	require.Nil(t, db.First(&replayed))
	require.Equal(t, retained, replayed, "restart cannot advance a completed family's generation or observation")
	if recovery {
		var payload githubfamilies.ObservationPayload
		require.NoError(t, json.Unmarshal([]byte(frozen.Payload), &payload))
		require.NotNil(t, payload.Recovery)
		require.Equal(t, 1, payload.Recovery.DependencyVersion)
		calls := restCalls.Load()
		resumed := makeDriver()
		require.NoError(t, runStage(resumed.Finalize))
		require.Equal(t, calls, restCalls.Load(), "frozen recovery resume must perform no HTTP")
		require.NoError(t, database.Exec("UPDATE _devlake_pipelines SET created_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 25 HOUR) WHERE id=10").Error)
		now := time.Now().UTC().Add(-time.Minute)
		require.NoError(t, db.Create(&jobsnapshot.RunWorkItem{Connection: 1, RepositoryID: 100, RunID: 999, Selected: true}))
		require.NoError(t, db.Create(&jobsnapshot.ProbeTarget{Connection: 1, RepositoryID: 100, Run: 999, Repository: "owner/repo", PriorityAt: now, NextProbe: now}))
		require.NoError(t, db.Create(&jobsnapshot.FamilyDiagnostic{Task: 20, Connection: 1, RepositoryID: 100, Run: 999, Outcome: "CONNECTION_BUDGET", ObservedAt: now}))
		bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		require.NoError(t, driver.recoverDeferred(recoveryDeadlineContext{ctx: bounded}, 20), "expired queue must return without the one-minute wait")
		require.Equal(t, calls, restCalls.Load(), "expired deferred queue must issue no HTTP")
		require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true").Error)
		require.Error(t, runStage(makeDriver().Finalize), "frozen evidence must not bypass cancellation")
		return
	}
	// Legacy identity lookup spends the shared durable budget and checkpoints
	// only metadata. It does not change already published run/Jobs or evidence.
	unknownID := input.Identity
	unknownID.Attempt, unknownID.Suite, unknownID.SuiteNode = 0, 0, ""
	recovered, known, lookupErr := jobsnapshot.RecoverRunIdentity(context.Background(), db, driver.publication.Lease, unknownID, endpoint, httpClient, time.Second, 5000)
	require.NoError(t, lookupErr)
	require.True(t, known)
	require.Equal(t, 2, recovered.Attempt)
	require.Nil(t, db.First(&replayed))
	require.Equal(t, retained, replayed)
	require.NoError(t, jobsnapshot.CompleteProbe(context.Background(), db, driver.publication.Lease, recovered))
	// HTTP 200 with an incomplete suite (or invalid attempt) remains pending;
	// diagnostics must not turn it into a valid identity or a task error.
	for _, runID := range []int64{997, 998} {
		pendingID := unknownID
		pendingID.Run = runID
		got, known, pendingErr := jobsnapshot.RecoverRunIdentity(context.Background(), db, driver.publication.Lease, pendingID, endpoint, httpClient, time.Second, 5000)
		require.NoError(t, pendingErr)
		require.False(t, known)
		require.Zero(t, got.Attempt)
		var pending jobsnapshot.FamilyDiagnostic
		require.NoError(t, db.First(&pending, dal.Where("task=? AND run=?", 20, runID)))
		require.Equal(t, "IDENTITY_PENDING", pending.Outcome)
		require.Equal(t, "IDENTITY_UNKNOWN", pending.Trigger)
		require.Zero(t, pending.Attempt)
		require.Equal(t, http.StatusOK, pending.HTTPStatus)
		require.NotNil(t, pending.NextProbe)
		var target jobsnapshot.ProbeTarget
		require.NoError(t, db.First(&target, dal.Where("connection=? AND repository_id=? AND run=?", 1, 100, runID)))
		require.Zero(t, target.Attempt)
	}
	// An unlisted ID lacking an observed attempt must withhold success, while
	// keeping the healthy family's rows. No fabricated API identity is used.
	require.Nil(t, db.Create(&jobsnapshot.RunWorkItem{Connection: 1, RepositoryID: 100, RunID: 999, Selected: true}))
	incomplete := makeDriver()
	if newerParent {
		// RecoverRunIdentity above refreshed the staged parent. GraphQL now
		// offers a different representation from the REST result already
		// published by this task; the immutable-publication guard must hold.
		require.ErrorContains(t, runStage(incomplete.CollectJobs), "GitHub family changed after publication by the same task")
		require.Nil(t, db.First(&replayed))
		require.Equal(t, retained, replayed)
		return
	}
	require.NoError(t, runStage(incomplete.CollectJobs))
	require.NotNil(t, runStage(incomplete.Finalize))
	require.EqualValues(t, 1, incomplete.incomplete)
	require.Nil(t, db.First(&frozenReplay))
	require.Equal(t, frozen, frozenReplay, "even a different incomplete outcome cannot rewrite prior evidence")
	require.Nil(t, db.First(&replayed))
	require.Equal(t, retained, replayed)

	// Reset only this isolated fixture's frozen row to exercise the first seal.
	// 変更理由: 完全性ゲート除去後、未確認(incomplete=1)が残っていても Finalize は成功する。
	// journal は SUBTASK_STARTED / SUBTASK_SUCCEEDED のみを記録し、SUBTASK_FAILED や
	// SUBTASK_SOURCE_INCOMPLETE は発生しない。欠損件数は TaskObservation に引き続き記録される。
	require.NoError(t, db.Delete(&jobsnapshot.TaskObservation{}, dal.Where("task=?", 20)))
	var knownEvents []core.CollectionObservation
	finalErr := collectionjournal.Run(familySubContext{}, 10, 20, incomplete.Finalize, func(row *core.CollectionObservation) coreerrors.Error {
		knownEvents = append(knownEvents, *row)
		return nil
	})
	require.NoError(t, finalErr)
	require.Len(t, knownEvents, 2)
	require.Equal(t, "SUBTASK_STARTED", knownEvents[0].Event)
	require.Equal(t, "SUBTASK_SUCCEEDED", knownEvents[1].Event)
	require.Equal(t, knownEvents[0].AttemptID, knownEvents[1].AttemptID)
	var incompleteObservation jobsnapshot.TaskObservation
	require.NoError(t, db.First(&incompleteObservation))
	var unknown jobsnapshot.ProbeTarget
	require.NoError(t, db.First(&unknown, dal.Where("run=?", 999)))
	require.Equal(t, 1, unknown.Missing.UnavailableCount)
	require.True(t, unknown.NextProbe.After(time.Now().UTC()))
	absent := jobsnapshot.Identity{Connection: 1, RepositoryID: 100, Repository: "owner/repo", Run: 999}
	callsBefore := restCalls.Load()
	_, known, lookupErr = jobsnapshot.RecoverRunIdentity(context.Background(), db, incomplete.publication.Lease, absent, endpoint, httpClient, time.Second, 5000)
	require.NoError(t, lookupErr)
	require.False(t, known)
	require.Equal(t, callsBefore, restCalls.Load(), "same request/restart cannot spend another probe")
	// Simulate two independent confirmations over 24 hours, then the third
	// actual HTTP 404 must become persistent with the seven-day schedule.
	earlier := time.Now().UTC().Add(-25 * time.Hour)
	unknown.Missing.FirstUnavailable = &earlier
	unknown.Missing.LastUnavailable = &earlier
	unknown.Missing.LastRequest = "previous-independent-request"
	unknown.Missing.UnavailableCount = 2
	unknown.NextProbe = earlier
	require.NoError(t, db.UpdateAllColumn(&unknown))
	_, known, lookupErr = jobsnapshot.RecoverRunIdentity(context.Background(), db, incomplete.publication.Lease, absent, endpoint, httpClient, time.Second, 5000)
	require.NoError(t, lookupErr)
	require.False(t, known)
	require.NoError(t, db.First(&unknown, dal.Where("run=?", 999)))
	require.True(t, unknown.Missing.Persistent)
	require.Equal(t, 3, unknown.Missing.UnavailableCount)
	require.True(t, unknown.NextProbe.After(time.Now().UTC().Add(6*24*time.Hour)))
	callsBefore = restCalls.Load()
	_, known, lookupErr = jobsnapshot.RecoverRunIdentity(context.Background(), dalgorm.NewDalgorm(database), incomplete.publication.Lease, absent, endpoint, httpClient, time.Second, 5000)
	require.NoError(t, lookupErr)
	require.False(t, known)
	require.Equal(t, callsBefore, restCalls.Load(), "persistent target survives a restarted database adapter without HTTP")
	// A different stored credential generation must not carry persistent=true
	// or the previous request/count into the current principal's first probe.
	require.NoError(t, database.Model(&jobsnapshot.ProbeTarget{}).Where("run=?", 999).Update("missing_principal", "previous-credential").Error)
	_, known, lookupErr = jobsnapshot.RecoverRunIdentity(context.Background(), db, incomplete.publication.Lease, absent, endpoint, httpClient, time.Second, 5000)
	require.NoError(t, lookupErr)
	require.False(t, known)
	unknown = jobsnapshot.ProbeTarget{}
	require.NoError(t, db.First(&unknown, dal.Where("run=?", 999)))
	require.False(t, unknown.Missing.Persistent)
	require.Equal(t, 1, unknown.Missing.UnavailableCount)
	require.Contains(t, incompleteObservation.Payload, `"unconfirmed":1`)
	require.NotEqual(t, frozen.Hash, incompleteObservation.Hash)

}
