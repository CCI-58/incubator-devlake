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

package jobsnapshot

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

type githubPluginFixture struct{}

func (githubPluginFixture) Name() string        { return "github" }
func (githubPluginFixture) Description() string { return "test GitHub domain ID registration" }
func (githubPluginFixture) RootPkgPath() string {
	return "github.com/apache/incubator-devlake/plugins/github"
}

func TestRunFamilyMysqlAtomicReplacementAndMissingRetention(t *testing.T) {
	require.Nil(t, plugin.RegisterPlugin("github", githubPluginFixture{}))
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	database, e := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, e)
	raw, e := database.DB()
	require.NoError(t, e)
	defer raw.Close()
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	tables := []interface{}{&Record{}, &models.GithubRepo{}, &models.GithubRun{}, &models.GithubJob{}, &devops.CICDPipeline{}, &devops.CICDTask{}, &devops.CiCDPipelineCommit{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	db := dalgorm.NewDalgorm(database)
	repo := models.GithubRepo{GithubId: 100, FullName: "owner/repo"}
	repo.ConnectionId = 52
	require.Nil(t, db.Create(&repo))
	data := &githubTasks.GithubTaskData{Options: &githubTasks.GithubOptions{ConnectionId: 52, GithubId: 100}, RegexEnricher: api.NewRegexEnricher()}
	origin := common.RawDataOrigin{RawDataTable: "_raw_github_snapshot_candidates", RawDataParams: "connection52/repo100"}
	run := models.GithubRun{ID: 11, RunAttempt: 2, CheckSuiteID: 22, CheckSuiteNodeID: "suite22", Status: "completed", Conclusion: "success", GithubCreatedAt: &observed, GithubUpdatedAt: &observed, RunStartedAt: &observed, HeadSha: "commit-a", HeadBranch: "main"}
	runBody, e := json.Marshal(run)
	require.NoError(t, e)
	first := job(1)
	first.CheckRunID, first.StartedAt, first.CompletedAt = 1001, &observed, &observed
	first.Status, first.Conclusion = "completed", "success"
	complete := Snapshot{Identity: fixture, State: Complete, ObservedAt: observed, Jobs: []Job{first}, Run: runBody}
	publish := func(tx dal.Transaction, s Snapshot) errors.Error { return PublishRunFamily(tx, s, data, origin) }
	require.Nil(t, saveStorageFixture(db, complete, 10, 20, publish))
	var tasks []devops.CICDTask
	require.Nil(t, db.All(&tasks))
	require.Len(t, tasks, 1)
	require.Equal(t, "github:GithubJob:52:11:1001", tasks[0].Id)
	require.Equal(t, "github:GithubRun:52:100:11", tasks[0].PipelineId)
	checkFamily := func(jobID int) {
		var r models.GithubRun
		var j models.GithubJob
		var p devops.CICDPipeline
		var relation devops.CiCDPipelineCommit
		require.Nil(t, db.First(&r))
		require.Nil(t, db.First(&j))
		require.Nil(t, db.First(&p))
		require.Nil(t, db.First(&relation))
		require.Equal(t, 11, r.ID)
		require.Equal(t, jobID, j.ID)
		require.Equal(t, "github:GithubRun:52:100:11", p.Id)
		require.Equal(t, p.Id, relation.PipelineId)
		require.Equal(t, "commit-a", relation.CommitSha)
	}
	checkFamily(1001)
	// The GraphQL path must retain the exact same tool/domain identity, not
	// require a fabricated Actions job ID or erase its real GraphQL node ID.
	graph := complete
	graph.Jobs = append([]Job{}, complete.Jobs...)
	graph.Jobs[0].Source, graph.Jobs[0].NodeID = "GRAPHQL", "check-node-1001"
	graph.Jobs[0].ID, graph.Jobs[0].RunAttempt, graph.Jobs[0].CheckRunURL = 0, 0, ""
	graph.ObservedAt = observed.Add(time.Minute)
	require.Nil(t, saveStorageFixture(db, graph, 10, 20, publish))
	checkFamily(1001)
	var graphJob models.GithubJob
	require.Nil(t, db.First(&graphJob))
	require.Equal(t, "check-node-1001", graphJob.NodeID)
	require.Nil(t, db.All(&tasks))
	require.Len(t, tasks, 1)
	require.Equal(t, "github:GithubJob:52:11:1001", tasks[0].Id)
	absent := Snapshot{Identity: fixture, State: SourceUnavailable, ObservedAt: observed.Add(time.Hour)}
	require.Nil(t, saveStorageFixture(db, absent, 11, 21, publish))
	checkFamily(1001)
	replacement := complete
	replacement.ObservedAt = observed.Add(2 * time.Hour)
	replacement.Jobs = append([]Job{}, complete.Jobs...)
	replacement.Jobs[0].ID, replacement.Jobs[0].CheckRunID = 2, 1002
	replacement.Jobs[0].CheckRunURL = "https://api.github.com/repos/owner/repo/check-runs/1002"
	require.NotNil(t, saveStorageFixture(db, replacement, 12, 22, func(tx dal.Transaction, s Snapshot) errors.Error {
		if e := publish(tx, s); e != nil {
			return e
		}
		return errors.Default.New("interrupt before family commit")
	}))
	checkFamily(1001)
	require.Nil(t, saveStorageFixture(db, replacement, 12, 22, publish))
	checkFamily(1002)
	require.Nil(t, db.All(&tasks))
	require.Len(t, tasks, 1, "old job must disappear only after a complete replacement")
	require.Equal(t, "github:GithubJob:52:11:1002", tasks[0].Id)
	replacement.Jobs = []Job{}
	replacement.ObservedAt = observed.Add(3 * time.Hour)
	require.Nil(t, saveStorageFixture(db, replacement, 13, 23, publish))
	count, err := db.Count(dal.From(&devops.CICDTask{}))
	require.Nil(t, err)
	require.Zero(t, count)
	count, err = db.Count(dal.From(&devops.CICDPipeline{}))
	require.Nil(t, err)
	require.EqualValues(t, 1, count, "complete empty Jobs still has its parent")
	// A complete current snapshot can describe unfinished workflows. Preserve the
	// legacy IN_PROGRESS status; do not call that source disappearance or success.
	run.Status, run.Conclusion = "in_progress", ""
	runningBody, marshalErr := json.Marshal(run)
	require.NoError(t, marshalErr)
	running := complete
	running.Run = runningBody
	running.Jobs = append([]Job{}, complete.Jobs...)
	running.Jobs[0].Status, running.Jobs[0].Conclusion = "in_progress", ""
	running.Jobs[0].CompletedAt = nil
	running.ObservedAt = observed.Add(100*time.Hour + 999900*time.Microsecond)
	require.Nil(t, saveStorageFixture(db, running, 1000, 2000, publish))
	var runningPipeline devops.CICDPipeline
	require.Nil(t, db.First(&runningPipeline))
	require.Equal(t, devops.STATUS_IN_PROGRESS, runningPipeline.Status)
	var precise Record
	require.Nil(t, db.First(&precise))
	require.True(t, precise.ObservedAt.Equal(running.ObservedAt.Truncate(time.Millisecond)))
	require.True(t, precise.CompleteAt.Equal(running.ObservedAt.Truncate(time.Millisecond)))

}
