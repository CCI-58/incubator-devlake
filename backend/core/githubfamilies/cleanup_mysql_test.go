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

package githubfamilies

import (
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
)

func TestFamilyScopeCleanupMysqlPreservesOtherScopesAndBudget(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	g, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := g.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, g.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	for _, table := range []string{"_tool_github_snapshot_scopes", "_tool_github_reprobe_targets", "_tool_github_reprobe_scope_budgets", "_tool_github_reprobe_budgets", "_tool_github_rest_candidates", "_tool_github_run_work_items", "_tool_github_run_worksets", "_tool_github_job_snapshots", "_tool_github_family_observations", "_tool_github_jobs", "_tool_github_runs", "cicd_tasks", "cicd_pipeline_commits", "cicd_pipelines", "cicd_deployment_commits", "cicd_deployments"} {
		require.NoError(t, g.Exec("DROP TABLE IF EXISTS "+table).Error)
		table := table
		t.Cleanup(func() { require.NoError(t, g.Exec("DROP TABLE IF EXISTS "+table).Error) })
	}
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_snapshot_scopes(connection BIGINT,repository_id BIGINT,generation BIGINT,request VARCHAR(36),task BIGINT,pipeline BIGINT,options_hash VARCHAR(64),principal VARCHAR(64))").Error)
	require.NoError(t, g.Exec("INSERT INTO _tool_github_snapshot_scopes VALUES(52,100,7,'request',20,10,'options','principal'),(52,101,9,'other',21,11,'options','principal')").Error)
	for _, table := range []string{"_tool_github_reprobe_targets", "_tool_github_rest_candidates", "_tool_github_job_snapshots"} {
		require.NoError(t, g.Exec("CREATE TABLE "+table+"(connection BIGINT,repository_id BIGINT)").Error)
		require.NoError(t, g.Exec("INSERT INTO "+table+" VALUES(52,100),(52,101)").Error)
	}
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_reprobe_budgets(connection BIGINT,used BIGINT)").Error)
	require.NoError(t, g.Exec("INSERT INTO _tool_github_reprobe_budgets VALUES(52,100)").Error)
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_family_observations(task BIGINT)").Error)
	require.NoError(t, g.Exec("INSERT INTO _tool_github_family_observations VALUES(20)").Error)
	require.NoError(t, g.Exec("CREATE TABLE cicd_pipelines(id VARCHAR(255))").Error)
	require.NoError(t, g.Exec("INSERT INTO cicd_pipelines VALUES('github:GithubRun:52:100:1'),('github:GithubRun:52:101:1')").Error)
	database := dalgorm.NewDalgorm(g)
	tx := database.Begin()
	require.Nil(t, CleanupScope(tx, 52, "100"))
	require.Nil(t, tx.Commit())
	var count int64
	require.NoError(t, g.Raw("SELECT COUNT(*) FROM _tool_github_job_snapshots").Scan(&count).Error)
	require.EqualValues(t, 1, count)
	require.NoError(t, g.Raw("SELECT COUNT(*) FROM cicd_pipelines").Scan(&count).Error)
	require.EqualValues(t, 1, count)
	require.NoError(t, g.Raw("SELECT used FROM _tool_github_reprobe_budgets WHERE connection=52").Scan(&count).Error)
	require.EqualValues(t, 100, count)
	require.NoError(t, g.Raw("SELECT COUNT(*) FROM _tool_github_family_observations").Scan(&count).Error)
	require.EqualValues(t, 1, count)
	var fence struct {
		Generation uint64
		Task       uint64
		Request    string
	}
	require.NoError(t, g.Table("_tool_github_snapshot_scopes").Where("connection=52 AND repository_id=100").First(&fence).Error)
	require.EqualValues(t, 8, fence.Generation)
	require.Zero(t, fence.Task)
	require.Empty(t, fence.Request)
	// A rollback must preserve all remaining scope state.
	tx = database.Begin()
	require.Nil(t, CleanupScope(tx, 52, "101"))
	require.Nil(t, tx.Rollback())
	require.NoError(t, g.Raw("SELECT COUNT(*) FROM cicd_pipelines").Scan(&count).Error)
	require.EqualValues(t, 1, count)
}
