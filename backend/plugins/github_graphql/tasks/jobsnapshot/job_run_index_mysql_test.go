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
	"os"
	"testing"

	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/plugins/github/models"
	"github.com/apache/incubator-devlake/plugins/github/models/migrationscripts"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func TestGithubJobRunIndexMysqlUpgradeAndReplacement(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	defer raw.Close()
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	require.NoError(t, database.Migrator().DropTable(&models.GithubJob{}))
	require.NoError(t, database.AutoMigrate(&models.GithubJob{}))
	require.True(t, database.Migrator().HasIndex(&models.GithubJob{}, "idx_github_jobs_run"), "fresh schema has the same index")
	require.NoError(t, database.Migrator().DropIndex(&models.GithubJob{}, "idx_github_jobs_run"))
	// Include neighboring runs, repositories and connections with the same run ID.
	rows := make([]models.GithubJob, 0, 4002)
	for id := 1; id <= 4000; id++ {
		rows = append(rows, models.GithubJob{ConnectionId: 52, RepoId: 100, ID: id, RunID: (id-1)/4 + 1})
	}
	rows = append(rows, models.GithubJob{ConnectionId: 53, RepoId: 100, ID: 1, RunID: 500}, models.GithubJob{ConnectionId: 52, RepoId: 101, ID: 1, RunID: 500})
	require.NoError(t, database.CreateInBatches(rows, 200).Error)
	res := contextimpl.NewDefaultBasicRes(nil, nil, dalgorm.NewDalgorm(database))
	found := false
	for _, script := range migrationscripts.All() {
		if script.Version() != 20261217000000 {
			continue
		}
		found = true
		require.Nil(t, script.Up(res))
		require.Nil(t, script.Up(res), "online installation / retry is idempotent")
	}
	require.True(t, found, "upgrade migration is registered")
	var columns []string
	require.NoError(t, database.Raw("SELECT column_name FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='_tool_github_jobs' AND index_name='idx_github_jobs_run' ORDER BY seq_in_index").Scan(&columns).Error)
	require.Equal(t, []string{"connection_id", "repo_id", "run_id"}, columns)
	var count int64
	require.NoError(t, database.Model(&models.GithubJob{}).Count(&count).Error)
	require.EqualValues(t, 4002, count, "migration preserves rows")
	require.NoError(t, database.Exec("ANALYZE TABLE _tool_github_jobs").Error)
	var plan []struct {
		Key  string
		Rows int64
	}
	require.NoError(t, database.Raw("EXPLAIN DELETE FROM _tool_github_jobs WHERE connection_id=52 AND repo_id=100 AND run_id=500").Scan(&plan).Error)
	require.Len(t, plan, 1)
	require.Equal(t, "idx_github_jobs_run", plan[0].Key)
	require.LessOrEqual(t, plan[0].Rows, int64(8), "replacement must not scan the whole repository")
	require.NoError(t, database.Where("connection_id=? AND repo_id=? AND run_id=?", 52, 100, 500).Delete(&models.GithubJob{}).Error)
	require.NoError(t, database.Model(&models.GithubJob{}).Count(&count).Error)
	require.EqualValues(t, 3998, count, "other scopes and runs remain")
}
