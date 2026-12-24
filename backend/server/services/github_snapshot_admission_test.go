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
	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"os"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

// 変更理由(C59-2009): native fallback が family 入場要件(全ステージ+finalizer必須)と予約降格ブロックを
// スキップし、原生(version 0 相当)収集を DB アクセスなしで許可することを検証する。
func TestGithubSnapshotNativeFallbackBypassesFamilyAdmission(t *testing.T) {
	cfg := config.GetConfig()
	defer cfg.Set("CCI_GITHUB_FAMILY_NATIVE_FALLBACK", false)

	incomplete := models.PipelinePlan{{&models.PipelineTask{Plugin: "github_graphql",
		Options:  map[string]interface{}{"connectionId": 52, "githubId": int64(100), githubSnapshotOption: 1},
		Subtasks: githubfamilies.RequiredStages()[:3]}}}

	cfg.Set("CCI_GITHUB_FAMILY_NATIVE_FALLBACK", false)
	_, err := checkGithubSnapshotPlan(nil, incomplete, true, true)
	require.Error(t, err, "without fallback, an incomplete version=1 family plan is rejected")

	cfg.Set("CCI_GITHUB_FAMILY_NATIVE_FALLBACK", true)
	scopes, err := checkGithubSnapshotPlan(nil, incomplete, true, true)
	require.NoError(t, err, "fallback admits as native without touching the DB")
	require.Empty(t, scopes, "fallback reserves no snapshot scope")

	scopes, err = checkGithubSnapshotPlan(nil, snapshotPlan(1, 100), true, true)
	require.NoError(t, err)
	require.Empty(t, scopes)

	// 変更理由(C59-2009): fallback 時は family/recovery 能力を 0 と報告し、CCI が能力交渉で family を
	// 要求しなくなる(CCI 側改修不要の核)。能力 0 は DB アクセス前に返るため nil db でも検証できる。
	require.Equal(t, 0, GithubFamilyCapability(), "fallback reports no family capability")
	require.Equal(t, 0, GithubRecoveryCapability(), "recovery capability is 0 when family capability is 0")
}

func snapshotPlan(version int, repository int64) models.PipelinePlan {
	options := map[string]interface{}{"connectionId": 52, "githubId": repository}
	subtasks := githubfamilies.RequiredStages()[:6]
	if version != 0 {
		options[githubSnapshotOption] = version
		subtasks = append(subtasks, githubfamilies.Finalizer)
	}
	return models.PipelinePlan{{&models.PipelineTask{Plugin: "github_graphql", Options: options, Subtasks: subtasks}}}
}

func TestReceiptGithubSnapshotAdmissionMysql(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-collection-test-secret")
	g, e := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, e)
	raw, e := g.DB()
	require.NoError(t, e)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, g.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	database := dalgorm.NewDalgorm(g)
	tables := []interface{}{&githubSnapshotReservation{}, &models.Task{}, &models.Pipeline{}, &collectionReceiptRow{}}
	require.NoError(t, g.Migrator().DropTable(tables...))
	require.NoError(t, g.AutoMigrate(&models.Task{}, &models.Pipeline{}, &collectionReceiptRow{}))
	t.Cleanup(func() { require.NoError(t, g.Migrator().DropTable(&githubSnapshotReservation{})) })
	// Legacy operation remains available before activation, even without migration.
	_, err := checkGithubSnapshotPlan(database, snapshotPlan(0, 100), false, false)
	require.Nil(t, err)
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(1, 100), false, true)
	require.NotNil(t, err)
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(1, 100), true, false)
	require.NotNil(t, err)
	require.NoError(t, g.AutoMigrate(&githubSnapshotReservation{}))
	for _, version := range []int{-1, 2} {
		_, err = checkGithubSnapshotPlan(database, snapshotPlan(version, 100), true, true)
		require.NotNil(t, err)
	}
	incomplete := snapshotPlan(1, 100)
	incomplete[0][0].Subtasks = incomplete[0][0].Subtasks[:6]
	_, err = checkGithubSnapshotPlan(database, incomplete, true, true)
	require.NotNil(t, err)
	scopes, err := checkGithubSnapshotPlan(database, snapshotPlan(1, 100), true, true)
	require.Nil(t, err)
	require.Len(t, scopes, 1)
	tx := database.Begin()
	require.Nil(t, reserveGithubSnapshotScopes(tx, scopes))
	require.Nil(t, tx.Rollback())
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(0, 100), false, false)
	require.Nil(t, err, "failed admission must not activate")
	tx = database.Begin()
	require.Nil(t, reserveGithubSnapshotScopes(tx, scopes))
	require.Nil(t, tx.Commit())
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(0, 100), false, false)
	require.NotNil(t, err, "native/UI legacy purge is blocked")
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(0, 100), true, true)
	require.NotNil(t, err, "receipt does not permit downgrading a protected scope")
	defaults := snapshotPlan(0, 100)
	defaults[0][0].Subtasks = nil
	_, err = checkGithubSnapshotPlan(database, defaults, false, false)
	require.NotNil(t, err, "default subtasks include purges")
	_, err = checkGithubSnapshotPlan(database, snapshotPlan(0, 101), false, false)
	require.Nil(t, err, "another repository keeps native cron")
	unrelated := snapshotPlan(0, 100)
	unrelated[0][0].Subtasks = []string{"Collect Issues", "Convert Issues"}
	_, err = checkGithubSnapshotPlan(database, unrelated, false, false)
	require.Nil(t, err, "unrelated entities keep their old path")
	// A finished DB status is insufficient while an execution writer still exists.
	now := time.Now().UTC()
	pipeline := models.Pipeline{Status: models.TASK_COMPLETED, FinishedAt: &now}
	pipeline.ID = 10
	require.Nil(t, database.Create(&pipeline))
	legacy := snapshotPlan(0, 100)[0][0]
	task := models.Task{PipelineId: 10, Plugin: legacy.Plugin, Options: legacy.Options, Subtasks: legacy.Subtasks, Status: models.TASK_COMPLETED, FinishedAt: &now}
	task.ID = 20
	require.Nil(t, database.Create(&task))
	require.Nil(t, checkGithubSnapshotWriters(database, scopes))
	require.Nil(t, runningTasks.Add(20, func() {}))
	require.NotNil(t, checkGithubSnapshotWriters(database, scopes))
	_, removeErr := runningTasks.Remove(20)
	require.Nil(t, removeErr)
	require.NoError(t, g.Model(&task).Update("status", models.TASK_CREATED).Error)
	require.NotNil(t, checkGithubSnapshotWriters(database, scopes), "already queued legacy task prevents activation")
	// Standalone task start rechecks reservations from another blueprint too.
	old := db
	db = database
	t.Cleanup(func() { db = old })
	require.NotNil(t, allowReceiptTaskStart(20))
}

func TestReceiptGithubFamilyActivationPreservesPlans(t *testing.T) {
	plan := snapshotPlan(0, 100)
	require.Nil(t, enableGithubFamilyPlan(plan))
	require.Equal(t, 1, plan[0][0].Options[githubSnapshotOption])
	require.Equal(t, githubfamilies.RequiredStages(), plan[0][0].Subtasks)
	require.Nil(t, enableGithubFamilyPlan(plan))
	require.Len(t, plan[0][0].Subtasks, 7, "repeat does not duplicate finalizer")
	partial := snapshotPlan(0, 100)
	partial[0][0].Subtasks = partial[0][0].Subtasks[:2]
	require.NotNil(t, enableGithubFamilyPlan(partial), "custom partial plan must not be expanded")
	rest := snapshotPlan(0, 100)
	rest[0][0].Plugin = "github"
	require.Nil(t, enableGithubFamilyPlan(rest))
	require.NotContains(t, rest[0][0].Options, githubSnapshotOption, "REST mode remains unchanged")
}
