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
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
)

func TestRecoveryMysqlContinuationOnlyForKnownFinalizerAndIsolatedOutputs(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-recovery-test-secret")
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	old := db
	db = dalgorm.NewDalgorm(database)
	t.Cleanup(func() { db = old })
	tables := []interface{}{&models.Task{}, &models.Subtask{}, &models.CollectionObservation{}, &collectionReceiptRow{}, &githubfamilies.Observation{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	task, payload, stages, events := githubJournalFixture(true)
	task.Options = map[string]interface{}{"connectionId": 1, "githubId": 100, "cciJobSnapshotVersion": 1, "cciJobRecoveryVersion": 1}
	payload.Recovery = &githubfamilies.RecoverySummary{Version: 1}
	payload.Request = "22222222-2222-4222-8222-222222222222"
	options, _ := json.Marshal(task.Options)
	payload.OptionsHash = fmt.Sprintf("%x", sha256.Sum256(options))
	body, _ := json.Marshal(payload)
	require.NoError(t, database.Create(&task).Error)
	require.NoError(t, database.Create(&stages).Error)
	require.NoError(t, database.Create(&events).Error)
	require.NoError(t, database.Create(&collectionReceiptRow{Request: payload.Request, Pipeline: 10, Blueprint: 159}).Error)
	require.NoError(t, database.Create(&githubfamilies.Observation{RecordedAt: task.CreatedAt, Task: 20, Pipeline: 10, Payload: string(body), Hash: fmt.Sprintf("%x", sha256.Sum256(body))}).Error)
	metric := models.Task{Model: common.Model{ID: 21}, PipelineId: 10, Plugin: "dora", Status: models.TASK_CREATED, Options: map[string]interface{}{"cciMetricRecoveryVersion": 1}}
	require.NoError(t, database.Create(&metric).Error)
	require.True(t, canContinueGithubRecovery(10, []uint64{20}))
	require.NoError(t, database.Model(&collectionReceiptRow{}).Where("pipeline=10").Update("cancel_requested", true).Error)
	require.False(t, canContinueGithubRecovery(10, []uint64{20}))
	require.NoError(t, database.Model(&collectionReceiptRow{}).Where("pipeline=10").Update("cancel_requested", false).Error)
	metric.Options["cciMetricRecoveryVersion"] = 0
	require.NoError(t, database.Save(&metric).Error)
	require.False(t, canContinueGithubRecovery(10, []uint64{20}))
	metric.Options["cciMetricRecoveryVersion"] = 1
	require.NoError(t, database.Save(&metric).Error)
	require.NoError(t, database.Where("event='SUBTASK_SOURCE_INCOMPLETE'").Delete(&models.CollectionObservation{}).Error)
	require.False(t, canContinueGithubRecovery(10, []uint64{20}))
	require.NoError(t, database.Create(&events[len(events)-1]).Error)
	require.True(t, canContinueGithubRecovery(10, []uint64{20}))
	require.NoError(t, database.Model(&models.Subtask{}).Where("task_id=20 AND name=?", stages[0].Name).Update("is_failed", true).Error)
	require.False(t, canContinueGithubRecovery(10, []uint64{20}))
}

func TestRecoveryPlanRejectsUncoordinatedIsolation(t *testing.T) {
	makePlan := func(github, metric interface{}) models.PipelinePlan {
		return models.PipelinePlan{models.PipelineStage{
			&models.PipelineTask{Plugin: "github_graphql", Options: map[string]interface{}{"cciJobRecoveryVersion": github}},
			&models.PipelineTask{Plugin: "dora", Options: map[string]interface{}{"cciMetricRecoveryVersion": metric}},
		}}
	}
	require.Nil(t, validateMetricRecoveryPlan(makePlan(0, 0), false, false))
	require.Nil(t, validateMetricRecoveryPlan(makePlan(1, 1), true, true))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(1, 1), false, true))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(1, 1), true, false))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(0, 1), true, true))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(1, 0), true, true))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(1, 2), true, true))
	require.NotNil(t, validateMetricRecoveryPlan(makePlan(1, "1"), true, true))
	plan := makePlan(1, 1)
	plan[0] = append(plan[0], &models.PipelineTask{Plugin: "refdiff"})
	require.NotNil(t, validateMetricRecoveryPlan(plan, true, true))
}
