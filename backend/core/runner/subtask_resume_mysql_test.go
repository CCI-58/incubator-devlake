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

package runner

import (
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
	"time"
)

func TestResumeMysqlPreservesRowsAndClearsRetryFailure(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := db.DB()
	require.NoError(t, err)
	defer raw.Close()
	var database string
	require.NoError(t, db.Raw("SELECT DATABASE()").Scan(&database).Error)
	require.Equal(t, "lake_sourcecontrol_test", database, "refusing to modify a non-test database")
	require.NoError(t, db.AutoMigrate(&models.Subtask{}))
	taskID := uint64(time.Now().UnixNano())
	defer db.Where("task_id = ?", taskID).Delete(&models.Subtask{})
	now := time.Now().UTC().Truncate(time.Second)
	first := models.Subtask{TaskID: taskID, Name: "done", FinishedAt: &now}
	require.NoError(t, db.Create(&first).Error)
	resource := journalResources{db: dalgorm.NewDalgorm(db)}
	wanted := []models.Subtask{{TaskID: taskID, Name: "done"}, {TaskID: taskID, Name: "collect"}}
	for i := 0; i < 2; i++ {
		require.NoError(t, ensureSubtaskRecords(resource.db, taskID, wanted))
	}
	var rows []models.Subtask
	require.NoError(t, db.Where("task_id = ?", taskID).Order("id").Find(&rows).Error)
	require.Len(t, rows, 2)
	require.Equal(t, first.ID, rows[0].ID)
	require.True(t, rows[0].FinishedAt.Equal(now))
	entry := func(plugin.SubTaskContext) errors.Error { return errors.Default.New("upstream failed") }
	require.Error(t, runSubtask(resource, journalSubContext{}, taskID, 2, entry))
	var retried models.Subtask
	require.NoError(t, resource.db.First(&retried, dal.Where("task_id = ? AND name = ?", taskID, "collect")))
	require.True(t, retried.IsFailed)
	require.NotNil(t, retried.FinishedAt)
	require.NoError(t, runSubtask(resource, journalSubContext{}, taskID, 2, func(plugin.SubTaskContext) errors.Error { return nil }))
	require.NoError(t, resource.db.First(&retried, dal.Where("task_id = ? AND name = ?", taskID, "collect")))
	require.False(t, retried.IsFailed)
	require.NotNil(t, retried.FinishedAt)
	require.NoError(t, db.Where("task_id = ?", taskID).Find(&rows).Error)
	require.Len(t, rows, 2)
}
