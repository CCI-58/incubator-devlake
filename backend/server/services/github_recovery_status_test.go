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
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
)

func TestReceiptNativeHistoryStatusScopeAndResolutionMysql(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-native-history-test-secret")
	g, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := g.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, g.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	old := db
	db = dalgorm.NewDalgorm(g)
	t.Cleanup(func() { db = old })
	require.NoError(t, g.Migrator().DropTable(&models.Task{}))
	require.NoError(t, g.AutoMigrate(&models.Task{}))
	require.NoError(t, g.Exec("DROP TABLE IF EXISTS _tool_github_native_job_gaps").Error)
	require.NoError(t, g.Exec("CREATE TABLE _tool_github_native_job_gaps(connection BIGINT,repository_id BIGINT,resolved_at DATETIME NULL)").Error)
	t.Cleanup(func() { require.NoError(t, g.Exec("DROP TABLE _tool_github_native_job_gaps").Error) })
	for i := 0; i < 2; i++ {
		require.NoError(t, g.Create(&models.Task{PipelineId: 1, Plugin: "github_graphql", Options: map[string]interface{}{"connectionId": 1, "githubId": 100}}).Error)
	}
	require.NoError(t, g.Exec("INSERT INTO _tool_github_native_job_gaps VALUES(1,100,NULL),(1,200,NULL),(2,100,NULL)").Error)
	result := nativeJobHistoryStatus(collectionReceiptRow{Pipeline: 1})
	require.NotNil(t, result)
	require.Equal(t, "HISTORY_UNAVAILABLE", result.State)
	require.EqualValues(t, 1, result.Pending)
	require.Zero(t, result.Confirmed, "do not invent a completion percentage")
	require.Nil(t, nativeJobHistoryStatus(collectionReceiptRow{Pipeline: 2}))
	require.NoError(t, g.Exec("UPDATE _tool_github_native_job_gaps SET resolved_at=NOW() WHERE connection=1 AND repository_id=100").Error)
	result = nativeJobHistoryStatus(collectionReceiptRow{Pipeline: 1})
	require.NotNil(t, result)
	require.Equal(t, "HISTORY_CLEAR", result.State)
	require.Zero(t, result.Pending)
}
