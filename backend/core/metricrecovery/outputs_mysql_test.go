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

package metricrecovery

import (
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/models/domainlayer"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
	"time"
)

func TestRecoveryMysqlOutputsPreservePriorGenerationAndLegacy(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	require.NoError(t, database.Migrator().DropTable(&DeploymentCommit{}, &devops.CicdDeploymentCommit{}))
	require.NoError(t, database.AutoMigrate(&DeploymentCommit{}, &devops.CicdDeploymentCommit{}))
	db := dalgorm.NewDalgorm(database)
	original := devops.CicdDeploymentCommit{TaskDatesInfo: devops.TaskDatesInfo{CreatedDate: time.Now().UTC()}, DomainEntity: domainlayer.DomainEntity{Id: "run:repo"}, CommitSha: "abc", RepoUrl: "https://example.invalid/repo", Environment: devops.PRODUCTION, Result: devops.RESULT_SUCCESS}
	require.NoError(t, db.Create(&original))
	require.NoError(t, db.Create(Output(&original, 10)))
	original.Result = devops.RESULT_FAILURE
	require.NoError(t, db.Create(Output(&original, 20)))
	var retained, current, legacy devops.CicdDeploymentCommit
	require.NoError(t, db.All(&retained, dal.From(Table("cicd_deployment_commits", 10)+" dc")))
	require.NoError(t, db.All(&current, dal.From(Table("cicd_deployment_commits", 20)+" dc")))
	require.NoError(t, db.First(&legacy))
	require.Equal(t, devops.RESULT_SUCCESS, retained.Result)
	require.Equal(t, devops.RESULT_FAILURE, current.Result)
	require.Equal(t, devops.RESULT_SUCCESS, legacy.Result)
	require.NoError(t, db.Exec("DELETE FROM _cci_recovery_cicd_deployment_commits WHERE recovery_pipeline=?", 20))
	n, e := db.Count(dal.From(Table("cicd_deployment_commits", 10) + " dc"))
	require.NoError(t, e)
	require.Equal(t, int64(1), n)
	n, e = db.Count(dal.From(&devops.CicdDeploymentCommit{}))
	require.NoError(t, e)
	require.Equal(t, int64(1), n)
}
