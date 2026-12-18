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
	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/metricrecovery"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/models/domainlayer"
	"github.com/apache/incubator-devlake/core/models/domainlayer/code"
	"github.com/apache/incubator-devlake/core/models/domainlayer/crossdomain"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/models/domainlayer/ticket"
	"github.com/apache/incubator-devlake/core/plugin"
	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
	"time"
)

func TestRecoveryMysqlRealDeploymentGenerationKeepsLegacyAndEarlierOutput(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-dora-recovery-test-secret")
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name)
	tables := []interface{}{&code.PullRequest{}, &code.PullRequestCommit{}, &code.PullRequestComment{}, &code.CommitsDiff{}, &ticket.Incident{}, &crossdomain.ProjectPrMetric{}, &crossdomain.ProjectIncidentDeploymentRelationship{}, &metricrecovery.PrMetric{}, &metricrecovery.IncidentDeployment{}, &devops.CICDPipeline{}, &devops.CICDTask{}, &devops.CiCDPipelineCommit{}, &devops.CICDDeployment{}, &devops.CicdDeploymentCommit{}, &metricrecovery.Deployment{}, &metricrecovery.DeploymentCommit{}, &crossdomain.ProjectMapping{}, &models.Task{}, &models.Pipeline{}, &jobsnapshot.Record{}, &jobsnapshot.FamilyProgress{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	require.NoError(t, database.Exec("DROP TABLE IF EXISTS _devlake_cci_collection_receipts").Error)
	require.NoError(t, database.Exec("CREATE TABLE _devlake_cci_collection_receipts(request VARCHAR(36) PRIMARY KEY,pipeline BIGINT,cancel_requested BOOLEAN)").Error)
	db := dalgorm.NewDalgorm(database)
	logger, e := logruslog.NewDefaultLogger(logrus.New())
	require.NoError(t, e)
	resources := contextimpl.NewDefaultBasicRes(viper.New(), logger, db)
	scope := "github:GithubRepo:1:100"
	require.NoError(t, database.Create(&crossdomain.ProjectMapping{ProjectName: "project1", Table: "cicd_scopes", RowId: scope}).Error)
	finished := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"github:GithubRun:1:100:11", "github:GithubRun:1:100:12"} {
		date := finished.Add(time.Duration(i) * time.Hour)
		require.NoError(t, database.Create(&devops.CICDPipeline{DomainEntity: domainlayer.DomainEntity{Id: id}, CicdScopeId: scope, Type: devops.DEPLOYMENT, Result: devops.RESULT_SUCCESS, Environment: devops.PRODUCTION, TaskDatesInfo: devops.TaskDatesInfo{CreatedDate: date.Add(-time.Hour), StartedDate: &date, FinishedDate: &date}}).Error)
		require.NoError(t, database.Create(&devops.CiCDPipelineCommit{PipelineId: id, CommitSha: id, RepoUrl: "https://example.invalid/repo", RepoId: scope}).Error)
	}
	require.NoError(t, database.Create(&crossdomain.ProjectMapping{ProjectName: "project1", Table: "repos", RowId: scope}).Error)
	require.NoError(t, database.Create(&crossdomain.ProjectMapping{ProjectName: "project1", Table: "boards", RowId: "board1"}).Error)
	merged := finished.Add(30 * time.Minute)
	incidentDate := finished.Add(2 * time.Hour)
	resolved := finished.Add(3 * time.Hour)
	require.NoError(t, database.Create(&code.PullRequest{DomainEntity: domainlayer.DomainEntity{Id: "pr1"}, BaseRepoId: scope, CreatedDate: finished.Add(-time.Hour), MergedDate: &merged, MergeCommitSha: "merge1"}).Error)
	require.NoError(t, database.Create(&code.CommitsDiff{NewCommitSha: "github:GithubRun:1:100:12", OldCommitSha: "github:GithubRun:1:100:11", CommitSha: "merge1"}).Error)
	require.NoError(t, database.Create(&ticket.Incident{DomainEntity: domainlayer.DomainEntity{Id: "incident1"}, ScopeId: "board1", Table: "boards", CreatedDate: &incidentDate, ResolutionDate: &resolved}).Error)
	run := func(generation uint64, version int) {
		if version != 0 {
			require.NoError(t, database.Create(&models.Pipeline{Model: common.Model{ID: generation}, Status: models.TASK_RUNNING}).Error)
			require.NoError(t, database.Create(&models.Task{Model: common.Model{ID: generation + 1}, PipelineId: generation, Plugin: "dora", Status: models.TASK_RUNNING}).Error)
			require.NoError(t, database.Exec("INSERT INTO _devlake_cci_collection_receipts VALUES(?,?,false)", uuid.NewString(), generation).Error)
		}
		metas := []plugin.SubTaskMeta{DeploymentGeneratorMeta, DeploymentCommitsGeneratorMeta, EnrichPrevSuccessDeploymentCommitMeta, CalculateChangeLeadTimeMeta, ConnectIncidentToDeploymentMeta}
		names := map[string]bool{}
		for _, meta := range metas {
			names[meta.Name] = true
		}
		task := contextimpl.NewDefaultTaskContext(context.Background(), resources, "dora", names, nil)
		policy := &models.SyncPolicy{}
		policy.FullSync = true
		task.SetSyncPolicy(policy)
		task.SetData(&DoraTaskData{Options: &DoraOptions{ProjectName: "project1", CCIMetricRecoveryVersion: version}})
		for _, meta := range metas {
			sub, err := task.SubTaskContext(meta.Name)
			require.NoError(t, err)
			require.NoError(t, collectionjournal.Run(sub, generation, generation+1, meta.EntryPoint, func(*models.CollectionObservation) errors.Error { return nil }))
		}
	}
	// Ordinary computation first establishes the prior result that recovery must preserve.
	run(1, 0)
	var prior []devops.CicdDeploymentCommit
	require.NoError(t, database.Order("id").Find(&prior).Error)
	require.Len(t, prior, 2)
	var priorPr crossdomain.ProjectPrMetric
	var priorIncident crossdomain.ProjectIncidentDeploymentRelationship
	require.NoError(t, database.First(&priorPr).Error)
	require.NoError(t, database.First(&priorIncident).Error)
	require.NotNil(t, priorPr.PrDeployTime)
	require.EqualValues(t, 30, *priorPr.PrDeployTime)
	require.Equal(t, prior[1].CicdDeploymentId, priorIncident.DeploymentId)
	require.NoError(t, database.Create(&jobsnapshot.FamilyProgress{Task: 20, Run: 11, Connection: 1, RepositoryID: 100, Attempt: 1, Generation: 7}).Error)
	require.NoError(t, database.Create(&jobsnapshot.Record{ObservedAt: finished, Connection: 1, RepositoryID: 100, Run: 11, Attempt: 1, State: string(jobsnapshot.Complete), CompleteTask: 20, CompletePipeline: 10, Generation: 7}).Error)
	run(10, 1)
	var recovery []metricrecovery.DeploymentCommit
	require.NoError(t, database.Where("recovery_pipeline=10").Find(&recovery).Error)
	require.Len(t, recovery, 1)
	require.Equal(t, prior[0].Id, recovery[0].Id)
	require.Equal(t, prior[0].FinishedDate, recovery[0].FinishedDate)
	require.Empty(t, recovery[0].PrevSuccessDeploymentCommitId)
	var isolatedPr metricrecovery.PrMetric
	var isolatedIncident metricrecovery.IncidentDeployment
	require.NoError(t, database.Where("recovery_pipeline=10").First(&isolatedPr).Error)
	require.NoError(t, database.Where("recovery_pipeline=10").First(&isolatedIncident).Error)
	require.Nil(t, isolatedPr.PrDeployTime, "missing deployment must not borrow the legacy result")
	require.Equal(t, prior[0].CicdDeploymentId, isolatedIncident.DeploymentId)
	var after []devops.CicdDeploymentCommit
	require.NoError(t, database.Order("id").Find(&after).Error)
	require.Equal(t, prior, after)
	// A later collection has both runs. It cannot overwrite the earlier isolated result.
	require.NoError(t, database.Model(&jobsnapshot.Record{}).Where("run=11").Updates(map[string]interface{}{"complete_pipeline": 30, "complete_task": 40}).Error)
	require.NoError(t, database.Create(&jobsnapshot.FamilyProgress{Task: 40, Run: 11, Connection: 1, RepositoryID: 100, Attempt: 1, Generation: 7}).Error)
	require.NoError(t, database.Create(&jobsnapshot.FamilyProgress{Task: 40, Run: 12, Connection: 1, RepositoryID: 100, Attempt: 1, Generation: 8}).Error)
	require.NoError(t, database.Create(&jobsnapshot.Record{ObservedAt: finished, Connection: 1, RepositoryID: 100, Run: 12, Attempt: 1, State: string(jobsnapshot.Complete), CompleteTask: 40, CompletePipeline: 30, Generation: 8}).Error)
	run(30, 1)
	recovery = nil
	require.NoError(t, database.Where("recovery_pipeline=30").Order("id").Find(&recovery).Error)
	require.Len(t, recovery, 2)
	require.Equal(t, recovery[0].Id, recovery[1].PrevSuccessDeploymentCommitId)
	var count int64
	require.NoError(t, database.Model(&metricrecovery.DeploymentCommit{}).Where("recovery_pipeline=10").Count(&count).Error)
	require.Equal(t, int64(1), count)
	require.NoError(t, database.Order("id").Find(&after).Error)
	require.Equal(t, prior, after)
	isolatedPr = metricrecovery.PrMetric{}
	isolatedIncident = metricrecovery.IncidentDeployment{}
	require.NoError(t, database.Where("recovery_pipeline=30").First(&isolatedPr).Error)
	require.NoError(t, database.Where("recovery_pipeline=30").First(&isolatedIncident).Error)
	require.Equal(t, priorPr.PrDeployTime, isolatedPr.PrDeployTime)
	require.Equal(t, priorIncident.DeploymentId, isolatedIncident.DeploymentId)
	var preservedPr crossdomain.ProjectPrMetric
	var preservedIncident crossdomain.ProjectIncidentDeploymentRelationship
	require.NoError(t, database.First(&preservedPr).Error)
	require.NoError(t, database.First(&preservedIncident).Error)
	require.Equal(t, priorPr, preservedPr)
	require.Equal(t, priorIncident, preservedIncident)
}
