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

package migrationscripts

import (
	"github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/migrationscripts/archived"
	"time"
)

type addRecoveryOutputs struct{}

func (*addRecoveryOutputs) Version() uint64 { return 20261218130000 }
func (*addRecoveryOutputs) Name() string    { return "isolate metric recovery output by pipeline" }
func (*addRecoveryOutputs) Up(res context.BasicRes) errors.Error {
	for _, table := range []interface{}{&recoveryDeployment20261218{}, &recoveryDeploymentCommit20261218{}, &recoveryPrMetric20261218{}, &recoveryIncidentDeployment20261218{}} {
		if err := res.GetDal().AutoMigrate(table); err != nil {
			return err
		}
	}
	return nil
}

type RecoveryDates20261218 struct {
	CreatedDate  time.Time
	QueuedDate   *time.Time
	StartedDate  *time.Time
	FinishedDate *time.Time
}

type recoveryDeployment20261218 struct {
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`

	archived.DomainEntity
	CicdScopeId         string `gorm:"index;type:varchar(255)"`
	Name                string `gorm:"type:varchar(255)"`
	DisplayTitle        string
	Url                 string
	Result              string `gorm:"type:varchar(100)"`
	Status              string `gorm:"type:varchar(100)"`
	OriginalStatus      string `gorm:"type:varchar(100)"`
	OriginalResult      string `gorm:"type:varchar(100)"`
	Environment         string `gorm:"type:varchar(255)"`
	OriginalEnvironment string `gorm:"type:varchar(255)"`
	RecoveryDates20261218
	DurationSec       *float64
	QueuedDurationSec *float64
	SubtaskName       string `gorm:"type:varchar(255)"`
}

func (recoveryDeployment20261218) TableName() string { return "_cci_recovery_cicd_deployments" }

type recoveryDeploymentCommit20261218 struct {
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`

	archived.DomainEntity
	CicdScopeId         string `gorm:"index;type:varchar(255)"`
	CicdDeploymentId    string `gorm:"type:varchar(255)"` // if it is converted from a cicd_pipeline_commit
	Name                string `gorm:"type:varchar(255)"`
	DisplayTitle        string
	Url                 string
	Result              string `gorm:"type:varchar(100)"`
	Status              string `gorm:"type:varchar(100)"`
	OriginalStatus      string `gorm:"type:varchar(100)"`
	OriginalResult      string `gorm:"type:varchar(100)"`
	Environment         string `gorm:"type:varchar(255)"`
	OriginalEnvironment string `gorm:"type:varchar(255)"`
	RecoveryDates20261218
	DurationSec                   *float64
	QueuedDurationSec             *float64
	CommitSha                     string `gorm:"primaryKey;type:varchar(255)"`
	CommitMsg                     string
	RefName                       string `gorm:"type:varchar(255)"` // to delete?
	RepoId                        string `gorm:"type:varchar(255)"`
	RepoUrl                       string `gorm:"index;not null"`
	PrevSuccessDeploymentCommitId string `gorm:"type:varchar(255)"`
	SubtaskName                   string `gorm:"type:varchar(255)"`
}

func (recoveryDeploymentCommit20261218) TableName() string {
	return "_cci_recovery_cicd_deployment_commits"
}

type recoveryPrMetric20261218 struct {
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`

	archived.DomainEntity
	ProjectName        string `gorm:"primaryKey;type:varchar(100)"`
	FirstCommitSha     string
	PrCodingTime       *int64
	FirstReviewId      string
	PrPickupTime       *int64
	PrReviewTime       *int64
	DeploymentCommitId string
	PrDeployTime       *int64
	PrCycleTime        *int64

	FirstCommitAuthoredDate *time.Time
	FirstCommentDate        *time.Time
	PrCreatedDate           *time.Time
	PrMergedDate            *time.Time
	PrDeployedDate          *time.Time
}

func (recoveryPrMetric20261218) TableName() string { return "_cci_recovery_project_pr_metrics" }

type recoveryIncidentDeployment20261218 struct {
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`

	archived.DomainEntity
	ProjectName  string `gorm:"primaryKey;type:varchar(100)"`
	DeploymentId string
}

func (recoveryIncidentDeployment20261218) TableName() string {
	return "_cci_recovery_project_incident_deployment_relationships"
}
