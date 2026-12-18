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
	"fmt"
	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/domainlayer/crossdomain"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/plugin"
)

// Recovery output is never written to the ordinary DORA result tables. Pipeline
// identity comes from the runner, not from externally supplied task options.
type Deployment struct {
	devops.CICDDeployment
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`
}

func (Deployment) TableName() string { return "_cci_recovery_cicd_deployments" }

type DeploymentCommit struct {
	devops.CicdDeploymentCommit
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`
}

func (DeploymentCommit) TableName() string { return "_cci_recovery_cicd_deployment_commits" }

type PrMetric struct {
	crossdomain.ProjectPrMetric
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`
}

func (PrMetric) TableName() string { return "_cci_recovery_project_pr_metrics" }

type IncidentDeployment struct {
	crossdomain.ProjectIncidentDeploymentRelationship
	RecoveryPipeline uint64 `gorm:"primaryKey;autoIncrement:false"`
}

func (IncidentDeployment) TableName() string {
	return "_cci_recovery_project_incident_deployment_relationships"
}
func Tables() []dal.Tabler {
	return []dal.Tabler{&Deployment{}, &DeploymentCommit{}, &PrMetric{}, &IncidentDeployment{}}
}

func Pipeline(ctx plugin.SubTaskContext, version int) (uint64, errors.Error) {
	if version == 0 {
		return 0, nil
	}
	if version != 1 {
		return 0, errors.BadInput.New("unsupported metric recovery version")
	}
	execution, ok := collectionjournal.CurrentExecution(ctx)
	if !ok || !execution.FullSync {
		return 0, errors.Default.New("metric recovery requires runner identity and full collection")
	}
	n, err := ctx.GetDal().Count(dal.From("_devlake_cci_collection_receipts r"),
		dal.Join("JOIN _devlake_pipelines p ON p.id=r.pipeline"),
		dal.Join("JOIN _devlake_tasks t ON t.pipeline_id=p.id"),
		dal.Where("r.pipeline=? AND r.cancel_requested=0 AND p.status='TASK_RUNNING' AND p.finished_at IS NULL AND t.id=? AND t.status='TASK_RUNNING'", execution.Pipeline, execution.Task))
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, errors.Default.New("metric recovery receipt is not active")
	}
	return execution.Pipeline, nil
}

// Names are internal constants. Reject unsupported names instead of rewriting
// arbitrary SQL or interpolating identifiers supplied by a caller over HTTP.
func Table(base string, pipeline uint64) string {
	switch base {
	case "cicd_deployments", "cicd_deployment_commits", "project_pr_metrics", "project_incident_deployment_relationships":
	default:
		panic("unsupported recovery output")
	}
	if pipeline == 0 {
		return base
	}
	return fmt.Sprintf("(SELECT * FROM _cci_recovery_%s WHERE recovery_pipeline=%d)", base, pipeline)
}
func Output(value interface{}, pipeline uint64) interface{} {
	if pipeline == 0 {
		return value
	}
	switch v := value.(type) {
	case *devops.CICDDeployment:
		return &Deployment{*v, pipeline}
	case *devops.CicdDeploymentCommit:
		return &DeploymentCommit{*v, pipeline}
	case *crossdomain.ProjectPrMetric:
		return &PrMetric{*v, pipeline}
	case *crossdomain.ProjectIncidentDeploymentRelationship:
		return &IncidentDeployment{*v, pipeline}
	default:
		panic("unsupported recovery output")
	}
}

// Only families atomically published by this pipeline enter its isolated output.
// The consumer must separately prove the dependency closure before using it.
func ConfirmedPipeline(pipeline uint64) dal.Clause {
	return dal.Where(`EXISTS (
 SELECT 1 FROM _tool_github_family_progress f
 JOIN _tool_github_job_snapshots s ON s.connection=f.connection AND s.repository_id=f.repository_id AND s.run=f.run AND s.attempt=f.attempt
 WHERE p.id=CONCAT('github:GithubRun:',f.connection,':',f.repository_id,':',f.run)
 AND s.state='COMPLETE' AND s.complete_task=f.task AND s.complete_pipeline=? AND s.generation=f.generation
 AND NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots newer WHERE newer.connection=s.connection AND newer.repository_id=s.repository_id AND newer.run=s.run AND newer.attempt>s.attempt))`, pipeline)
}
