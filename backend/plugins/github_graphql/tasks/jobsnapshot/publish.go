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
	"encoding/json"
	"fmt"
	"strings"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/models/domainlayer/devops"
	"github.com/apache/incubator-devlake/core/models/domainlayer/didgen"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
)

// PublishRunFamily must run inside SaveOwned's transaction after ownership is verified.
// It uses the same converters/IDs as the existing GitHub collector. All candidate
// rows are validated before the first delete, and an empty set is accepted only
// with an explicitly complete snapshot. Other repositories and shared commits are
// never deleted. Derived DORA deployments remain unchanged until their downstream
// task runs; a caller must not certify that downstream task on this publication.
func PublishRunFamily(tx dal.Transaction, snapshot Snapshot, data *githubTasks.GithubTaskData, origin common.RawDataOrigin) errors.Error {
	if tx == nil || snapshot.State != Complete || !snapshot.Identity.valid() || snapshot.Jobs == nil || len(snapshot.Run) == 0 || data == nil || data.Options == nil || data.RegexEnricher == nil ||
		data.Options.ConnectionId != snapshot.Identity.Connection || int64(data.Options.GithubId) != snapshot.Identity.RepositoryID || origin.RawDataTable == "" || origin.RawDataParams == "" {
		return errors.BadInput.New("invalid GitHub run family publication")
	}
	var run models.GithubRun
	if json.Unmarshal(snapshot.Run, &run) != nil || int64(run.ID) != snapshot.Identity.Run || run.RunAttempt != snapshot.Identity.Attempt || run.CheckSuiteID != snapshot.Identity.Suite || run.CheckSuiteNodeID != snapshot.Identity.SuiteNode || run.GithubCreatedAt == nil || run.GithubUpdatedAt == nil || !ValidRunStatus(run.Status) {
		return errors.BadInput.New("incomplete GitHub run body")
	}
	run.ConnectionId = data.Options.ConnectionId
	run.RepoId = data.Options.GithubId
	run.RawDataOrigin = origin
	run.Type = data.RegexEnricher.ReturnNameIfMatched(devops.DEPLOYMENT, run.Name)
	run.Environment = data.RegexEnricher.ReturnNameIfOmittedOrMatched(devops.PRODUCTION, run.Name, run.HeadBranch)
	var repo models.GithubRepo
	if err := tx.First(&repo, dal.Where("connection_id=? AND github_id=?", run.ConnectionId, run.RepoId)); err != nil {
		return err
	}
	domainRows, err := githubTasks.ConvertGithubRun(data, &run, &repo)
	if err != nil {
		return err
	}
	rows := []interface{}{&run}
	rows = append(rows, domainRows...)
	if err := ValidateJobs(snapshot.Identity, snapshot.Jobs); err != nil {
		return errors.BadInput.New(err.Error())
	}
	for _, job := range snapshot.Jobs {
		// GraphQL uses CheckRun databaseId, not Actions Job ID, in both tool PK
		// and domain ID. Reusing REST job.id here would duplicate historic tasks.
		row := &models.GithubJob{ConnectionId: run.ConnectionId, RepoId: run.RepoId, ID: int(job.CheckRunID), RunID: run.ID,
			NodeID: job.NodeID, HTMLURL: job.HTMLURL, Name: job.Name, Status: strings.ToUpper(job.Status), Conclusion: strings.ToUpper(job.Conclusion),
			StartedAt: job.StartedAt, CompletedAt: job.CompletedAt, Steps: []byte(job.Steps), CheckRunURL: job.CheckRunURL,
			Type:        data.RegexEnricher.ReturnNameIfMatched(devops.DEPLOYMENT, job.Name),
			Environment: data.RegexEnricher.ReturnNameIfOmittedOrMatched(devops.PRODUCTION, job.Name)}
		row.RawDataOrigin = origin
		converted, e := githubTasks.ConvertGithubJob(data, row)
		if e != nil {
			return e
		}
		rows = append(rows, row)
		rows = append(rows, converted...)
	}
	pipelineID := didgen.NewDomainIdGenerator(&models.GithubRun{}).Generate(run.ConnectionId, run.RepoId, run.ID)
	scopeID := didgen.NewDomainIdGenerator(&models.GithubRepo{}).Generate(run.ConnectionId, run.RepoId)
	if err := tx.Delete(&devops.CICDTask{}, dal.Where("pipeline_id=? AND cicd_scope_id=?", pipelineID, scopeID)); err != nil {
		return err
	}
	if err := tx.Delete(&models.GithubJob{}, dal.Where("connection_id=? AND repo_id=? AND run_id=?", run.ConnectionId, run.RepoId, run.ID)); err != nil {
		return err
	}
	if err := tx.Delete(&devops.CiCDPipelineCommit{}, dal.Where("pipeline_id=?", pipelineID)); err != nil {
		return err
	}
	for _, row := range rows {
		sourced, ok := row.(common.GetRawDataOrigin)
		if !ok {
			return errors.Default.New(fmt.Sprintf("GitHub publication missing provenance for %T", row))
		}
		*sourced.GetRawDataOrigin() = origin
		if err := tx.CreateOrUpdate(row); err != nil {
			return err
		}
	}
	return nil
}

// Complete describes enumeration at the observation time, not workflow success.
// Waiting/running workflows must keep their normal converter status instead of
// disappearing from the domain tables or indefinitely blocking all metrics.
func ValidRunStatus(status string) bool {
	switch strings.ToLower(status) {
	case "completed", "in_progress", "queued", "waiting", "pending", "requested":
		return true
	default:
		return false
	}
}
