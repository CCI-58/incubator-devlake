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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/plugin"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
)

// runFamilyCollector has task-local execution state. Durable membership and
// ownership remain in the existing workset/scope tables. Recreated tasks must
// replay that workset, not infer success from a process-local flag.
type runFamilyCollector struct {
	publication  FamilyPublication
	normal       jobsnapshot.Fetch
	normalClient *helper.ApiAsyncClient
	principal    string
	work         *jobsnapshot.RunWorkset
	jobsDone     bool
	incomplete   int64
}

func NewRunFamilyCollector(ctx plugin.TaskContext, data *githubTasks.GithubTaskData, connection *models.GithubConnection, client *http.Client) (githubTasks.GithubRunFamilyCollector, errors.Error) {
	if data == nil || data.Options == nil || data.Options.CCIJobSnapshotVersion != 1 || connection == nil || client == nil || !ctx.GetConfigReader().GetBool("CCI_GITHUB_JOB_SNAPSHOT_ENABLED") {
		return nil, errors.BadInput.New("GitHub run family collection is disabled")
	}
	if data.Options.CCIJobRecoveryVersion < 0 || data.Options.CCIJobRecoveryVersion > 1 || (data.Options.CCIJobRecoveryVersion == 1 && !ctx.GetConfigReader().GetBool("CCI_GITHUB_RECOVERY_ENABLED")) {
		return nil, errors.BadInput.New("GitHub recovery is disabled")
	}
	// The scheduler must not multiply quota by the REST client's token pool.
	// HTTP itself uses exactly the GraphQL client's authenticated transport.
	single := *connection
	single.Token = strings.Split(connection.Token, ",")[0]
	normalClient, err := githubTasks.CreateApiClient(ctx, &single)
	if err != nil {
		return nil, err
	}
	normal, fetchErr := jobsnapshot.NewNormalRunFetch(connection.Endpoint, client, normalClient.GetTimeout(), normalClient.WorkerScheduler, normalClient.GetMaxRetry())
	if fetchErr != nil {
		normalClient.Release()
		return nil, errors.Convert(fetchErr)
	}
	params, err := errors.Convert01(json.Marshal(githubTasks.GithubApiParams{ConnectionId: data.Options.ConnectionId, Name: data.Options.Name}))
	if err != nil {
		normalClient.Release()
		return nil, err
	}
	return &runFamilyCollector{
		publication: FamilyPublication{DB: ctx.GetDal(), Data: data,
			Origin:       common.RawDataOrigin{RawDataTable: (jobsnapshot.RunWorkItem{}).TableName(), RawDataParams: string(params)},
			RESTEndpoint: connection.Endpoint, RESTClient: client, RESTTimeout: normalClient.GetTimeout(), Recovery: data.Options.CCIJobRecoveryVersion == 1},
		normal: normal, normalClient: normalClient,
		principal: jobsnapshot.PrincipalHash(connection.Endpoint, single.Token),
	}, nil
}

func (c *runFamilyCollector) Close() { c.normalClient.Release() }

func (c *runFamilyCollector) CollectRuns(ctx plugin.SubTaskContext) errors.Error {
	if c.work != nil {
		return errors.Convert(ctx.GetContext().Err())
	}
	data := c.publication.Data
	lease, err := jobsnapshot.AcquireTaskScope(ctx, c.publication.DB, data.Options.ConnectionId, int64(data.Options.GithubId), c.principal)
	if err != nil {
		return err
	}
	c.publication.Lease = lease
	execution, ok := collectionjournal.CurrentExecution(ctx)
	if !ok {
		return errors.BadInput.New("GitHub collection has no runner identity")
	}
	// CreatedAt is fixed across resumes. Reusing the persisted interval also
	// avoids extending a partially listed range after process restart.
	var task core.Task
	if err := c.publication.DB.First(&task, dal.Where("id=?", lease.Task)); err != nil {
		return err
	}
	from, until := time.Unix(0, 0).UTC(), task.CreatedAt.UTC().Truncate(time.Second)
	if execution.RequestedSince != nil {
		from = execution.RequestedSince.UTC().Truncate(time.Second)
		if from.Before(*execution.RequestedSince) {
			from = from.Add(time.Second)
		}
	} else if !execution.FullSync {
		return errors.BadInput.New("GitHub incremental collection requires an explicit lower bound")
	}
	var prior jobsnapshot.RunWorkset
	readErr := c.publication.DB.First(&prior, dal.Where("connection=? AND repository_id=?", lease.Connection, lease.RepositoryID))
	if readErr != nil && !c.publication.DB.IsErrorNotFound(readErr) {
		return readErr
	}
	if readErr == nil && prior.Task == lease.Task && prior.Request == lease.Request {
		if !prior.From.Equal(from) {
			return errors.BadInput.New("GitHub collection period changed")
		}
		until = prior.Until
	}
	work, collectErr := jobsnapshot.CollectRunWorkset(ctx.GetContext(), c.publication.DB, lease, from, until, c.normal)
	if collectErr != nil {
		return errors.Convert(collectErr)
	}
	c.work = &work
	c.incomplete = 0 // selected undated IDs are counted once by bounded recovery
	return nil
}

func (c *runFamilyCollector) CollectJobs(ctx plugin.SubTaskContext) errors.Error {
	if c.jobsDone {
		return errors.Convert(ctx.GetContext().Err())
	}
	if err := c.CollectRuns(ctx); err != nil {
		return err
	}
	if c.publication.Recovery {
		count, frozen, err := jobsnapshot.FrozenRecoveryOutcome(ctx.GetContext(), c.publication.DB, c.publication.Lease)
		if err != nil {
			return err
		}
		if frozen {
			c.incomplete = count
			c.jobsDone = true
			return nil
		}
	}
	// Confirm REST core quota using the same credential; never substitute the
	// GraphQL point allowance or a guessed fallback allowance.
	status, body, err := c.normal(ctx.GetContext(), "rate_limit", nil)
	if ctx.GetContext().Err() != nil {
		return errors.Convert(ctx.GetContext().Err())
	}
	var quota struct {
		Resources struct {
			Core struct {
				Limit int `json:"limit"`
			} `json:"core"`
		} `json:"resources"`
	}
	c.publication.RESTLimit = 0
	if err == nil && status == http.StatusOK && json.Unmarshal(body, &quota) == nil && quota.Resources.Core.Limit > 0 {
		c.publication.RESTLimit = quota.Resources.Core.Limit
	}
	// An unconfirmed allowance defers REST fallback; healthy GraphQL families
	// remain collectable without guessing a quota or marking absence.
	config := getJobCollectionConfig(ctx)
	batchSize, pageSize := config.InputStep, config.PageSize
	if batchSize < 1 || batchSize > 100 || pageSize < 1 || pageSize > 100 {
		return errors.BadInput.New("invalid GitHub family batch configuration")
	}
	phases := [][]bool{nil}
	if c.publication.Recovery {
		phases = [][]bool{{true}, {false}}
	}
	for _, phase := range phases {
		after := int64(0)
		for {
			rows, readErr := jobsnapshot.ReadRunWorkset(ctx.GetContext(), c.publication.DB, c.publication.Lease, after, batchSize, phase...)
			if readErr != nil {
				return readErr
			}
			if len(rows) == 0 {
				break
			}
			if err := c.collectRows(ctx, rows, pageSize); err != nil {
				return err
			}
			after = rows[len(rows)-1].RunID
		}
	}
	if c.publication.Recovery {
		if err := c.recoverDeferred(ctx, pageSize); err != nil {
			return err
		}
		remaining, err := jobsnapshot.PendingFamilyCount(ctx.GetContext(), c.publication.DB, c.publication.Lease)
		if err != nil {
			return err
		}
		c.incomplete = remaining
	}
	if err := jobsnapshot.RefreshUnknownDates(ctx.GetContext(), c.publication.DB, c.publication.Lease); err != nil {
		return err
	}
	c.jobsDone = true
	return nil
}

func (c *runFamilyCollector) collectRows(ctx plugin.SubTaskContext, rows []jobsnapshot.RunWorkItem, pageSize int) errors.Error {
	inputs := make([]FamilyInput, 0, len(rows))
	for _, row := range rows {
		if c.publication.Recovery {
			done, err := jobsnapshot.FamilyWasCompleted(ctx.GetContext(), c.publication.DB, c.publication.Lease, row.RunID)
			if err != nil {
				return err
			}
			if done {
				continue
			}
		}
		if !row.Listed {
			id, known, lookupErr := c.missingIdentity(row)
			if lookupErr != nil {
				return lookupErr
			}
			if !known {
				var recoveryErr error
				id, known, recoveryErr = jobsnapshot.RecoverRunIdentity(ctx.GetContext(), c.publication.DB, c.publication.Lease, id, c.publication.RESTEndpoint, c.publication.RESTClient, c.publication.RESTTimeout, c.publication.RESTLimit, c.publication.Recovery)
				if recoveryErr != nil {
					return errors.Convert(recoveryErr)
				}
			}
			if !known {
				c.incomplete++
				continue
			}
			outcome, resolveErr := c.publication.PublishMissing(ctx.GetContext(), id, time.Now().UTC())
			if resolveErr != nil {
				return errors.Convert(resolveErr)
			}
			c.incomplete += int64(len(outcome.Unavailable) + len(outcome.Deferred))
			continue
		}
		var parent struct {
			ID         int64  `json:"id"`
			Attempt    int    `json:"run_attempt"`
			Suite      int64  `json:"check_suite_id"`
			SuiteNode  string `json:"check_suite_node_id"`
			Status     string `json:"status"`
			Repository struct {
				ID       int64  `json:"id"`
				FullName string `json:"full_name"`
			} `json:"repository"`
		}
		if json.Unmarshal(row.RunBody, &parent) != nil || parent.ID != row.RunID || parent.Repository.ID != c.publication.Lease.RepositoryID {
			return errors.Default.New("GitHub workset parent identity changed")
		}
		id := jobsnapshot.Identity{Connection: c.publication.Lease.Connection, RepositoryID: parent.Repository.ID, Repository: parent.Repository.FullName, Run: parent.ID, Attempt: parent.Attempt, Suite: parent.Suite, SuiteNode: parent.SuiteNode}
		// Runs can exist before their suite is created. That is pending work, not
		// SOURCE_UNAVAILABLE and never an empty successful family.
		if !jobsnapshot.ValidRunStatus(parent.Status) {
			return errors.Default.New("unknown GitHub run status")
		}
		if parent.Suite == 0 || parent.SuiteNode == "" {
			if strings.EqualFold(parent.Status, "completed") {
				return errors.Default.New("GitHub completed run has no suite")
			}
			if err := jobsnapshot.SaveFamilyDiagnostic(ctx.GetContext(), c.publication.DB, c.publication.Lease, id, "SUITE_PENDING", "SUITE_PENDING", 0); err != nil {
				return err
			}
			c.incomplete++
			continue
		}
		if jobsnapshot.ValidateJobs(id, []jobsnapshot.Job{}) != nil {
			return errors.Default.New("GitHub completed run has no valid suite identity")
		}
		inputs = append(inputs, FamilyInput{Identity: id, Run: row.RunBody})
	}
	if len(inputs) > 0 {
		outcome, publishErr := c.publication.PublishBatch(ctx.GetContext(), inputs, pageSize, time.Now().UTC())
		if publishErr != nil {
			return errors.Convert(publishErr)
		}
		c.incomplete += int64(len(outcome.Unavailable) + len(outcome.Deferred))
	}
	return nil
}

// Continue only deferred families. Completed snapshots remain fixed within the
// task; PRs, Jira, Sonar and the sealed Run listing are not collected again.
func (c *runFamilyCollector) recoverDeferred(ctx plugin.SubTaskContext, pageSize int) errors.Error {
	for {
		if done, err := jobsnapshot.FinishRecoveryIfLimited(ctx.GetContext(), c.publication.DB, c.publication.Lease); err != nil || done {
			return err
		}

		rows, err := jobsnapshot.RecoveryCandidates(ctx.GetContext(), c.publication.DB, c.publication.Lease)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		var before jobsnapshot.ReprobeBudget
		if err := c.publication.DB.First(&before, dal.Where("connection=?", c.publication.Lease.Connection)); err != nil {
			return err
		}
		if err := c.collectRows(ctx, rows, pageSize); err != nil {
			return err
		}
		var after jobsnapshot.ReprobeBudget
		if err := c.publication.DB.First(&after, dal.Where("connection=?", c.publication.Lease.Connection)); err != nil {
			return err
		}
		if done, err := jobsnapshot.FinishRecoveryIfLimited(ctx.GetContext(), c.publication.DB, c.publication.Lease); err != nil || done {
			return err
		}
		if before.Used == after.Used && before.StartedAt.Equal(after.StartedAt) {
			// Recheck cancellation/ownership at least once a minute while a shared
			// window or repository allocation prevents progress. Request caps do not
			// reset here: the deterministic bounded recovery ledger enforces them.
			timer := time.NewTimer(time.Minute)
			select {
			case <-ctx.GetContext().Done():
				timer.Stop()
				return errors.Convert(ctx.GetContext().Err())
			case <-timer.C:
			}
		}
	}
}

func (c *runFamilyCollector) Finalize(ctx plugin.SubTaskContext) errors.Error {
	if err := c.CollectJobs(ctx); err != nil {
		return err
	}
	// Freeze the outcome before returning success or known incompleteness. This
	// also rechecks ownership; terminal/writer proof remains the server's job.
	if err := jobsnapshot.FreezeTaskObservation(ctx, c.publication.DB, c.publication.Lease, c.incomplete); err != nil {
		return err
	}
	if c.incomplete != 0 {
		return errors.SourceIncomplete.New(fmt.Sprintf("CCI_GITHUB_SOURCE_INCOMPLETE: %d run families remain unconfirmed; prior data retained", c.incomplete))
	}
	return nil
}

// Choose the latest actually observed attempt. An ID alone, or an invalid old
// row, cannot be turned into a fabricated attempt/suite for fallback requests.
func (c *runFamilyCollector) missingIdentity(item jobsnapshot.RunWorkItem) (jobsnapshot.Identity, bool, errors.Error) {
	lease := c.publication.Lease
	var repo models.GithubRepo
	if err := c.publication.DB.First(&repo, dal.Where("connection_id=? AND github_id=?", lease.Connection, lease.RepositoryID)); err != nil {
		return jobsnapshot.Identity{}, false, err
	}
	id := jobsnapshot.Identity{Connection: lease.Connection, RepositoryID: lease.RepositoryID, Repository: repo.FullName, Run: item.RunID}
	var row models.GithubRun
	err := c.publication.DB.First(&row, dal.Where("connection_id=? AND repo_id=? AND id=?", lease.Connection, lease.RepositoryID, item.RunID))
	if err != nil && !c.publication.DB.IsErrorNotFound(err) {
		return id, false, err
	}
	if err == nil {
		id.Attempt, id.Suite, id.SuiteNode = row.RunAttempt, row.CheckSuiteID, row.CheckSuiteNodeID
	}
	var snapshot jobsnapshot.Record
	err = c.publication.DB.First(&snapshot, dal.Where("connection=? AND repository_id=? AND run=?", lease.Connection, lease.RepositoryID, item.RunID), dal.Orderby("attempt DESC"))
	if err != nil && !c.publication.DB.IsErrorNotFound(err) {
		return id, false, err
	}
	if err == nil && snapshot.Attempt >= id.Attempt {
		id.Attempt, id.Suite, id.SuiteNode = snapshot.Attempt, snapshot.Suite, snapshot.SuiteNode
	}
	if len(item.RunBody) > 0 {
		var candidate struct {
			ID         int64  `json:"id"`
			Attempt    int    `json:"run_attempt"`
			Suite      int64  `json:"check_suite_id"`
			SuiteNode  string `json:"check_suite_node_id"`
			Repository struct {
				ID       int64  `json:"id"`
				FullName string `json:"full_name"`
			} `json:"repository"`
		}
		if json.Unmarshal(item.RunBody, &candidate) == nil && candidate.ID == item.RunID && candidate.Repository.ID == lease.RepositoryID && candidate.Attempt >= id.Attempt {
			id.Attempt, id.Suite, id.SuiteNode = candidate.Attempt, candidate.Suite, candidate.SuiteNode
			id.Repository = candidate.Repository.FullName
		}
	}
	return id, jobsnapshot.ValidateJobs(id, []jobsnapshot.Job{}) == nil, nil
}
