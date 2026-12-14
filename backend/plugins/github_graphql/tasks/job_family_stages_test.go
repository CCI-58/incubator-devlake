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
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"testing"

	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/plugin"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/stretchr/testify/require"
)

type familyStageContext struct {
	plugin.SubTaskContext
	data *githubTasks.GithubTaskData
}

func (c familyStageContext) GetData() interface{}        { return c.data }
func (c familyStageContext) GetContext() context.Context { return context.Background() }

type familyStageRecorder struct {
	runs, jobs, final int
	gap               bool
}

func (c *familyStageRecorder) CollectRuns(plugin.SubTaskContext) errors.Error { c.runs++; return nil }
func (c *familyStageRecorder) CollectJobs(plugin.SubTaskContext) errors.Error { c.jobs++; return nil }
func (c *familyStageRecorder) Finalize(plugin.SubTaskContext) errors.Error {
	c.final++
	if c.gap {
		return errors.Default.New("source incomplete")
	}
	return nil
}
func (*familyStageRecorder) Close() {}

func TestBatchJobsSnapshotStagesNeverFallBackToLegacyPurges(t *testing.T) {
	stages := []plugin.SubTaskEntryPoint{CollectRuns, ExtractRuns, CollectJobs, ExtractJobs, ConvertRuns, ConvertJobs}
	driver := &familyStageRecorder{gap: true}
	ctx := familyStageContext{data: &githubTasks.GithubTaskData{Options: &githubTasks.GithubOptions{CCIJobSnapshotVersion: 1}, RunFamilies: driver}}
	// No DB, raw helper or HTTP client is supplied: reaching any old implementation
	// panics. Known gaps must not fail before unrelated conversions can execute.
	for _, stage := range stages {
		require.Nil(t, stage(ctx))
	}
	require.Equal(t, 2, driver.runs)
	require.Equal(t, 4, driver.jobs)
	require.NotNil(t, FinalizeGithubRunFamilies(ctx))
	require.Equal(t, 1, driver.final)
	driver.gap = false
	require.Nil(t, FinalizeGithubRunFamilies(ctx))
	ctx.data.RunFamilies = nil
	for _, stage := range stages {
		require.NotNil(t, stage(ctx), "missing preparation cannot invoke legacy deletion")
	}
	ctx.data.Options.CCIJobSnapshotVersion = 2
	ctx.data.RunFamilies = driver
	for _, stage := range stages {
		require.NotNil(t, stage(ctx))
	}
	ctx.data.Options.CCIJobSnapshotVersion = 0
	_, enabled, err := familyCollector(ctx)
	require.Nil(t, err)
	require.False(t, enabled, "unmigrated scopes still select the legacy path")
	require.NotNil(t, FinalizeGithubRunFamilies(ctx))
	require.False(t, FinalizeGithubRunFamiliesMeta.Required)
	require.False(t, FinalizeGithubRunFamiliesMeta.EnabledByDefault)
}

func TestBatchJobsSnapshotAdmissionNamesMatchExecutableMetadata(t *testing.T) {
	actual := []string{CollectRunsMeta.Name, ExtractRunsMeta.Name, CollectJobsMeta.Name, ExtractJobsMeta.Name, ConvertRunsMeta.Name, ConvertJobsMeta.Name, FinalizeGithubRunFamiliesMeta.Name}
	require.Equal(t, githubfamilies.RequiredStages(), actual)
	for _, name := range actual {
		require.True(t, githubfamilies.WritesRuns([]string{name}), name)
	}
	require.True(t, githubfamilies.WritesRuns([]string{githubTasks.CollectJobsMeta.Name}))
	require.False(t, githubfamilies.WritesRuns([]string{CollectIssuesMeta.Name, ExtractIssuesMeta.Name}))
}
