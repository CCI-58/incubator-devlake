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
	"github.com/stretchr/testify/require"
	"testing"
)

func TestJobNamespacesDoNotInventActionsIdentities(t *testing.T) {
	graph := Job{Source: "GRAPHQL", NodeID: "check-a", CheckRunID: 101, RunID: fixture.Run}
	rest := job(1)
	rest.CheckRunID = 101
	require.NoError(t, ValidateJobs(fixture, []Job{graph}))
	require.NoError(t, ValidateJobs(fixture, []Job{rest}))
	require.Error(t, ValidateJobs(fixture, []Job{graph, rest}))
	for _, mutate := range []func(*Job){
		func(j *Job) { j.ID = j.CheckRunID },
		func(j *Job) { j.RunAttempt = fixture.Attempt },
		func(j *Job) { j.NodeID = "" },
		func(j *Job) { j.Source = "unknown" },
		func(j *Job) { j.RunID++ },
	} {
		bad := graph
		mutate(&bad)
		require.Error(t, ValidateJobs(fixture, []Job{bad}))
	}
	differentID := graph
	differentID.CheckRunID++
	require.Error(t, ValidateJobs(fixture, []Job{graph, differentID}), "duplicate node must not become two jobs")
	require.NoError(t, ValidateJobs(fixture, []Job{}))
	require.Error(t, ValidateJobs(fixture, nil), "unknown set is not complete empty set")
}
