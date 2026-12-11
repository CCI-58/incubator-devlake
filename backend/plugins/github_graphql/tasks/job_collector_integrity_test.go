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
	"github.com/merico-dev/graphql"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func jobSuite(id string, run int, count int) GraphqlQueryCheckSuite {
	var node GraphqlQueryCheckSuite
	node.Id = id
	node.CheckSuite.WorkflowRun.DatabaseId = run
	for i := 0; i < count; i++ {
		node.CheckSuite.CheckRuns.Nodes = append(node.CheckSuite.CheckRuns.Nodes, GraphqlQueryCheckRun{DatabaseId: i + 1})
	}
	return node
}
func TestBatchJobsCollectEveryPageAndSuite(t *testing.T) {
	first := jobSuite("suite1", 1, 20)
	first.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
	first.CheckSuite.CheckRuns.PageInfo.EndCursor = "cursor20"
	calls := 0
	parser := createJobResponseParser(&JobCollectionConfig{Mode: DEFAULT_JOB_COLLECTION_MODE, PageSize: DEFAULT_BATCHING_PAGE_SIZE}, nil,
		func(q interface{}, vars map[string]interface{}) ([]graphql.DataError, error) {
			calls++
			require.Equal(t, graphql.ID("suite1"), vars["id"])
			require.Equal(t, graphql.String("cursor20"), *vars["skipCursor"].(*graphql.String))
			next := jobSuite("suite1", 1, 2)
			next.CheckSuite.CheckRuns.Nodes[0].DatabaseId = 21
			next.CheckSuite.CheckRuns.Nodes[1].DatabaseId = 22
			q.(*GraphqlQueryCheckRunWrapperSingle).Node = next
			return nil, nil
		}, nil)
	messages, err := parser(&GraphqlQueryCheckRunWrapperBatch{Node: []GraphqlQueryCheckSuite{first, jobSuite("suite2", 2, 1)}})
	require.NoError(t, err)
	require.Len(t, messages, 23)
	require.Equal(t, 1, calls)
	var last DbCheckRun
	require.NoError(t, json.Unmarshal(messages[21], &last))
	require.Equal(t, 22, last.DatabaseId)
	require.Equal(t, 1, last.RunId)
	require.NoError(t, json.Unmarshal(messages[22], &last))
	require.Equal(t, 2, last.RunId)
}
func TestBatchJobsDefaultDoesNotFetchExtraPagesForSmallSuites(t *testing.T) {
	nodes := make([]GraphqlQueryCheckSuite, 0, DEFAULT_BATCHING_INPUT_STEP)
	for i := 0; i < DEFAULT_BATCHING_INPUT_STEP; i++ {
		nodes = append(nodes, jobSuite(fmt.Sprint(i), i+1, 2))
	}
	parser := createJobResponseParser(&JobCollectionConfig{Mode: DEFAULT_JOB_COLLECTION_MODE, PageSize: DEFAULT_BATCHING_PAGE_SIZE}, nil,
		func(interface{}, map[string]interface{}) ([]graphql.DataError, error) {
			t.Fatal("unexpected extra request")
			return nil, nil
		}, nil)
	messages, err := parser(&GraphqlQueryCheckRunWrapperBatch{Node: nodes})
	require.NoError(t, err)
	require.Len(t, messages, 20)
}

func TestOldOrUndatedJobDoesNotHideLaterJobs(t *testing.T) {
	since := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	old := since.Add(-time.Hour)
	recent := since.Add(time.Hour)
	for _, mode := range []string{JOB_COLLECTION_MODE_BATCHING, JOB_COLLECTION_MODE_PAGINATING} {
		node := jobSuite("suite", 1, 3)
		node.CheckSuite.CheckRuns.Nodes[0].CompletedAt = &old
		node.CheckSuite.CheckRuns.Nodes[2].CompletedAt = &recent
		parser := createJobResponseParser(&JobCollectionConfig{Mode: mode}, &since, nil, nil)
		var input interface{} = &GraphqlQueryCheckRunWrapperSingle{Node: node}
		if mode == JOB_COLLECTION_MODE_BATCHING {
			input = &GraphqlQueryCheckRunWrapperBatch{Node: []GraphqlQueryCheckSuite{node}}
		}
		messages, err := parser(input)
		require.NoError(t, err)
		require.Len(t, messages, 2)
	}
}
func TestBatchJobsToleratesForbiddenOnFollowUpPage(t *testing.T) {
	first := jobSuite("suite1", 1, 20)
	first.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
	first.CheckSuite.CheckRuns.PageInfo.EndCursor = "cursor20"
	calls := 0
	parser := createJobResponseParser(&JobCollectionConfig{Mode: JOB_COLLECTION_MODE_BATCHING, PageSize: DEFAULT_BATCHING_PAGE_SIZE}, nil,
		func(q interface{}, vars map[string]interface{}) ([]graphql.DataError, error) {
			calls++
			return []graphql.DataError{{Message: "Resource not accessible by personal access token"}}, nil
		}, nil)
	messages, err := parser(&GraphqlQueryCheckRunWrapperBatch{Node: []GraphqlQueryCheckSuite{first, jobSuite("suite2", 2, 1)}})
	// The 20 jobs already collected from suite1's first page are kept despite the
	// inaccessible follow-up page, and suite2's job is still collected.
	require.NoError(t, err)
	require.Len(t, messages, 21)
	require.Equal(t, 1, calls)
}

func TestBatchJobsFailsOnNonToleratedFollowUpPageError(t *testing.T) {
	for _, dataErrors := range [][]graphql.DataError{
		{{Message: "Something went wrong"}},
		{{Message: "Resource not accessible by personal access token"}, {Message: "API rate limit exceeded"}},
	} {
		de := dataErrors
		first := jobSuite("suite1", 1, 20)
		first.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
		first.CheckSuite.CheckRuns.PageInfo.EndCursor = "cursor20"
		parser := createJobResponseParser(&JobCollectionConfig{Mode: JOB_COLLECTION_MODE_BATCHING, PageSize: DEFAULT_BATCHING_PAGE_SIZE}, nil,
			func(q interface{}, vars map[string]interface{}) ([]graphql.DataError, error) {
				return de, nil
			}, nil)
		_, err := parser(&GraphqlQueryCheckRunWrapperBatch{Node: []GraphqlQueryCheckSuite{first}})
		require.Error(t, err)
	}
}

func TestBatchJobsSkipsNullCheckRun(t *testing.T) {
	node := jobSuite("suite1", 1, 2) // check runs with DatabaseId 1 and 2
	// A FORBIDDEN/inaccessible individual check run is decoded as a zero value; prepend one.
	node.CheckSuite.CheckRuns.Nodes = append([]GraphqlQueryCheckRun{{}}, node.CheckSuite.CheckRuns.Nodes...)
	parser := createJobResponseParser(&JobCollectionConfig{Mode: JOB_COLLECTION_MODE_PAGINATING}, nil, nil, nil)
	messages, err := parser(&GraphqlQueryCheckRunWrapperSingle{Node: node})
	require.NoError(t, err)
	// the zero-value run is skipped; only DatabaseId 1 and 2 are persisted.
	require.Len(t, messages, 2)
}

func TestBatchJobsRejectStuckCursorAndPartialGraphqlFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		node := jobSuite("suite", 1, 1)
		node.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
		node.CheckSuite.CheckRuns.PageInfo.EndCursor = "stuck"
		calls := 0
		parser := createJobResponseParser(&JobCollectionConfig{Mode: JOB_COLLECTION_MODE_BATCHING, PageSize: 20}, nil,
			func(q interface{}, vars map[string]interface{}) ([]graphql.DataError, error) {
				calls++
				if fail {
					return nil, fmt.Errorf("upstream unavailable")
				}
				q.(*GraphqlQueryCheckRunWrapperSingle).Node = node
				return nil, nil
			}, nil)
		_, err := parser(&GraphqlQueryCheckRunWrapperBatch{Node: []GraphqlQueryCheckSuite{node}})
		require.Error(t, err)
		require.Equal(t, 1, calls)
	}
}
