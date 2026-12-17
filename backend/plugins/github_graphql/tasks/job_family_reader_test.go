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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
	"github.com/merico-dev/graphql"
	"github.com/stretchr/testify/require"
)

var familyTime = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

func familyFixture(t *testing.T, run int64, count int) (FamilyInput, familySuite) {
	t.Helper()
	id := jobsnapshot.Identity{Connection: 1, RepositoryID: 100, Repository: "owner/repo", Run: run, Attempt: 2, Suite: run + 1000, SuiteNode: fmt.Sprintf("suite-%d", run)}
	body, err := json.Marshal(map[string]interface{}{"id": run, "run_attempt": 2, "check_suite_id": id.Suite, "check_suite_node_id": id.SuiteNode, "status": "completed", "updated_at": familyTime, "repository": map[string]interface{}{"id": 100}})
	require.NoError(t, err)
	var node familySuite
	node.Id, node.Typename = id.SuiteNode, "CheckSuite"
	node.CheckSuite.DatabaseId = id.Suite
	node.CheckSuite.Repository.DatabaseId = id.RepositoryID
	node.CheckSuite.WorkflowRun.DatabaseId, node.CheckSuite.WorkflowRun.RunAttempt, node.CheckSuite.WorkflowRun.UpdatedAt = run, 2, familyTime
	node.CheckSuite.CheckRuns.TotalCount = count
	for i := 0; i < count; i++ {
		node.CheckSuite.CheckRuns.Nodes = append(node.CheckSuite.CheckRuns.Nodes, GraphqlQueryCheckRun{Id: fmt.Sprintf("check-%d-%d", run, i), DatabaseId: int(run*100) + i + 1, Name: "deploy", Status: "COMPLETED", Conclusion: "SUCCESS"})
	}
	return FamilyInput{Identity: id, Run: body}, node
}

func familyHeaders(nodes []familySuite) []familyHeader {
	out := make([]familyHeader, len(nodes))
	for i, node := range nodes {
		out[i].Id, out[i].Typename = node.Id, node.Typename
		out[i].CheckSuite.DatabaseId = node.CheckSuite.DatabaseId
		out[i].CheckSuite.Repository = node.CheckSuite.Repository
		out[i].CheckSuite.WorkflowRun = node.CheckSuite.WorkflowRun
		out[i].CheckSuite.CheckRuns.TotalCount = node.CheckSuite.CheckRuns.TotalCount
	}
	return out
}

func familyError(kind, alias string) []helper.GraphqlDataError {
	path, _ := json.Marshal(alias)
	return []helper.GraphqlDataError{{Type: kind, Path: []json.RawMessage{path}}}
}

func TestBatchJobsFamiliesNormalAndEmptyRemainBatched(t *testing.T) {
	var inputs []FamilyInput
	var nodes []familySuite
	for i := 0; i < 10; i++ {
		input, node := familyFixture(t, int64(i+1), i%3)
		inputs = append(inputs, input)
		nodes = append(nodes, node)
	}
	calls := 0
	results, err := ReadJobFamilies(context.Background(), inputs, 20, familyTime, func(q interface{}, vars map[string]interface{}) ([]helper.GraphqlDataError, error) {
		calls++
		require.Len(t, vars["node"], 10)
		switch query := q.(type) {
		case *familyBatch:
			query.Node = nodes
		case *familyHeaderBatch:
			query.Node = familyHeaders(nodes)
			require.Len(t, vars, 1, "do not declare unused pagination variables")
		}
		return nil, nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	for i, result := range results {
		require.False(t, result.NeedsREST)
		require.Equal(t, jobsnapshot.Complete, result.Snapshot.State)
		require.NotNil(t, result.Snapshot.Jobs)
		require.Len(t, result.Snapshot.Jobs, i%3)
		for _, job := range result.Snapshot.Jobs {
			require.Equal(t, "GRAPHQL", job.Source)
			require.Zero(t, job.ID, "do not invent Actions job IDs from CheckRun IDs")
			require.Zero(t, job.RunAttempt, "CheckRun has no per-job attempt field")
			require.Positive(t, job.CheckRunID)
			require.NotEmpty(t, job.NodeID)
		}
	}
}

func TestBatchJobsFamiliesLateTargetErrorDiscardsOnlyItsCandidate(t *testing.T) {
	input, node := familyFixture(t, 1, 3)
	healthy, other := familyFixture(t, 2, 1)
	node.CheckSuite.CheckRuns.Nodes = node.CheckSuite.CheckRuns.Nodes[:2]
	node.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
	node.CheckSuite.CheckRuns.PageInfo.EndCursor = "next"
	calls := 0
	results, err := ReadJobFamilies(context.Background(), []FamilyInput{input, healthy}, 2, familyTime, func(q interface{}, vars map[string]interface{}) ([]helper.GraphqlDataError, error) {
		calls++
		switch query := q.(type) {
		case *familyBatch:
			query.Node = []familySuite{node, other}
			return nil, nil
		case *familyHeaderBatch:
			query.Node = familyHeaders([]familySuite{node, other})
			return nil, nil
		case *familySingle:
			require.Equal(t, graphql.ID(input.Identity.SuiteNode), vars["id"])
			return familyError("NOT_FOUND", "node"), nil
		default:
			t.Fatal("unexpected query")
			return nil, nil
		}
	})
	require.NoError(t, err)
	require.Equal(t, 3, calls)
	require.True(t, results[0].NeedsREST)
	require.Equal(t, "GRAPHQL_TARGET_UNAVAILABLE", results[0].RESTReason)
	require.Empty(t, results[0].Snapshot.State, "typed error alone is not an absence proof")
	require.Nil(t, results[0].Snapshot.Jobs, "partial GraphQL pages cannot mix with REST")
	require.Equal(t, jobsnapshot.Complete, results[1].Snapshot.State)
	require.Len(t, results[1].Snapshot.Jobs, 1)
}

func TestBatchJobsFamiliesRejectUnknownErrorsRerunCountAndNull(t *testing.T) {
	for _, scenario := range []string{"unknown", "rerun", "count", "null", "wrong-repository", "newer-wrong-repository", "newer-rerun", "older-parent", "missing-update", "duplicate", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			input, node := familyFixture(t, 1, 2)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			results, err := ReadJobFamilies(ctx, []FamilyInput{input}, 20, familyTime, func(q interface{}, vars map[string]interface{}) ([]helper.GraphqlDataError, error) {
				calls++
				if scenario == "unknown" {
					return familyError("INTERNAL", "node__0"), nil
				}
				if scenario == "rerun" && calls == 2 {
					node.CheckSuite.WorkflowRun.RunAttempt++
				}
				if scenario == "count" {
					node.CheckSuite.CheckRuns.TotalCount++
				}
				if scenario == "null" {
					node.CheckSuite.CheckRuns.Nodes[0] = GraphqlQueryCheckRun{}
				}
				if scenario == "wrong-repository" {
					node.CheckSuite.Repository.DatabaseId++
				}
				if scenario == "newer-wrong-repository" || scenario == "newer-rerun" {
					node.CheckSuite.WorkflowRun.UpdatedAt = familyTime.Add(time.Minute)
					if scenario == "newer-wrong-repository" {
						node.CheckSuite.Repository.DatabaseId++
					} else {
						node.CheckSuite.WorkflowRun.RunAttempt++
					}
				}
				if scenario == "older-parent" {
					node.CheckSuite.WorkflowRun.UpdatedAt = familyTime.Add(-time.Minute)
				}
				if scenario == "missing-update" {
					node.CheckSuite.WorkflowRun.UpdatedAt = time.Time{}
				}
				if scenario == "duplicate" {
					node.CheckSuite.CheckRuns.Nodes[1] = node.CheckSuite.CheckRuns.Nodes[0]
				}
				if scenario == "cancel" {
					cancel()
				}
				switch query := q.(type) {
				case *familyBatch:
					query.Node = []familySuite{node}
				case *familyHeaderBatch:
					query.Node = familyHeaders([]familySuite{node})
				}
				return nil, nil
			})
			require.Error(t, err)
			require.Nil(t, results)
		})
	}
}

func TestBatchJobsFamiliesSuccessfulPaginationAndVerificationGap(t *testing.T) {
	for _, gap := range []bool{false, true} {
		input, first := familyFixture(t, 1, 3)
		next := first
		next.CheckSuite.CheckRuns.Nodes = first.CheckSuite.CheckRuns.Nodes[2:]
		first.CheckSuite.CheckRuns.Nodes = first.CheckSuite.CheckRuns.Nodes[:2]
		first.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
		first.CheckSuite.CheckRuns.PageInfo.EndCursor = "next"
		batches := 0
		results, err := ReadJobFamilies(context.Background(), []FamilyInput{input}, 2, familyTime, func(q interface{}, vars map[string]interface{}) ([]helper.GraphqlDataError, error) {
			switch query := q.(type) {
			case *familyBatch:
				batches++
				query.Node = []familySuite{first}
			case *familyHeaderBatch:
				batches++
				query.Node = familyHeaders([]familySuite{first})
				if gap && batches == 2 {
					return familyError("FORBIDDEN", "node__0"), nil
				}
			case *familySingle:
				query.Node = next
			}
			return nil, nil
		})
		require.NoError(t, err)
		require.Equal(t, gap, results[0].NeedsREST)
		if gap {
			require.Nil(t, results[0].Snapshot.Jobs)
			require.Nil(t, results[0].Snapshot.Run)
		} else {
			require.Len(t, results[0].Snapshot.Jobs, 3)
		}
	}
}

// Exercise the real query encoder: fake query callbacks alone would not catch
// accidental nested fields or a change to the library's zero-based alias names.
func TestBatchJobsFamilyQueryUsesRealGraphqlBatchAliases(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		for _, field := range []string{"node__0:", "node__1:", "... on CheckSuite", "runAttempt", "filterBy: {checkType: LATEST}"} {
			require.True(t, strings.Contains(request.Query, field), "missing %s in %s", field, request.Query)
		}
		if strings.Contains(request.Query, "checkRuns(first: 1,") {
			require.NotContains(t, request.Query, "nodes")
			require.NotContains(t, request.Query, "steps")
			require.NotContains(t, request.Query, "$pageSize")
			require.NotContains(t, request.Query, "$skipCursor")
		}
		_, _ = w.Write([]byte(`{"data":{"node__0":{"id":"a","__typename":"CheckSuite"},"node__1":{"id":"b","__typename":"CheckSuite"}}}`))
	}))
	defer server.Close()
	q := &familyBatch{}
	client := graphql.NewClient(server.URL, server.Client())
	details, err := client.Query(context.Background(), q, map[string]interface{}{
		"node":     []map[string]interface{}{{"id": graphql.ID("a")}, {"id": graphql.ID("b")}},
		"pageSize": graphql.Int(20), "skipCursor": (*graphql.String)(nil),
	})
	require.NoError(t, err)
	require.Empty(t, details)
	require.Len(t, q.Node, 2)
	require.Equal(t, "a", q.Node[0].Id)
	require.Equal(t, "b", q.Node[1].Id)
	header := &familyHeaderBatch{}
	details, err = client.Query(context.Background(), header, map[string]interface{}{
		"node": []map[string]interface{}{{"id": graphql.ID("a")}, {"id": graphql.ID("b")}},
	})
	require.NoError(t, err)
	require.Empty(t, details)
	require.Len(t, header.Node, 2)
	require.Equal(t, "a", header.Node[0].Id)
	require.Equal(t, "b", header.Node[1].Id)
}

func TestBatchJobsFamiliesBoundParentPayloadBeforeQuery(t *testing.T) {
	input, _ := familyFixture(t, 1, 1)
	input.Run = append(input.Run, []byte(strings.Repeat(" ", 16*1024*1024))...)
	_, err := ReadJobFamilies(context.Background(), []FamilyInput{input}, 20, familyTime, func(interface{}, map[string]interface{}) ([]helper.GraphqlDataError, error) {
		t.Fatal("oversized batch must be rejected before querying")
		return nil, nil
	})
	require.ErrorContains(t, err, "batch exceeds storage limit")
}

func TestBatchJobsFamiliesRunningWorkflowIsNotMissing(t *testing.T) {
	for _, status := range []string{"in_progress", "queued", "waiting", "pending", "requested"} {
		t.Run(status, func(t *testing.T) {
			input, node := familyFixture(t, 1, 1)
			input.Run = []byte(strings.Replace(string(input.Run), `"status":"completed"`, `"status":"`+status+`"`, 1))
			node.CheckSuite.CheckRuns.Nodes[0].Status = "IN_PROGRESS"
			node.CheckSuite.CheckRuns.Nodes[0].Conclusion = ""
			result, err := ReadJobFamilies(context.Background(), []FamilyInput{input}, 20, familyTime, func(q interface{}, _ map[string]interface{}) ([]helper.GraphqlDataError, error) {
				switch query := q.(type) {
				case *familyBatch:
					query.Node = []familySuite{node}
				case *familyHeaderBatch:
					query.Node = familyHeaders([]familySuite{node})
				}
				return nil, nil
			})
			require.NoError(t, err)
			require.Len(t, result, 1)
			require.False(t, result[0].NeedsREST)
			require.Equal(t, jobsnapshot.Complete, result[0].Snapshot.State)
			require.Equal(t, "IN_PROGRESS", result[0].Snapshot.Jobs[0].Status)
		})
	}
}

func TestBatchJobsFamiliesNewerParentDiscardsOnlyAffectedCandidate(t *testing.T) {
	for _, phase := range []string{"first", "later", "verify"} {
		t.Run(phase, func(t *testing.T) {
			input, first := familyFixture(t, 1, 3)
			healthy, other := familyFixture(t, 2, 1)
			next := first
			next.CheckSuite.CheckRuns.Nodes = first.CheckSuite.CheckRuns.Nodes[2:]
			first.CheckSuite.CheckRuns.Nodes = first.CheckSuite.CheckRuns.Nodes[:2]
			first.CheckSuite.CheckRuns.PageInfo.HasNextPage = true
			first.CheckSuite.CheckRuns.PageInfo.EndCursor = "next"
			calls := 0
			results, err := ReadJobFamilies(context.Background(), []FamilyInput{input, healthy}, 2, familyTime.Add(time.Hour), func(q interface{}, vars map[string]interface{}) ([]helper.GraphqlDataError, error) {
				calls++
				switch query := q.(type) {
				case *familyBatch:
					query.Node = []familySuite{first, other}
					if phase == "first" {
						query.Node[0].CheckSuite.WorkflowRun.UpdatedAt = familyTime.Add(time.Minute)
					}
				case *familySingle:
					query.Node = next
					if phase == "later" {
						query.Node.CheckSuite.WorkflowRun.UpdatedAt = familyTime.Add(time.Minute)
					}
				case *familyHeaderBatch:
					query.Node = familyHeaders([]familySuite{first, other})
					if phase == "verify" {
						query.Node[0].CheckSuite.WorkflowRun.UpdatedAt = familyTime.Add(time.Minute)
					}
				default:
					t.Fatal("unexpected query")
				}
				return nil, nil
			})
			require.NoError(t, err)
			if phase == "first" {
				require.Equal(t, 2, calls)
			} else {
				require.Equal(t, 3, calls)
			}
			require.Len(t, results, 2)
			require.True(t, results[0].NeedsREST)
			require.Equal(t, "PARENT_UPDATED", results[0].RESTReason)
			require.Equal(t, input.Identity, results[0].Snapshot.Identity)
			require.Empty(t, results[0].Snapshot.State)
			require.Nil(t, results[0].Snapshot.Jobs, "no partial or stale candidate may publish")
			require.Nil(t, results[0].Snapshot.Run)
			require.False(t, results[1].NeedsREST)
			require.Equal(t, jobsnapshot.Complete, results[1].Snapshot.State)
			require.Len(t, results[1].Snapshot.Jobs, 1)
		})
	}
}
