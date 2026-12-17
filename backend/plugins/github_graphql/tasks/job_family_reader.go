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
	"time"

	"github.com/apache/incubator-devlake/core/utils"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
	"github.com/merico-dev/graphql"
)

// FamilyInput is a complete run candidate from the REST run listing, not a tool
// row already published by ExtractRuns. Jobs and this parent publish together.
type FamilyInput struct {
	Identity jobsnapshot.Identity
	Run      json.RawMessage
}

type FamilyResult struct {
	Snapshot jobsnapshot.Snapshot
	// A typed target error or newer parent is only a reason to try REST. It is not proof of
	// absence, permission, or an empty successful Jobs collection.
	NeedsREST  bool
	RESTReason string
}

type familySuite struct {
	Id         string
	Typename   string `graphql:"__typename"`
	CheckSuite struct {
		DatabaseId  int64
		Repository  struct{ DatabaseId int64 }
		WorkflowRun struct {
			DatabaseId int64
			RunAttempt int
			UpdatedAt  time.Time
		}
		CheckRuns struct {
			TotalCount int
			PageInfo   struct {
				EndCursor   string
				HasNextPage bool
			}
			Nodes []GraphqlQueryCheckRun
		} `graphql:"checkRuns(first: $pageSize, after: $skipCursor, filterBy: {checkType: LATEST})"`
	} `graphql:"... on CheckSuite"`
}
type familyBatch struct {
	RateLimit struct{ Cost int }
	Node      []familySuite `graphql:"node(id: $id)" graphql-extend:"true"`
}
type familySingle struct {
	RateLimit struct{ Cost int }
	Node      familySuite `graphql:"node(id: $id)"`
}

// The final verification reads only parent identity and the count; fetching
// all first-page Jobs/steps again would needlessly double normal response volume.
type familyHeader struct {
	Id         string
	Typename   string `graphql:"__typename"`
	CheckSuite struct {
		DatabaseId  int64
		Repository  struct{ DatabaseId int64 }
		WorkflowRun struct {
			DatabaseId int64
			RunAttempt int
			UpdatedAt  time.Time
		}
		CheckRuns struct{ TotalCount int } `graphql:"checkRuns(first: 1, filterBy: {checkType: LATEST})"`
	} `graphql:"... on CheckSuite"`
}
type familyHeaderBatch struct {
	RateLimit struct{ Cost int }
	Node      []familyHeader `graphql:"node(id: $id)" graphql-extend:"true"`
}

func (h familyHeader) suiteIdentity() familySuite {
	var node familySuite
	node.Id, node.Typename = h.Id, h.Typename
	node.CheckSuite.DatabaseId = h.CheckSuite.DatabaseId
	node.CheckSuite.Repository = h.CheckSuite.Repository
	node.CheckSuite.WorkflowRun = h.CheckSuite.WorkflowRun
	node.CheckSuite.CheckRuns.TotalCount = h.CheckSuite.CheckRuns.TotalCount
	return node
}

type familyParent struct {
	ID         int64     `json:"id"`
	Attempt    int       `json:"run_attempt"`
	Suite      int64     `json:"check_suite_id"`
	SuiteNode  string    `json:"check_suite_node_id"`
	Status     string    `json:"status"`
	UpdatedAt  time.Time `json:"updated_at"`
	Repository struct {
		ID int64 `json:"id"`
	} `json:"repository"`
}

// ReadJobFamilies retains the normal batched first-page path. Only affected
// suites are returned for REST resolution, and a late-page error discards that
// suite's entire candidate. The caller must use QueryWithMetadata, preserving
// the owning client's credential, throttling, retry and cancellation behavior.
// No raw/tool/domain row is written here, including when an unrelated error
// invalidates the batch. Subtask period filtering selects parents, never a subset
// of jobs within a selected run (which would turn incremental publication into
// a destructive partial replacement).
func ReadJobFamilies(ctx context.Context, inputs []FamilyInput, pageSize int, now time.Time,
	query func(interface{}, map[string]interface{}) ([]helper.GraphqlDataError, error),
) ([]FamilyResult, error) {
	if ctx == nil || query == nil || len(inputs) == 0 || len(inputs) > 100 || pageSize < 1 || pageSize > 100 || now.IsZero() {
		return nil, fmt.Errorf("invalid GitHub family batch")
	}
	parents := make([]familyParent, len(inputs))
	aliases := make([]map[string]interface{}, len(inputs))
	seenSuites := map[string]bool{}
	parentBytes := 0
	for i, input := range inputs {
		parentBytes += len(input.Run)
		if len(input.Run) > 16*1024*1024 || parentBytes > 32*1024*1024 {
			return nil, fmt.Errorf("GitHub parent batch exceeds storage limit")
		}
		p := &parents[i]
		id := input.Identity
		if jobsnapshot.ValidateJobs(id, []jobsnapshot.Job{}) != nil || json.Unmarshal(input.Run, p) != nil ||
			p.ID != id.Run || p.Attempt != id.Attempt || p.Suite != id.Suite || p.SuiteNode != id.SuiteNode ||
			p.Repository.ID != id.RepositoryID || !jobsnapshot.ValidRunStatus(p.Status) || p.UpdatedAt.IsZero() || seenSuites[id.SuiteNode] {
			return nil, fmt.Errorf("invalid GitHub run candidate")
		}
		seenSuites[id.SuiteNode] = true
		aliases[i] = map[string]interface{}{"id": graphql.ID(id.SuiteNode)}
	}
	variables := map[string]interface{}{"node": aliases, "pageSize": graphql.Int(pageSize), "skipCursor": (*graphql.String)(nil)}
	batch := &familyBatch{}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	details, err := query(batch, variables)
	if err != nil {
		return nil, err
	}
	affected, err := jobsnapshot.AffectedSuites(details, len(inputs), true)
	if err != nil {
		return nil, err
	}
	if len(batch.Node) != len(inputs) {
		return nil, fmt.Errorf("GitHub suite batch shape changed")
	}
	results := make([]FamilyResult, len(inputs))
	batchJobBytes := 0
	for i, input := range inputs {
		result := &results[i]
		result.Snapshot = jobsnapshot.Snapshot{Identity: input.Identity, ObservedAt: now.UTC()}
		if affected[i] {
			result.NeedsREST = true
			result.RESTReason = "GRAPHQL_TARGET_UNAVAILABLE"
			continue
		}
		first := batch.Node[i]
		node := first
		jobs := make([]jobsnapshot.Job, 0)
		checks, cursors := map[int64]bool{}, map[string]bool{}
		payloadBytes := 0
		for page := 1; ; page++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// A long listing/collection can outlive a metadata update to the same
			// run attempt. Discard this candidate and use the existing bounded,
			// exact-attempt REST verification; never publish its stale parent.
			if newerFamilyParent(node, input.Identity, parents[i]) {
				result.NeedsREST = true
				result.RESTReason = "PARENT_UPDATED"
				break
			}
			if page > 10000 || !sameFamily(node, input.Identity, parents[i]) || node.CheckSuite.CheckRuns.TotalCount != first.CheckSuite.CheckRuns.TotalCount {
				return nil, fmt.Errorf("GitHub suite identity or pagination changed")
			}
			connection := node.CheckSuite.CheckRuns
			if connection.TotalCount < 0 || len(connection.Nodes) > pageSize || len(jobs)+len(connection.Nodes) > connection.TotalCount {
				return nil, fmt.Errorf("invalid GitHub Jobs page")
			}
			for _, check := range connection.Nodes {
				if check.DatabaseId <= 0 || check.Id == "" || checks[int64(check.DatabaseId)] {
					return nil, fmt.Errorf("unexplained null or duplicate GitHub Check Run")
				}
				checks[int64(check.DatabaseId)] = true
				steps, e := json.Marshal(check.Steps.Nodes)
				if e != nil {
					return nil, e
				}
				job := jobsnapshot.Job{Source: "GRAPHQL", NodeID: check.Id, CheckRunID: int64(check.DatabaseId), RunID: input.Identity.Run,
					Name: check.Name, Status: check.Status, Conclusion: check.Conclusion, HTMLURL: check.DetailsUrl,
					StartedAt: utils.NilIfZeroTime(check.StartedAt), CompletedAt: utils.NilIfZeroTime(check.CompletedAt), Steps: steps}
				encoded, e := json.Marshal(job)
				if e != nil {
					return nil, e
				}
				payloadBytes += len(encoded) + 1
				batchJobBytes += len(encoded) + 1
				if payloadBytes > 16*1024*1024-2 || batchJobBytes > 32*1024*1024-2*len(inputs) {
					return nil, fmt.Errorf("GitHub family candidate exceeds storage limit")
				}
				jobs = append(jobs, job)
			}
			pageInfo := connection.PageInfo
			if !pageInfo.HasNextPage {
				if len(jobs) != connection.TotalCount {
					return nil, fmt.Errorf("GitHub Jobs count incomplete")
				}
				break
			}
			if len(connection.Nodes) == 0 || len(jobs) >= connection.TotalCount || pageInfo.EndCursor == "" || cursors[pageInfo.EndCursor] {
				return nil, fmt.Errorf("GitHub Jobs cursor did not advance")
			}
			cursors[pageInfo.EndCursor] = true
			next := &familySingle{}
			cursor := graphql.String(pageInfo.EndCursor)
			details, e := query(next, map[string]interface{}{"id": graphql.ID(input.Identity.SuiteNode), "pageSize": graphql.Int(pageSize), "skipCursor": &cursor})
			if e != nil {
				return nil, e
			}
			bad, e := jobsnapshot.AffectedSuites(details, 1, false)
			if e != nil {
				return nil, e
			}
			if bad[0] {
				result.NeedsREST = true
				result.RESTReason = "GRAPHQL_TARGET_UNAVAILABLE"
				break
			}
			node = next.Node
		}
		if result.NeedsREST {
			continue
		}
		if err := jobsnapshot.ValidateJobs(input.Identity, jobs); err != nil {
			return nil, err
		}
		result.Snapshot.State, result.Snapshot.Jobs = jobsnapshot.Complete, jobs
		result.Snapshot.Run = append(json.RawMessage(nil), input.Run...)
	}
	// One batch recheck, not one REST request per normal run. A rerun starting
	// while pages are read invalidates the old parent candidate before publish.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	verify := &familyHeaderBatch{}
	details, err = query(verify, map[string]interface{}{"node": aliases})
	if err != nil {
		return nil, err
	}
	affected, err = jobsnapshot.AffectedSuites(details, len(inputs), true)
	if err != nil {
		return nil, err
	}
	if len(verify.Node) != len(inputs) {
		return nil, fmt.Errorf("GitHub verification batch shape changed")
	}
	for i := range results {
		if results[i].NeedsREST {
			continue
		}
		if affected[i] || newerFamilyParent(verify.Node[i].suiteIdentity(), inputs[i].Identity, parents[i]) {
			results[i].NeedsREST = true
			results[i].RESTReason = "PARENT_UPDATED"
			if affected[i] {
				results[i].RESTReason = "GRAPHQL_TARGET_UNAVAILABLE"
			}
			results[i].Snapshot.State, results[i].Snapshot.Jobs, results[i].Snapshot.Run = "", nil, nil
			continue
		}
		if !sameFamily(verify.Node[i].suiteIdentity(), inputs[i].Identity, parents[i]) || verify.Node[i].CheckSuite.CheckRuns.TotalCount != len(results[i].Snapshot.Jobs) {
			return nil, fmt.Errorf("GitHub run changed before publication")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}

func sameFamily(node familySuite, id jobsnapshot.Identity, parent familyParent) bool {
	return sameFamilyIdentity(node, id) && node.CheckSuite.WorkflowRun.UpdatedAt.Equal(parent.UpdatedAt)
}

func newerFamilyParent(node familySuite, id jobsnapshot.Identity, parent familyParent) bool {
	return sameFamilyIdentity(node, id) && node.CheckSuite.WorkflowRun.UpdatedAt.After(parent.UpdatedAt)
}

func sameFamilyIdentity(node familySuite, id jobsnapshot.Identity) bool {
	return node.Id == id.SuiteNode && node.Typename == "CheckSuite" && node.CheckSuite.DatabaseId == id.Suite &&
		node.CheckSuite.Repository.DatabaseId == id.RepositoryID && node.CheckSuite.WorkflowRun.DatabaseId == id.Run &&
		node.CheckSuite.WorkflowRun.RunAttempt == id.Attempt
}
