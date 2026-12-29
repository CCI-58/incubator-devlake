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
	"strconv"
	"sync"
	"time"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/plugin"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/plugins/github/models"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/merico-dev/graphql"
)

// NativeJobGap is diagnostic only. It never authorizes collection or metrics.
// The current row survives incremental tasks until this suite is fully readable.
type NativeJobGap struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int    `gorm:"primaryKey;autoIncrement:false"`
	Suite        string `gorm:"primaryKey;type:varchar(255)"`
	Run          int64
	Task         uint64
	Pipeline     uint64
	Reason       string `gorm:"type:varchar(40)"`
	ObservedAt   time.Time
	ResolvedAt   *time.Time
}

func (NativeJobGap) TableName() string { return "_tool_github_native_job_gaps" }
func nativeJobGapCount(db dal.Dal, connection uint64, repo int) (int64, errors.Error) {
	return db.Count(dal.From(&NativeJobGap{}), dal.Where("connection=? AND repository_id=? AND resolved_at IS NULL", connection, repo))
}

type nativeJobQueries struct {
	ctx                  plugin.SubTaskContext
	data                 *githubTasks.GithubTaskData
	mu                   sync.Mutex
	missing              map[string]bool
	incomplete           map[string]bool
	completed            map[string]bool
	unavailableResponses map[interface{}]bool
}

func newNativeJobQueries(ctx plugin.SubTaskContext, data *githubTasks.GithubTaskData) *nativeJobQueries {
	return &nativeJobQueries{ctx: ctx, data: data, missing: map[string]bool{}, incomplete: map[string]bool{}, completed: map[string]bool{}, unavailableResponses: map[interface{}]bool{}}
}

// classifyNativeMissing accepts only a typed root error with explicit JSON null,
// bound to an ID in this request. A partial/unknown field must not be skipped.
func classifyNativeMissing(e helper.GraphqlDataError, ids []string, batch bool) (int, bool) {
	kind := e.Type
	if kind == "" {
		kind = e.Extensions.Code
	}
	if e.Type != "" && e.Extensions.Code != "" && e.Type != e.Extensions.Code {
		return 0, false
	}
	if kind != "NOT_FOUND" || !e.NodeNull || len(e.Path) != 1 {
		return 0, false
	}
	var alias string
	if json.Unmarshal(e.Path[0], &alias) != nil {
		return 0, false
	}
	for i, id := range ids {
		expected := "node"
		if batch {
			expected = "node__" + strconv.Itoa(i)
		}
		if id != "" && alias == expected {
			return i, true
		}
	}
	return 0, false
}
func jobQueryTargets(q interface{}, vars map[string]interface{}) ([]string, []GraphqlQueryCheckSuite, bool, error) {
	switch v := q.(type) {
	case *GraphqlQueryCheckRunWrapperSingle:
		id, ok := vars["id"].(graphql.ID)
		if !ok {
			return nil, nil, false, fmt.Errorf("missing suite identity")
		}
		return []string{fmt.Sprint(id)}, []GraphqlQueryCheckSuite{v.Node}, false, nil
	case *GraphqlQueryCheckRunWrapperBatch:
		input, ok := vars["node"].([]map[string]interface{})
		if !ok || len(input) != len(v.Node) {
			return nil, nil, true, fmt.Errorf("suite response cardinality mismatch")
		}
		ids := make([]string, len(input))
		for i, m := range input {
			id, ok := m["id"].(graphql.ID)
			if !ok {
				return nil, nil, true, fmt.Errorf("missing suite identity")
			}
			ids[i] = fmt.Sprint(id)
		}
		return ids, v.Node, true, nil
	}
	return nil, nil, false, fmt.Errorf("unknown jobs query")
}
func (n *nativeJobQueries) query(q interface{}, vars map[string]interface{}) ([]graphql.DataError, error) {
	details, err := n.data.GraphqlClient.QueryWithMetadata(q, vars)
	if err != nil {
		return nil, err
	}
	ids, nodes, batch, err := jobQueryTargets(q, vars)
	if err != nil {
		return nil, err
	}
	missing := map[int]bool{}
	var legacy []graphql.DataError
	for _, e := range details {
		if i, ok := classifyNativeMissing(e, ids, batch); ok {
			if nodes[i].Id != "" || nodes[i].CheckSuite.WorkflowRun.DatabaseId != 0 || len(nodes[i].CheckSuite.CheckRuns.Nodes) != 0 {
				return nil, fmt.Errorf("non-null missing suite")
			}
			missing[i] = true
		} else if isResourceNotAccessibleError(graphql.DataError{Message: e.Message}) && e.Type != "NOT_FOUND" && e.Extensions.Code != "NOT_FOUND" {
			legacy = append(legacy, graphql.DataError{Message: e.Message})
		} else {
			return nil, fmt.Errorf("unclassified GitHub jobs GraphQL error")
		}
	}
	for i, id := range ids {
		if !missing[i] && len(legacy) == 0 && nodes[i].Id != id {
			return nil, fmt.Errorf("unexplained missing or mismatched suite")
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, id := range ids {
		if len(legacy) > 0 {
			n.incomplete[id] = true
		}
		if missing[i] {
			if err := n.recordMissing(id); err != nil {
				return nil, err
			}
			n.missing[id] = true
			n.unavailableResponses[q] = true
		} else if nodes[i].Id == id && !nodes[i].CheckSuite.CheckRuns.PageInfo.HasNextPage && len(legacy) == 0 {
			n.completed[id] = true
		}
	}
	return legacy, nil
}
func (n *nativeJobQueries) unavailable(q interface{}) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.unavailableResponses[q]
}
func (n *nativeJobQueries) recordMissing(suite string) errors.Error {
	if n.missing[suite] {
		return nil
	}
	execution, ok := collectionjournal.CurrentExecution(n.ctx)
	if !ok {
		return errors.Default.New("missing collection execution for GitHub diagnostic")
	}
	db := n.ctx.GetDal()
	var run models.GithubRun
	if err := db.First(&run, dal.Where("connection_id=? AND repo_id=? AND check_suite_node_id=?", n.data.Options.ConnectionId, n.data.Options.GithubId, suite)); err != nil {
		return err
	}
	row := NativeJobGap{Connection: n.data.Options.ConnectionId, RepositoryID: n.data.Options.GithubId, Suite: suite, Run: int64(run.ID), Task: execution.Task, Pipeline: execution.Pipeline, Reason: "NOT_FOUND", ObservedAt: time.Now().UTC()}
	if err := db.CreateIfNotExist(&row); err != nil {
		return err
	}
	return db.UpdateAllColumn(&row, dal.Select("*"))
}
func (n *nativeJobQueries) complete() errors.Error {
	n.mu.Lock()
	defer n.mu.Unlock()
	var ids []string
	for id := range n.completed {
		if !n.missing[id] && !n.incomplete[id] {
			ids = append(ids, id)
		}
	}
	for len(ids) > 0 {
		size := len(ids)
		if size > 500 {
			size = 500
		}
		if err := n.ctx.GetDal().UpdateColumns(&NativeJobGap{}, []dal.DalSet{{ColumnName: "resolved_at", Value: time.Now().UTC()}}, dal.Where("connection=? AND repository_id=? AND suite IN ? AND resolved_at IS NULL", n.data.Options.ConnectionId, n.data.Options.GithubId, ids[:size])); err != nil {
			return err
		}
		ids = ids[size:]
	}
	n.ctx.GetLogger().Info("GitHub job collection ended: unavailable suites=%d; retained history; recheck on FULL collection", len(n.missing))
	return nil
}
