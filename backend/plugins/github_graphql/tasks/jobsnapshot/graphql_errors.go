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
	"strconv"

	"github.com/apache/incubator-devlake/helpers/pluginhelper/api"
)

// AffectedSuites resolves only explicitly typed errors to the exact queried suite.
// A nil/unknown path or error (including an unrelated field) invalidates the entire
// response. Message wording never grants permission to ignore an error.
// Aliases follow merico-dev/graphql's zero-based node__N expansion.
func AffectedSuites(details []api.GraphqlDataError, suiteCount int, batched bool) (map[int]bool, error) {
	if suiteCount < 1 || (!batched && suiteCount != 1) {
		return nil, fmt.Errorf("invalid suite batch")
	}
	affected := map[int]bool{}
	for _, detail := range details {
		kind := detail.Type
		if kind == "" {
			kind = detail.Extensions.Code
		}
		if detail.Type != "" && detail.Extensions.Code != "" && detail.Type != detail.Extensions.Code {
			return nil, fmt.Errorf("conflicting GraphQL error type")
		}
		if kind != "NOT_FOUND" && kind != "FORBIDDEN" {
			return nil, fmt.Errorf("unclassified GraphQL error")
		}
		if len(detail.Path) == 0 {
			return nil, fmt.Errorf("GraphQL error target unavailable")
		}
		var alias string
		if json.Unmarshal(detail.Path[0], &alias) != nil {
			return nil, fmt.Errorf("invalid GraphQL error target")
		}
		index := -1
		for i := 0; i < suiteCount; i++ {
			expected := "node"
			if batched {
				expected = "node__" + strconv.Itoa(i)
			}
			if alias == expected {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, fmt.Errorf("GraphQL error outside queried suites")
		}
		// Root suite failure or one precise Check Run node/field. Errors on
		// pagination, rate-limit, workflowRun or other unknown fields are fatal.
		if len(detail.Path) > 1 {
			var field string
			if json.Unmarshal(detail.Path[1], &field) != nil || field != "checkRuns" {
				return nil, fmt.Errorf("GraphQL error outside Check Runs")
			}
			if len(detail.Path) > 2 {
				if json.Unmarshal(detail.Path[2], &field) != nil || field != "nodes" || len(detail.Path) < 4 || len(detail.Path) > 5 {
					return nil, fmt.Errorf("invalid Check Run error path")
				}
				var node int
				if json.Unmarshal(detail.Path[3], &node) != nil || node < 0 {
					return nil, fmt.Errorf("invalid Check Run node index")
				}
				if len(detail.Path) == 5 {
					if json.Unmarshal(detail.Path[4], &field) != nil {
						return nil, fmt.Errorf("invalid Check Run field")
					}
					switch field {
					case "id", "databaseId", "name", "detailsUrl", "status", "startedAt", "conclusion", "completedAt", "steps":
					default:
						return nil, fmt.Errorf("unclassified Check Run field")
					}
				}
			}
		}
		affected[index] = true
	}
	return affected, nil
}
