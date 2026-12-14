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

import "fmt"

// ValidateJobs preserves the CheckRun namespace shared with the legacy GraphQL
// extractor. REST provenance additionally proves the exact attempt for every job;
// GraphQL provenance binds the whole CheckSuite snapshot to its observed parent
// attempt. A per-job Actions identity cannot be inferred from GraphQL databaseId.
func ValidateJobs(identity Identity, jobs []Job) error {
	if !identity.valid() || jobs == nil {
		return fmt.Errorf("invalid Jobs snapshot identity")
	}
	ids, checks, nodes := map[int64]bool{}, map[int64]bool{}, map[string]bool{}
	var source string
	for index, job := range jobs {
		if index == 0 {
			source = job.Source
		}
		if job.Source != source || job.CheckRunID <= 0 || job.RunID != identity.Run || checks[job.CheckRunID] {
			return fmt.Errorf("mixed or duplicate Jobs snapshot identity")
		}
		checks[job.CheckRunID] = true
		switch job.Source {
		case "":
			if job.ID <= 0 || job.RunAttempt != identity.Attempt || ids[job.ID] {
				return fmt.Errorf("invalid REST job identity")
			}
			ids[job.ID] = true
		case "GRAPHQL":
			if job.ID != 0 || job.RunAttempt != 0 || job.NodeID == "" || nodes[job.NodeID] || job.CheckRunURL != "" {
				return fmt.Errorf("invalid GraphQL job identity")
			}
			nodes[job.NodeID] = true
		default:
			return fmt.Errorf("unknown Jobs snapshot source")
		}
	}
	return nil
}
