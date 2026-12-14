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

package githubfamilies

const Option = "cciJobSnapshotVersion"
const Finalizer = "finalizeGithubRunFamilies"

// RequiredStages returns actual plugin metadata names. Go function identifiers
// are not executable subtask keys in DevLake pipeline plans.
func RequiredStages() []string {
	return []string{"Collect Workflow Runs", "Extract Workflow Runs", "Collect Job Runs", "Extract Jobs", "Convert Workflow Runs", "Convert Jobs", Finalizer}
}

// WritesRuns includes the default plan and every stage that can reach a Run or
// Jobs writer, including the finalizer's resumed collection path.
func WritesRuns(stages []string) bool {
	if len(stages) == 0 {
		return true
	}
	for _, stage := range stages {
		for _, writer := range RequiredStages() {
			if stage == writer {
				return true
			}
		}
	}
	return false
}
