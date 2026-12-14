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

import (
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"strconv"
)

// CleanupScope is called only inside the existing scope deletion transaction,
// after NoRunningPipeline and blueprint-reference checks. The numeric scope
// identity also handles repository renames; it never matches another connection.
func CleanupScope(tx dal.Transaction, connection uint64, scope string) errors.Error {
	const fences = "_tool_github_snapshot_scopes"
	if !tx.HasTable(fences) {
		return nil
	}
	repo, parseErr := strconv.ParseInt(scope, 10, 64)
	if parseErr != nil || connection == 0 || repo <= 0 {
		return errors.BadInput.New("invalid GitHub cleanup scope")
	}
	var fence struct{ Generation uint64 }
	where := dal.Where("connection=? AND repository_id=?", connection, repo)
	err := tx.First(&fence, dal.From(fences), where, dal.Lock(true, false))
	if tx.IsErrorNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	// Retain the reservation as a tombstone. Data-only cleanup or re-adding a
	// connection must not re-enable destructive legacy writers for this scope.
	if err := tx.Exec("UPDATE _tool_github_snapshot_scopes SET generation=generation+1,request='',task=0,pipeline=0,options_hash='',principal='' WHERE connection=? AND repository_id=?", connection, repo); err != nil {
		return err
	}
	for _, table := range []string{"_tool_github_rest_candidates", "_tool_github_run_work_items", "_tool_github_run_worksets", "_tool_github_reprobe_targets", "_tool_github_reprobe_scope_budgets", "_tool_github_job_snapshots"} {
		if tx.HasTable(table) {
			if err := tx.Exec("DELETE FROM "+table+" WHERE connection=? AND repository_id=?", connection, repo); err != nil {
				return err
			}
		}
	}
	for _, table := range []string{"_tool_github_jobs", "_tool_github_runs"} {
		if tx.HasTable(table) {
			if err := tx.Exec("DELETE FROM "+table+" WHERE connection_id=? AND repo_id=?", connection, repo); err != nil {
				return err
			}
		}
	}
	prefix := fmt.Sprintf("github:GithubRun:%d:%d:%%", connection, repo)
	for _, target := range []struct{ table, column string }{
		{"cicd_tasks", "pipeline_id"}, {"cicd_pipeline_commits", "pipeline_id"}, {"cicd_pipelines", "id"},
		{"cicd_deployment_commits", "cicd_deployment_id"}, {"cicd_deployments", "id"},
	} {
		if tx.HasTable(target.table) {
			if err := tx.Exec("DELETE FROM "+target.table+" WHERE "+target.column+" LIKE ?", prefix); err != nil {
				return err
			}
		}
	}
	// Immutable task observations and connection/request budget counters remain:
	// deleting one scope neither erases audit evidence nor replenishes shared quota.
	return nil
}
