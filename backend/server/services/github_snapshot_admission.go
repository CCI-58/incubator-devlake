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

package services

import (
	"encoding/json"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"strings"

	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
)

const githubSnapshotScopeTable = "_tool_github_snapshot_scopes"
const githubSnapshotOption = githubfamilies.Option

// This is a projection of the plugin-owned migration, not another scope table.
// A reservation survives request failure: reverting to legacy purges is unsafe.
type githubSnapshotReservation struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
}

func (githubSnapshotReservation) TableName() string { return githubSnapshotScopeTable }

type githubSnapshotTask struct {
	Connection uint64 `json:"connectionId"`
	Repository int64  `json:"githubId"`
	Version    int    `json:"cciJobSnapshotVersion"`
	Recovery   int    `json:"cciJobRecoveryVersion"`
	Name       string `json:"name"`
	FullName   string `json:"fullName"`
	Owner      string `json:"owner"`
	Repo       string `json:"repo"`
}

func githubWritesRuns(subtasks []string) bool { return githubfamilies.WritesRuns(subtasks) }

func githubSnapshotRequired() errors.Error {
	return errors.HttpStatus(409).New("CCI_GITHUB_RECEIPT_REQUIRED: Run this connection's collection from the CCI data connections screen")
}

func decodeGithubSnapshotTask(task *models.PipelineTask) (githubSnapshotTask, errors.Error) {
	var value githubSnapshotTask
	raw, err := json.Marshal(task.Options)
	if err != nil || json.Unmarshal(raw, &value) != nil {
		return value, errors.BadInput.New("invalid GitHub collection identity")
	}
	return value, nil
}

// Validate before acquiring legacy MySQL table locks: that transaction cannot
// read plugin tables which are not in its LOCK TABLES list. Caller holds the
// existing creation mutex through reservation/commit, also used by reruns.
func checkGithubSnapshotPlan(database dal.Dal, plan models.PipelinePlan, receipt, enabled bool) ([]githubSnapshotReservation, errors.Error) {
	var reservations []githubSnapshotReservation
	seen := map[githubSnapshotReservation]bool{}
	for _, stage := range plan {
		for _, task := range stage {
			if task == nil {
				return nil, errors.BadInput.New("missing pipeline task")
			}
			if task.Plugin != "github" && task.Plugin != "github_graphql" {
				continue
			}
			if !githubWritesRuns(task.Subtasks) && task.Options[githubSnapshotOption] == nil {
				continue
			}
			// 変更理由(C59-2009): native fallback 有効時は family 入場要件(全ステージ+finalizer必須)も
			// 予約降格ブロック(version 0 への降格拒否)もスキップし、原生(version 0 相当)収集を許可する。
			// 既存予約行は休眠のまま残す(削除は第二歩 C59-2010)。既定 false で従来挙動。
			if githubFamilyNativeFallback() {
				continue
			}
			value, err := decodeGithubSnapshotTask(task)
			if err != nil {
				return nil, err
			}
			if value.Recovery != 0 && (value.Recovery != 1 || value.Version != 1 || !receipt || GithubRecoveryCapability() != 1) {
				return nil, errors.BadInput.New("invalid GitHub recovery protocol")
			}
			if value.Version != 0 {
				if value.Version != 1 || task.Plugin != "github_graphql" || !enabled {
					return nil, errors.HttpStatus(409).New("CCI_GITHUB_SNAPSHOT_UNAVAILABLE")
				}
				if !receipt || value.Connection == 0 || value.Repository <= 0 {
					return nil, githubSnapshotRequired()
				}
				wanted := map[string]bool{}
				for _, stage := range githubfamilies.RequiredStages() {
					wanted[stage] = false
				}
				for _, s := range task.Subtasks {
					if _, ok := wanted[s]; ok {
						wanted[s] = true
					}
				}
				for _, included := range wanted {
					if !included {
						return nil, errors.BadInput.New("GitHub snapshot plan requires all family stages and finalizer")
					}
				}
				key := githubSnapshotReservation{Connection: value.Connection, RepositoryID: value.Repository}
				if seen[key] {
					return nil, errors.BadInput.New("GitHub snapshot scope occurs twice in a pipeline")
				}
				seen[key] = true
				reservations = append(reservations, key)
				continue
			}
			// An explicit version cannot be silently downgraded by null/zero/omission
			// once a scope has been reserved. Empty/default subtasks also include purges.
			if !database.HasTable(githubSnapshotScopeTable) {
				continue
			}
			var managed []githubSnapshotReservation
			if err := database.All(&managed, dal.Where("connection=?", value.Connection)); err != nil {
				return nil, err
			}
			if len(managed) == 0 {
				continue
			}
			if value.Repository <= 0 {
				// Legacy callers may supply only a name. Resolve the same stable identity
				// before deciding this is an unrelated scope; unknown aliases fail closed.
				name := value.Name
				if name == "" {
					name = value.FullName
				}
				if name == "" && value.Owner != "" && value.Repo != "" {
					name = value.Owner + "/" + value.Repo
				}
				var repo struct{ GithubID int64 }
				err := database.First(&repo, dal.From("_tool_github_repos"), dal.Where("connection_id=? AND LOWER(full_name)=?", value.Connection, strings.ToLower(strings.TrimSpace(name))))
				if err != nil {
					return nil, githubSnapshotRequired()
				}
				value.Repository = repo.GithubID
			}
			for _, scope := range managed {
				if scope.RepositoryID == value.Repository {
					return nil, githubSnapshotRequired()
				}
			}
		}
	}
	if len(reservations) > 0 && !database.HasTable(githubSnapshotScopeTable) {
		return nil, errors.HttpStatus(503).New("GitHub snapshot migration unavailable")
	}
	return reservations, nil
}

func githubSnapshotEnabled() bool {
	return config.GetConfig().GetBool("CCI_GITHUB_JOB_SNAPSHOT_ENABLED")
}

// 変更理由(C59-2009): native fallback フラグ。有効時は family 能力を 0 とし、入場要件・予約降格と
// blueprint の family/recovery 拡張をスキップして原生の増分収集へ戻す(receipt 起動は FullSync:true のまま)。
// 詳細は plugins/github_graphql/tasks.GithubFamilyNativeFallback。
func githubFamilyNativeFallback() bool {
	return config.GetConfig().GetBool("CCI_GITHUB_FAMILY_NATIVE_FALLBACK")
}

// Prevent activation alongside an already admitted legacy writer, including a
// completed task whose pipeline has not yet drained its writers/progress queue.
// The same mutex serializes new admissions and reruns; reserved scopes cannot
// admit legacy tasks later, even through a different blueprint.
func checkGithubSnapshotWriters(database dal.Dal, scopes []githubSnapshotReservation) errors.Error {
	if len(scopes) == 0 {
		return nil
	}
	runningTasks.mu.Lock()
	active := make([]uint64, 0, len(runningTasks.tasks))
	for id := range runningTasks.tasks {
		active = append(active, id)
	}
	runningTasks.mu.Unlock()
	cursor, err := database.Cursor(dal.From("_devlake_tasks t"), dal.Select("t.*"),
		dal.Join("LEFT JOIN _devlake_pipelines p ON p.id=t.pipeline_id"),
		dal.Where("t.plugin IN ? AND (t.status IN ? OR p.finished_at IS NULL OR t.id IN ?)", []string{"github", "github_graphql"}, []string{models.TASK_CREATED, models.TASK_RUNNING, models.TASK_RERUN, models.TASK_RESUME}, active))
	if err != nil {
		return err
	}
	defer func() { _ = cursor.Close() }()
	for cursor.Next() {
		var task models.Task
		if err := database.Fetch(cursor, &task); err != nil {
			return err
		}
		if !githubWritesRuns(task.Subtasks) {
			continue
		}
		value, err := decodeGithubSnapshotTask(&models.PipelineTask{Plugin: task.Plugin, Options: task.Options, Subtasks: task.Subtasks})
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			// A pending name-only task on this connection cannot be proven disjoint
			// without doing another query while this cursor owns the DB connection.
			if value.Connection == scope.Connection && (value.Repository <= 0 || value.Repository == scope.RepositoryID) {
				return errors.HttpStatus(409).New("CCI_GITHUB_SCOPE_BUSY: Wait for the existing collection to finish before switching this scope")
			}
		}
	}
	return errors.Convert(cursor.Err())
}

func reserveGithubSnapshotScopes(tx dal.Dal, scopes []githubSnapshotReservation) errors.Error {
	for _, scope := range scopes {
		reserved := scope
		if err := tx.CreateIfNotExist(&reserved); err != nil {
			return err
		}
	}
	return nil
}

// Capability is opt-in and requires every durable table, not merely a version string.
func GithubFamilyCapability() int {
	// 変更理由(C59-2009): native fallback 有効時は family 能力を 0 と報告する。CCI は能力交渉で family を
	// 要求しなくなり(githubRunFamilies=0=version 0 相当)、原生の増分収集へ自動的に戻る(CCI 側改修不要)。
	// receipt/所有権(a)は維持。GithubRecoveryCapability も本関数が 1 でないため自動的に 0 になる。
	if githubFamilyNativeFallback() {
		return 0
	}
	if !githubSnapshotEnabled() {
		return 0
	}
	for _, table := range []string{githubSnapshotScopeTable, "_tool_github_family_observations", "_tool_github_job_snapshots", "_tool_github_run_worksets", "_tool_github_run_work_items", "_tool_github_rest_candidates", "_tool_github_reprobe_budgets", "_tool_github_reprobe_request_usage", "_tool_github_reprobe_targets", "_tool_github_reprobe_scope_budgets"} {
		if !db.HasTable(table) {
			return 0
		}
	}
	if !db.HasColumn("_tool_github_reprobe_budgets", "cursor_repository") || !db.HasColumn("_tool_github_reprobe_targets", "last_listed") || !db.HasColumn("_tool_github_reprobe_targets", "missing_persistent") {
		return 0
	}
	return 1
}

// Recovery negotiation is independent of version-1 family evidence. Old CCI
// clients can continue to request their existing strict collection path.
func GithubRecoveryCapability() int {
	if GithubFamilyCapability() != 1 || !config.GetConfig().GetBool("CCI_GITHUB_RECOVERY_ENABLED") {
		return 0
	}
	for _, table := range []string{"_tool_github_recovery_requests", "_tool_github_family_progress", "_tool_github_family_diagnostics", "_tool_github_recovery_dependencies", "_cci_recovery_cicd_deployments", "_cci_recovery_cicd_deployment_commits", "_cci_recovery_project_pr_metrics", "_cci_recovery_project_incident_deployment_relationships"} {
		if !db.HasTable(table) {
			return 0
		}
	}
	return 1
}

// Add the finalizer only to an explicitly selected, complete GraphQL Run/Jobs
// plan. Partial/custom plans and other plugins are never silently expanded.
func enableGithubFamilyPlan(plan models.PipelinePlan) errors.Error {
	for _, stage := range plan {
		for _, task := range stage {
			if task == nil || task.Plugin != "github_graphql" || !githubWritesRuns(task.Subtasks) {
				continue
			}
			if len(task.Subtasks) == 0 {
				return errors.BadInput.New("GitHub family activation requires explicit subtasks")
			}
			selected := map[string]bool{}
			for _, name := range task.Subtasks {
				selected[name] = true
			}
			for _, name := range githubfamilies.RequiredStages() {
				if name != githubfamilies.Finalizer && !selected[name] {
					return errors.BadInput.New("GitHub family activation requires the complete Run and Jobs plan")
				}
			}
			value, err := decodeGithubSnapshotTask(task)
			if err != nil {
				return err
			}
			if value.Version != 0 && value.Version != 1 {
				return errors.BadInput.New("unsupported GitHub family version")
			}
			options := make(map[string]interface{}, len(task.Options)+1)
			for key, value := range task.Options {
				options[key] = value
			}
			options[githubSnapshotOption] = 1
			task.Options = options
			if !selected[githubfamilies.Finalizer] {
				task.Subtasks = append(append([]string{}, task.Subtasks...), githubfamilies.Finalizer)
			}
		}
	}
	return nil
}
