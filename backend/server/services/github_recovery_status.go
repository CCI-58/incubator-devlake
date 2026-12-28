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
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/models"
	"time"
)

// Diagnostics only. This mutable progress is never coverage or publication proof.
type GithubRecoveryStatus struct {
	Version    int        `json:"version"`
	State      string     `json:"state"`
	Selected   int64      `json:"selected"`
	Confirmed  int64      `json:"confirmed"`
	Pending    int64      `json:"pending"`
	Requests   int64      `json:"requests"`
	Deadline   *time.Time `json:"deadline,omitempty"`
	ObservedAt time.Time  `json:"observedAt"`
}

func githubRecoveryStatus(receipt collectionReceiptRow, pipeline *models.Pipeline) *GithubRecoveryStatus {
	if githubFamilyNativeFallback() {
		return nativeJobHistoryStatus(receipt)
	}
	if !db.HasTable("_tool_github_recovery_requests") || !db.HasTable("_tool_github_family_progress") {
		return nil
	}
	var tasks []models.Task
	if db.All(&tasks, dal.Where("pipeline_id=? AND plugin='github_graphql'", receipt.Pipeline), dal.Limit(1001)) != nil || len(tasks) > 1000 {
		return nil
	}
	var ids []uint64
	for _, t := range tasks {
		raw, err := json.Marshal(t.Options)
		if err != nil {
			return nil
		}
		var options githubSnapshotTask
		if json.Unmarshal(raw, &options) != nil {
			return nil
		}
		if options.Recovery == 1 {
			ids = append(ids, t.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	result := &GithubRecoveryStatus{Version: 1, State: "RECOVERING", ObservedAt: time.Now().UTC()}
	type counts struct {
		Selected  int64
		Confirmed int64
	}
	var count counts
	err := db.All(&count, dal.From("_tool_github_run_worksets ws"),
		dal.Join("JOIN _tool_github_run_work_items w ON w.connection=ws.connection AND w.repository_id=ws.repository_id AND w.selected=true"),
		dal.Where("ws.task IN ? AND ws.request=?", ids, receipt.Request),
		dal.Select(`COUNT(*) AS selected, COALESCE(SUM(CASE WHEN EXISTS(SELECT 1 FROM _tool_github_family_progress f
 JOIN _tool_github_job_snapshots s ON s.connection=f.connection AND s.repository_id=f.repository_id AND s.run=f.run AND s.attempt=f.attempt
 WHERE f.task=ws.task AND f.run=w.run_id AND f.connection=w.connection AND f.repository_id=w.repository_id
 AND s.state='COMPLETE' AND s.complete_task=f.task AND s.complete_pipeline=? AND s.generation=f.generation
 AND NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots n WHERE n.connection=s.connection AND n.repository_id=s.repository_id AND n.run=s.run AND n.attempt>s.attempt)) THEN 1 ELSE 0 END),0) AS confirmed`, receipt.Pipeline))
	if err != nil || count.Confirmed > count.Selected {
		return nil
	}
	result.Selected = count.Selected
	result.Confirmed = count.Confirmed
	result.Pending = count.Selected - count.Confirmed
	var budget struct {
		Used     int64
		Deadline *time.Time
	}
	if db.All(&budget, dal.From("_tool_github_recovery_requests r"),
		dal.Join("LEFT JOIN _tool_github_reprobe_request_usage u ON u.connection=r.connection AND u.request=r.request"),
		dal.Where("r.pipeline=? AND r.root=?", receipt.Pipeline, receipt.Request), dal.Select("COALESCE(SUM(u.used),0) AS used,MIN(r.deadline) AS deadline")) != nil {
		return nil
	}
	result.Requests = budget.Used
	result.Deadline = budget.Deadline
	if pipeline.FinishedAt != nil {
		if result.Pending == 0 && pipeline.Status == models.TASK_COMPLETED {
			result.State = "COMPLETE"
		} else {
			result.State = "UNAVAILABLE"
		}
		var reasons []struct{ Outcome string }
		if db.All(&reasons, dal.From("_tool_github_family_diagnostics"), dal.Select("DISTINCT outcome"), dal.Where("task IN ?", ids)) != nil {
			return nil
		}
		for _, r := range reasons {
			if r.Outcome == "RECOVERY_EXHAUSTED" {
				result.State = "EXHAUSTED"
			}
			if r.Outcome == "RECOVERY_EXPIRED" {
				result.State = "EXPIRED"
				break
			}
		}
	} else {
		waiting, err := db.Count(dal.From("_tool_github_family_diagnostics"), dal.Where("task IN ? AND outcome IN ?", ids, []string{"CONNECTION_BUDGET", "SCOPE_BUDGET", "QUEUE_WAIT"}))
		if err != nil {
			return nil
		}
		if waiting > 0 {
			result.State = "WAITING"
		}
	}
	return result
}

// A native history diagnostic is not a percentage-complete certificate.
func nativeJobHistoryStatus(receipt collectionReceiptRow) *GithubRecoveryStatus {
	if !db.HasTable("_tool_github_native_job_gaps") {
		return nil
	}
	var tasks []models.Task
	if db.All(&tasks, dal.Where("pipeline_id=? AND plugin='github_graphql'", receipt.Pipeline)) != nil {
		return nil
	}
	seen := map[string]bool{}
	var missing int64
	for _, task := range tasks {
		raw, err := json.Marshal(task.Options)
		if err != nil {
			return nil
		}
		var opt githubSnapshotTask
		if json.Unmarshal(raw, &opt) != nil || opt.Connection == 0 || opt.Repository <= 0 {
			return nil
		}
		key := fmt.Sprintf("%d/%d", opt.Connection, opt.Repository)
		if seen[key] {
			continue
		}
		seen[key] = true
		count, err := db.Count(dal.From("_tool_github_native_job_gaps"), dal.Where("connection=? AND repository_id=? AND resolved_at IS NULL", opt.Connection, opt.Repository))
		if err != nil {
			return nil
		}
		missing += count
	}
	if len(seen) == 0 {
		return nil
	}
	state := "HISTORY_CLEAR"
	if missing > 0 {
		state = "HISTORY_UNAVAILABLE"
	}
	return &GithubRecoveryStatus{Version: 1, State: state, Selected: missing, Pending: missing, ObservedAt: time.Now().UTC()}
}
