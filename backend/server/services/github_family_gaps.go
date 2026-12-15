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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"sort"
	"time"
)

// Projection only: plugin migrations own the tables. No Jobs, tokens or raw
// responses leave this API. These rows describe gaps, never period coverage.
type GithubFamilyGap struct {
	Run        int64      `json:"run"`
	Attempt    int        `json:"attempt"`
	Repository string     `json:"repository"`
	ObservedAt time.Time  `json:"observedAt"`
	CompleteAt *time.Time `json:"completeAt"`
	NextProbe  *time.Time `json:"nextProbe"`
	Persistent bool       `json:"persistent"`
}

const githubGapTable = "_tool_github_job_snapshots"

type GithubGapPage struct {
	Protocol         int               `json:"protocol"`
	Instance         string            `json:"instance"`
	Request          string            `json:"request"`
	Pipeline         uint64            `json:"pipeline"`
	Task             uint64            `json:"task"`
	From             time.Time         `json:"from"`
	Until            time.Time         `json:"until"`
	UnknownDateCount int64             `json:"unknownDateCount"`
	Items            []GithubFamilyGap `json:"items"`
	NextTask         uint64            `json:"nextTask"`
	NextRun          int64             `json:"nextRun"`
	NextAttempt      int               `json:"nextAttempt"`
}

func currentGithubGapTask(instance, request string, task uint64) (githubfamilies.ObservationPayload, errors.Error) {
	var p githubfamilies.ObservationPayload
	after := uint64(0)
	if task > 0 {
		after = task - 1
	}
	page, err := readGithubObservationPage(instance, request, after, 1)
	if err != nil {
		return p, err
	}
	if len(page.Items) == 0 || (task > 0 && page.Items[0].Task != task) || !page.Items[0].GenerationCurrent {
		return p, errors.HttpStatus(409).New("GitHub gap generation changed")
	}
	if err := json.Unmarshal([]byte(page.Items[0].Payload), &p); err != nil {
		return p, errors.Convert(err)
	}
	return p, nil
}

func ReadGithubFamilyGaps(instance, request string, task uint64, afterRun int64, afterAttempt int) (GithubGapPage, errors.Error) {
	var empty GithubGapPage
	if afterRun < 0 || afterAttempt < 0 || (task == 0 && (afterRun != 0 || afterAttempt != 0)) {
		return empty, errors.BadInput.New("invalid GitHub gap cursor")
	}
	p, err := currentGithubGapTask(instance, request, task)
	if err != nil {
		return empty, err
	}
	var rows []GithubFamilyGap
	if err := db.All(&rows, dal.From(githubGapTable), dal.Where("connection=? AND repository_id=? AND state=? AND (run>? OR (run=? AND attempt>?))", p.Connection, p.RepositoryID, "SOURCE_UNAVAILABLE", afterRun, afterRun, afterAttempt), latestGithubGap(), dal.Orderby("run ASC,attempt ASC"), dal.Limit(101)); err != nil {
		return empty, err
	}
	var unknown []GithubFamilyGap
	if err := db.All(&unknown, dal.From("_tool_github_reprobe_targets"), dal.Select("run,attempt,repository,missing_last_unavailable AS observed_at,NULL AS complete_at,next_probe,missing_persistent AS persistent"), identityGapWhere(p.Connection, p.RepositoryID), dal.Where("run>? OR (run=? AND attempt>?)", afterRun, afterRun, afterAttempt), dal.Orderby("run ASC,attempt ASC"), dal.Limit(101)); err != nil {
		return empty, err
	}
	rows = append(rows, unknown...)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Run == rows[j].Run {
			return rows[i].Attempt < rows[j].Attempt
		}
		return rows[i].Run < rows[j].Run
	})
	result := GithubGapPage{Protocol: 1, Instance: instance, Request: request, Pipeline: p.Pipeline, Task: p.Task, From: p.From, Until: p.Until, UnknownDateCount: p.UnknownDateCount, Items: rows}
	if len(rows) > 100 {
		result.Items = rows[:100]
		last := result.Items[99]
		result.NextTask = p.Task
		result.NextRun = last.Run
		result.NextAttempt = last.Attempt
	} else {
		var next githubfamilies.Observation
		err := db.First(&next, dal.Where("request=? AND task>?", request, p.Task), dal.Orderby("task ASC"))
		if err != nil && !db.IsErrorNotFound(err) {
			return empty, err
		}
		if err == nil {
			result.NextTask = next.Task
		}
	}
	if result.Items == nil {
		result.Items = []GithubFamilyGap{}
	}
	// A next owner may have started while reading the rows. Never present them as
	// belonging to an older immutable observation after its scope was replaced.
	again, err := currentGithubGapTask(instance, request, p.Task)
	if err != nil {
		return empty, err
	}
	if again.Generation != p.Generation {
		return empty, errors.HttpStatus(409).New("GitHub gap generation changed")
	}
	return result, nil
}

// Recheck only advances scheduling; it neither clears a gap nor starts a native
// pipeline. CCI must enqueue through its normal authorized receipt retry path.
func RecheckGithubFamilyGap(instance, request string, task uint64, run int64, attempt int) errors.Error {
	if task == 0 || run <= 0 || attempt < 0 {
		return errors.BadInput.New("invalid GitHub recheck target")
	}
	p, err := currentGithubGapTask(instance, request, task)
	if err != nil {
		return err
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	var receipt collectionReceiptRow
	if err := tx.First(&receipt, dal.Where("request=?", request), dal.Lock(true, false)); err != nil {
		return err
	}
	if receipt.CancelRequested || receipt.Pipeline != p.Pipeline {
		return errors.HttpStatus(409).New("GitHub recheck request changed")
	}
	var scope struct {
		Instance   string
		Request    string
		Task       uint64
		Generation uint64
	}
	if err := tx.First(&scope, dal.From(githubSnapshotScopeTable), dal.Where("connection=? AND repository_id=?", p.Connection, p.RepositoryID), dal.Lock(true, false)); err != nil {
		return err
	}
	if scope.Instance != instance || scope.Request != request || scope.Task != task || scope.Generation != p.Generation {
		return errors.HttpStatus(409).New("GitHub recheck generation changed")
	}
	if attempt == 0 {
		where := identityGapWhere(p.Connection, p.RepositoryID)
		var target GithubFamilyGap
		if err := tx.First(&target, dal.From("_tool_github_reprobe_targets"), dal.Select("run,attempt"), where, dal.Where("run=?", run), dal.Lock(true, false)); err != nil {
			return err
		}
		if err := tx.UpdateColumn("_tool_github_reprobe_targets", "next_probe", time.Unix(0, 0).UTC(), where, dal.Where("run=?", run)); err != nil {
			return err
		}
		return tx.Commit()
	}
	var target GithubFamilyGap
	where := dal.Where("connection=? AND repository_id=? AND run=? AND attempt=? AND state=?", p.Connection, p.RepositoryID, run, attempt, "SOURCE_UNAVAILABLE")
	if err := tx.First(&target, dal.From(githubGapTable), where, latestGithubGap(), dal.Lock(true, false)); err != nil {
		return err
	}
	// Epoch means due now irrespective of clock skew. Queue priority and all API
	// counters stay intact; a newer normal owner alone can publish recovery.
	if err := tx.UpdateColumn(githubGapTable, "next_probe", time.Unix(0, 0).UTC(), where); err != nil {
		return err
	}
	return tx.Commit()
}

func latestGithubGap() dal.Clause {
	return dal.Where("NOT EXISTS (SELECT 1 FROM _tool_github_job_snapshots newer WHERE newer.connection=_tool_github_job_snapshots.connection AND newer.repository_id=_tool_github_job_snapshots.repository_id AND newer.run=_tool_github_job_snapshots.run AND newer.attempt>_tool_github_job_snapshots.attempt)")
}

// Attempt zero is an unresolved identity, not an invented attempt or a snapshot.
func identityGapWhere(connection uint64, repository int64) dal.Clause {
	return dal.Where(`connection=? AND repository_id=? AND attempt=0 AND missing_last_unavailable IS NOT NULL
 AND EXISTS (SELECT 1 FROM _tool_github_run_work_items w WHERE w.connection=_tool_github_reprobe_targets.connection AND w.repository_id=_tool_github_reprobe_targets.repository_id AND w.run_id=_tool_github_reprobe_targets.run AND w.selected=true)`, connection, repository)
}
