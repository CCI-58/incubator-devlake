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
	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/plugin"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
)

// 変更理由(C59-2009): CCI_GITHUB_FAMILY_NATIVE_FALLBACK=true のとき、受付済みの
// CCIJobSnapshotVersion に関わらず family 収集(毎回 [timeAfter,現在] 全量=約3時間)を使わず、
// DevLake 原生の増分収集経路へ戻す。既定 false で従来挙動を維持する。段階配備・退役(C59-2010)用。
func GithubFamilyNativeFallback() bool {
	return config.GetConfig().GetBool("CCI_GITHUB_FAMILY_NATIVE_FALLBACK")
}

// Preserve existing subtask keys and defaults. Only the explicit versioned path
// bypasses the legacy raw/extract/converter purges; nil preparation never falls
// back to those purges.
func familyCollector(ctx plugin.SubTaskContext) (githubTasks.GithubRunFamilyCollector, bool, errors.Error) {
	// 変更理由(C59-2009): native fallback 有効時は常に原生経路(enabled=false)へ。
	if GithubFamilyNativeFallback() {
		return nil, false, nil
	}
	data := ctx.GetData().(*githubTasks.GithubTaskData)
	if data.Options.CCIJobSnapshotVersion == 0 {
		return nil, false, nil
	}
	if data.Options.CCIJobSnapshotVersion != 1 || data.RunFamilies == nil {
		return nil, true, errors.BadInput.New("GitHub run family collector is not prepared")
	}
	return data.RunFamilies, true, nil
}

func CollectRuns(ctx plugin.SubTaskContext) errors.Error {
	collector, enabled, err := familyCollector(ctx)
	if err != nil {
		return err
	}
	if enabled {
		return collector.CollectRuns(ctx)
	}
	return githubTasks.CollectRuns(ctx)
}
func ExtractRuns(ctx plugin.SubTaskContext) errors.Error {
	collector, enabled, err := familyCollector(ctx)
	if err != nil {
		return err
	}
	if enabled {
		return collector.CollectRuns(ctx)
	}
	return githubTasks.ExtractRunsPreservingHistory(ctx)
}
func ConvertRuns(ctx plugin.SubTaskContext) errors.Error {
	collector, enabled, err := familyCollector(ctx)
	if err != nil {
		return err
	}
	if enabled {
		return collector.CollectJobs(ctx)
	}
	return githubTasks.ConvertRuns(ctx)
}
func ConvertJobs(ctx plugin.SubTaskContext) errors.Error {
	collector, enabled, err := familyCollector(ctx)
	if err != nil {
		return err
	}
	if enabled {
		return collector.CollectJobs(ctx)
	}
	return githubTasks.ConvertJobs(ctx)
}

func familyStage(meta plugin.SubTaskMeta, entry plugin.SubTaskEntryPoint) plugin.SubTaskMeta {
	meta.EntryPoint = entry
	return meta
}

var CollectRunsMeta = familyStage(githubTasks.CollectRunsMeta, CollectRuns)
var ExtractRunsMeta = familyStage(githubTasks.ExtractRunsMeta, ExtractRuns)
var ConvertRunsMeta = familyStage(githubTasks.ConvertRunsMeta, ConvertRuns)
var ConvertJobsMeta = familyStage(githubTasks.ConvertJobsMeta, ConvertJobs)

// FinalizeGithubRunFamiliesMeta runs last in the GraphQL task. Known source gaps
// must not prevent unrelated conversions, but must prevent task/pipeline success
// and downstream DORA work.
var FinalizeGithubRunFamiliesMeta = plugin.SubTaskMeta{
	Name: githubfamilies.Finalizer, EntryPoint: FinalizeGithubRunFamilies,
	EnabledByDefault: false, ForceRunOnResume: true,
	Description: "Require complete receipt-bound GitHub run/Jobs publication",
	DomainTypes: []string{plugin.DOMAIN_TYPE_CICD},
}

func FinalizeGithubRunFamilies(ctx plugin.SubTaskContext) errors.Error {
	// 変更理由(C59-2009): native fallback 有効時は完全性証拠を作らないため finalizer を no-op 化する
	// (計画に本ステージが含まれていてもタスクを失敗させない)。
	if GithubFamilyNativeFallback() {
		return nil
	}
	collector, enabled, err := familyCollector(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		return errors.BadInput.New("GitHub run family finalization requires snapshot version 1")
	}
	return collector.Finalize(ctx)
}
