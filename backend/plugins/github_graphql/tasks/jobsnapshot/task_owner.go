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

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
)

// AcquireTaskScope resolves the existing receipt from runner-issued identity.
// preparedPrincipal describes the HTTP client's endpoint/first token captured
// during task preparation. Re-reading credentials here and silently adopting
// changed settings would let an old HTTP client write under a new principal.
func AcquireTaskScope(ctx plugin.SubTaskContext, db dal.Dal, connection uint64, repository int64, preparedPrincipal string) (Lease, errors.Error) {
	identity, ok := collectionjournal.CurrentExecution(ctx)
	if !ok || identity.Plugin != "github_graphql" || db == nil || connection == 0 || repository <= 0 || len(preparedPrincipal) != 64 {
		return Lease{}, errors.BadInput.New("GitHub family collection requires runner-issued identity")
	}
	if ctx.GetContext().Err() != nil {
		return Lease{}, errors.Convert(ctx.GetContext().Err())
	}
	var task core.Task
	if err := db.First(&task, dal.Where("id=?", identity.Task)); err != nil {
		return Lease{}, err
	}
	if task.PipelineId != identity.Pipeline || task.Plugin != identity.Plugin {
		return Lease{}, errors.Default.New("GitHub family task identity changed")
	}
	if err := validateFamilyTask(task); err != nil {
		return Lease{}, err
	}
	optionsHash, err := OptionsHash(task.Options)
	if err != nil {
		return Lease{}, errors.Convert(err)
	}
	var instance struct{ Instance string }
	if err := db.First(&instance, dal.From("_devlake_cci_collection_instance"), dal.Where("id=?", 1)); err != nil {
		return Lease{}, err
	}
	var receipts []struct{ Request string }
	if err := db.All(&receipts, dal.From("_devlake_cci_collection_receipts"), dal.Where("pipeline=?", identity.Pipeline), dal.Limit(2)); err != nil {
		return Lease{}, err
	}
	if len(receipts) != 1 {
		return Lease{}, errors.Default.New("GitHub family collection has no unique receipt")
	}
	// AcquireScope rechecks all rows under the existing source-control/receipt
	// locks, including cancellation, settings and the prepared principal.
	return AcquireScope(ctx.GetContext(), db, Lease{Instance: instance.Instance, Request: receipts[0].Request, Pipeline: identity.Pipeline, Task: identity.Task, Connection: connection, RepositoryID: repository, OptionsHash: optionsHash, Principal: preparedPrincipal})
}

func validateFamilyTask(task core.Task) errors.Error {
	raw, err := json.Marshal(task.Options)
	var options struct {
		Version int `json:"cciJobSnapshotVersion"`
	}
	if err != nil || json.Unmarshal(raw, &options) != nil || options.Version != 1 {
		return errors.BadInput.New("GitHub family collection requires snapshot version 1")
	}
	selected := map[string]bool{}
	for _, key := range task.Subtasks {
		selected[key] = true
	}
	for _, key := range []string{"collectRuns", "extractRuns", "collectJobs", "extractJobs", "convertRuns", "convertJobs", "finalizeGithubRunFamilies"} {
		if !selected[key] {
			return errors.BadInput.New("GitHub family collection requires all publication stages and finalization")
		}
	}
	return nil
}
