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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
)

// Continue only after the fully journaled known-incomplete finalizer. The failed
// task and pipeline remain FAILED and the receipt never claims full success.
// Other errors still stop all subsequent stages, including cancellation.
func canContinueGithubRecovery(pipeline uint64, taskIDs []uint64) bool {
	var receipt collectionReceiptRow
	if db.First(&receipt, dal.Where("pipeline=?", pipeline)) != nil || receipt.CancelRequested {
		return false
	}
	var all []models.Task
	if db.All(&all, dal.Where("pipeline_id=?", pipeline)) != nil || len(all) == 0 {
		return false
	}
	isolated := false
	for _, task := range all {
		if task.Plugin == "dora" || task.Plugin == "refdiff" {
			raw, err := json.Marshal(task.Options)
			if err != nil {
				return false
			}
			var option struct {
				Version int `json:"cciMetricRecoveryVersion"`
			}
			if json.Unmarshal(raw, &option) != nil || option.Version != 1 {
				return false
			}
			isolated = true
		}
	}
	if !isolated {
		return false
	}
	failures := 0
	for _, id := range taskIDs {
		var task models.Task
		if db.First(&task, dal.Where("id=? AND pipeline_id=?", id, pipeline)) != nil || task.FinishedAt == nil {
			return false
		}
		if task.Status == models.TASK_COMPLETED {
			continue
		}
		if task.Plugin != "github_graphql" || task.Status != models.TASK_FAILED {
			return false
		}
		raw, err := json.Marshal(task.Options)
		if err != nil {
			return false
		}
		var options githubSnapshotTask
		if json.Unmarshal(raw, &options) != nil || options.Recovery != 1 || options.Version != 1 {
			return false
		}
		var observation githubfamilies.Observation
		if db.First(&observation, dal.Where("task=?", id)) != nil {
			return false
		}
		var payload githubfamilies.ObservationPayload
		if json.Unmarshal([]byte(observation.Payload), &payload) != nil || payload.Recovery == nil || payload.Recovery.Version != 1 || payload.Unconfirmed <= 0 ||
			payload.Request != receipt.Request || payload.Pipeline != pipeline || payload.Task != id || payload.OptionsHash != fmt.Sprintf("%x", sha256.Sum256(raw)) ||
			observation.Hash != fmt.Sprintf("%x", sha256.Sum256([]byte(observation.Payload))) {
			return false
		}
		if _, err := readGithubFamilyJournal(task, payload); err != nil {
			return false
		}
		failures++
	}
	return failures > 0
}

// A public/custom plan cannot accidentally switch DORA to isolated output while
// an older consumer still believes it is reading the ordinary result tables.
func validateMetricRecoveryPlan(plan models.PipelinePlan, receipt, available bool) errors.Error {
	recovery := false
	metrics := 0
	isolated := 0
	for _, stage := range plan {
		for _, task := range stage {
			if task == nil {
				return errors.BadInput.New("missing recovery task")
			}
			raw, err := json.Marshal(task.Options)
			if err != nil {
				return errors.Convert(err)
			}
			var options struct {
				GitHub int `json:"cciJobRecoveryVersion"`
				Metric int `json:"cciMetricRecoveryVersion"`
			}
			if json.Unmarshal(raw, &options) != nil {
				return errors.BadInput.New("invalid recovery options")
			}
			if options.GitHub != 0 {
				if options.GitHub != 1 || task.Plugin != "github_graphql" || !receipt || !available {
					return errors.BadInput.New("unsupported GitHub recovery plan")
				}
				recovery = true
			}
			if task.Plugin == "dora" || task.Plugin == "refdiff" {
				metrics++
			}
			if options.Metric != 0 {
				if options.Metric != 1 || (task.Plugin != "dora" && task.Plugin != "refdiff") || !receipt || !available {
					return errors.BadInput.New("unsupported metric recovery plan")
				}
				isolated++
			}
		}
	}
	if (isolated > 0 && !recovery) || (recovery && metrics != isolated) {
		return errors.BadInput.New("incoherent recovery plan")
	}
	return nil
}
