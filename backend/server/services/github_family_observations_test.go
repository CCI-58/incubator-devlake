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
	"strings"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/githubfamilies"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/stretchr/testify/require"
)

func TestReceiptGithubObservationBinding(t *testing.T) {
	for _, scenario := range []string{"valid", "hash", "request", "instance", "pipeline", "task", "scope", "options", "period", "generation", "pending", "cancelled", "pipeline-cancelled", "missing-stage", "counts", "version", "time"} {
		t.Run(scenario, func(t *testing.T) {
			stamp := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
			since, finished := stamp.Add(-24*time.Hour), stamp.Add(time.Hour)
			receipt := CollectionReceipt{Instance: "11111111-1111-4111-8111-111111111111", Request: "22222222-2222-4222-8222-222222222222", Pipeline: 10, Blueprint: 159, Ended: true}
			task := models.Task{Plugin: "github_graphql", PipelineId: 10, Subtasks: githubfamilies.RequiredStages(), Options: map[string]interface{}{"connectionId": uint64(1), "githubId": int64(100), githubfamilies.Option: 1}, FinishedAt: &finished, Status: models.TASK_COMPLETED}
			task.ID, task.CreatedAt = 20, stamp
			pipeline := models.Pipeline{BlueprintId: 159, FinishedAt: &finished, Status: models.TASK_COMPLETED}
			pipeline.ID, pipeline.FullSync, pipeline.TimeAfter = 10, true, &since
			rawOptions, err := json.Marshal(task.Options)
			require.NoError(t, err)
			p := githubfamilies.ObservationPayload{Version: 1, Instance: receipt.Instance, Request: receipt.Request, Pipeline: 10, Task: 20, Connection: 1, RepositoryID: 100, Generation: 7,
				OptionsHash: fmt.Sprintf("%x", sha256.Sum256(rawOptions)), FullSync: true, RequestedSince: &since, From: since, Until: stamp, ListingDigest: strings.Repeat("a", 64), Listed: 2, Selected: 3, Unconfirmed: 1, PlannedSubtasks: append([]string(nil), task.Subtasks...)}
			row := githubfamilies.Observation{Task: 20, Instance: receipt.Instance, Request: receipt.Request, Pipeline: 10, Connection: 1, RepositoryID: 100, Generation: 7, RecordedAt: stamp.Add(time.Minute)}
			switch scenario {
			case "request":
				row.Request = "33333333-3333-4333-8333-333333333333"
			case "instance":
				row.Instance = "33333333-3333-4333-8333-333333333333"
			case "pipeline":
				task.PipelineId++
			case "task":
				row.Task++
			case "scope":
				p.RepositoryID++
			case "options":
				task.Options["githubId"] = 101
			case "period":
				p.From = p.From.Add(time.Hour)
			case "generation":
				row.Generation++
			case "pending":
				receipt.Ended = false
			case "cancelled":
				task.Status = models.TASK_CANCELLED
			case "pipeline-cancelled":
				pipeline.Status = models.TASK_CANCELLED
			case "missing-stage":
				task.Subtasks = task.Subtasks[:6]
				p.PlannedSubtasks = p.PlannedSubtasks[:6]
			case "counts":
				p.Unconfirmed = p.Selected + 1
			case "version":
				p.Version++
			case "time":
				row.RecordedAt = finished.Add(time.Second)
			}
			raw, err := json.Marshal(p)
			require.NoError(t, err)
			row.Payload, row.Hash = string(raw), fmt.Sprintf("%x", sha256.Sum256(raw))
			if scenario == "hash" {
				row.Hash = strings.Repeat("0", 64)
			}
			actual, validateErr := validateGithubObservation(row, task, pipeline, receipt)
			if scenario == "valid" {
				require.NoError(t, validateErr)
				require.Equal(t, p, actual)
			} else {
				require.Error(t, validateErr)
			}
		})
	}
}

func TestReceiptGithubObservationRejectsUnboundReadBeforeDatabase(t *testing.T) {
	_, err := ReadGithubFamilyObservations("invalid", "invalid", 0)
	require.Error(t, err)
	require.Equal(t, 400, err.GetType().GetHttpCode())
}
