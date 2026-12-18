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

package runner

import (
	"testing"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/metricrecovery"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type metricJournalDal struct {
	journalDal
	receipts int64
}

func (d *metricJournalDal) Count(clauses ...dal.Clause) (int64, errors.Error) {
	return d.receipts, nil
}

type metricJournalTask struct {
	journalTaskContext
	name string
	full bool
}

func (c metricJournalTask) GetName() string { return c.name }
func (c metricJournalTask) SyncPolicy() *models.SyncPolicy {
	return &models.SyncPolicy{TriggerSyncPolicy: models.TriggerSyncPolicy{FullSync: c.full}}
}

type metricJournalSubtask struct {
	journalSubContext
	task plugin.TaskContext
	db   dal.Dal
}

func (c metricJournalSubtask) TaskContext() plugin.TaskContext { return c.task }
func (c metricJournalSubtask) GetDal() dal.Dal                 { return c.db }

func TestJournalMetricRecoveryDoesNotRequireGlobalObservationFlag(t *testing.T) {
	for _, tc := range []struct {
		name              string
		plugin            string
		version           interface{}
		pipeline, task    uint64
		full              bool
		receipts          int64
		observed, allowed bool
	}{
		{"dora", "dora", 1, 7, 11, true, 1, true, true},
		{"refdiff", "refdiff", 1, 7, 11, true, 1, true, true},
		{"JSON number", "dora", float64(1), 7, 11, true, 1, true, true},
		{"incremental refused", "dora", 1, 7, 11, false, 1, true, false},
		{"inactive receipt refused", "refdiff", 1, 7, 11, true, 0, true, false},
		{"legacy missing", "dora", nil, 7, 11, true, 1, false, false},
		{"legacy zero", "dora", 0, 7, 11, true, 1, false, false},
		{"unknown version", "dora", 2, 7, 11, true, 1, false, false},
		{"string version", "dora", "1", 7, 11, true, 1, false, false},
		{"other plugin", "github_graphql", 1, 7, 11, true, 1, false, false},
		{"direct run", "dora", 1, 0, 0, true, 1, false, false},
		{"missing pipeline", "refdiff", 1, 0, 11, true, 1, false, false},
		{"missing task", "dora", 1, 7, 0, true, 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := viper.New()
			cfg.Set("CCI_COLLECTION_OBSERVATIONS_ENABLED", false)
			db := &metricJournalDal{receipts: tc.receipts}
			task := &models.Task{Model: common.Model{ID: tc.task}, PipelineId: tc.pipeline, Plugin: tc.plugin,
				Options: map[string]interface{}{"cciMetricRecoveryVersion": tc.version, "pipelineId": 999, "taskId": 999}}
			entry := withCollectionJournal(journalResources{cfg: cfg, db: db}, task, func(ctx plugin.SubTaskContext) errors.Error {
				execution, observed := collectionjournal.CurrentExecution(ctx)
				require.Equal(t, tc.observed, observed)
				if observed {
					require.Equal(t, tc.pipeline, execution.Pipeline)
					require.Equal(t, tc.task, execution.Task)
					require.Equal(t, tc.plugin, execution.Plugin)
					require.Equal(t, tc.full, execution.FullSync)
				}
				generation, err := metricrecovery.Pipeline(ctx, 1)
				if tc.allowed {
					require.NoError(t, err)
					require.Equal(t, tc.pipeline, generation)
				} else {
					require.Error(t, err)
					require.Zero(t, generation)
				}
				return err
			})
			err := entry(metricJournalSubtask{task: metricJournalTask{name: tc.plugin, full: tc.full}, db: db})
			if tc.allowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			if tc.observed {
				require.Len(t, db.events, 2)
			} else {
				require.Empty(t, db.events)
			}
		})
	}
}
