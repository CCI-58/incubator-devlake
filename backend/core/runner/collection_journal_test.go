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
	"strings"
	"testing"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/config"
	"github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type journalResources struct {
	context.BasicRes
	cfg config.ConfigReader
	db  dal.Dal
}

func (r journalResources) GetConfigReader() config.ConfigReader { return r.cfg }
func (r journalResources) GetDal() dal.Dal                      { return r.db }

type journalDal struct {
	dal.Dal
	events []models.CollectionObservation
}

func (d *journalDal) Create(entity interface{}, clauses ...dal.Clause) errors.Error {
	d.events = append(d.events, *entity.(*models.CollectionObservation))
	return nil
}

type journalTaskContext struct{ plugin.TaskContext }

func (journalTaskContext) GetName() string                { return "github" }
func (journalTaskContext) SyncPolicy() *models.SyncPolicy { return nil }

type journalSubContext struct{ plugin.SubTaskContext }

func (journalSubContext) GetName() string                 { return "collect" }
func (journalSubContext) TaskContext() plugin.TaskContext { return journalTaskContext{} }

func TestJournalRunnerConfigurationAndDirectRun(t *testing.T) {
	for _, tc := range []struct {
		name           string
		setting        string
		pipeline, task uint64
		observed       bool
	}{
		{"default off", "", 7, 11, false},
		{"explicit off", "CCI_COLLECTION_OBSERVATIONS_ENABLED=false", 7, 11, false},
		{"dotenv enabled", "CCI_COLLECTION_OBSERVATIONS_ENABLED=true", 7, 11, true},
		{"direct run enabled", "CCI_COLLECTION_OBSERVATIONS_ENABLED=true", 0, 0, false},
		{"missing pipeline", "CCI_COLLECTION_OBSERVATIONS_ENABLED=true", 0, 11, false},
		{"missing task", "CCI_COLLECTION_OBSERVATIONS_ENABLED=true", 7, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := viper.New()
			cfg.SetConfigType("env")
			require.NoError(t, cfg.ReadConfig(strings.NewReader(tc.setting)))
			db := &journalDal{}
			res := journalResources{cfg: cfg, db: db}
			task := &models.Task{Model: common.Model{ID: tc.task}, PipelineId: tc.pipeline}
			called := false
			expected := errors.Default.New("original entry failure")
			entry := withCollectionJournal(res, task, func(ctx plugin.SubTaskContext) errors.Error {
				called = true
				return expected
			})
			require.Same(t, expected, entry(journalSubContext{}))
			require.True(t, called)
			if tc.observed {
				require.Len(t, db.events, 2)
				require.Equal(t, "SUBTASK_STARTED", db.events[0].Event)
				require.Equal(t, "SUBTASK_FAILED", db.events[1].Event)
				require.Equal(t, tc.pipeline, db.events[0].PipelineID)
				require.Equal(t, tc.task, db.events[0].TaskID)
			} else {
				require.Empty(t, db.events)
			}
		})
	}
}

func TestJournalGithubHistoryDoesNotRequireSnapshotOrObservationFlag(t *testing.T) {
	for _, tc := range []struct {
		plugin   string
		version  interface{}
		observed bool
	}{
		{"github_graphql", 1, true}, {"github_graphql", float64(1), true},
		{"github_graphql", nil, true}, {"github_graphql", 0, true},
		{"github_graphql", 2, true}, {"github_graphql", "1", true}, {"github", 1, false},
	} {
		cfg := viper.New()
		cfg.Set("CCI_COLLECTION_OBSERVATIONS_ENABLED", false)
		db := &journalDal{}
		task := &models.Task{Model: common.Model{ID: 11}, PipelineId: 7, Plugin: tc.plugin, Options: map[string]interface{}{"cciJobSnapshotVersion": tc.version}}
		entry := withCollectionJournal(journalResources{cfg: cfg, db: db}, task, func(ctx plugin.SubTaskContext) errors.Error {
			execution, observed := collectionjournal.CurrentExecution(ctx)
			require.Equal(t, tc.observed, observed)
			if observed {
				require.EqualValues(t, 7, execution.Pipeline)
				require.EqualValues(t, 11, execution.Task)
			}
			return nil
		})
		require.NoError(t, entry(journalSubContext{}))
		if tc.observed {
			require.Len(t, db.events, 2)
		} else {
			require.Empty(t, db.events)
		}
	}
}

// Regression for test pipeline 5125: native fallback has no snapshot marker.
func TestJournalNativeGithubIdentityUsesPersistedTaskForFullAndIncremental(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, ids := range [][2]uint64{{7, 11}, {0, 11}, {7, 0}, {0, 0}} {
			cfg := viper.New()
			cfg.Set("CCI_COLLECTION_OBSERVATIONS_ENABLED", false)
			db := &journalDal{}
			task := &models.Task{Model: common.Model{ID: ids[1]}, PipelineId: ids[0], Plugin: "github_graphql", Options: map[string]interface{}{"pipelineId": 999, "taskId": 999}}
			observed := ids[0] != 0 && ids[1] != 0
			entry := withCollectionJournal(journalResources{cfg: cfg, db: db}, task, func(ctx plugin.SubTaskContext) errors.Error {
				identity, ok := collectionjournal.CurrentExecution(ctx)
				require.Equal(t, observed, ok)
				if observed {
					require.Equal(t, ids[0], identity.Pipeline)
					require.Equal(t, ids[1], identity.Task)
					require.Equal(t, full, identity.FullSync)
					require.Equal(t, "github_graphql", identity.Plugin)
					require.NotEmpty(t, identity.Attempt)
				}
				return nil
			})
			require.NoError(t, entry(metricJournalSubtask{task: metricJournalTask{name: "github_graphql", full: full}, db: db}))
			if observed {
				require.Len(t, db.events, 2)
			} else {
				require.Empty(t, db.events)
			}
		}
	}
}
