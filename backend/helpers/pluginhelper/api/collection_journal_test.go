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

package api

import (
	"github.com/apache/incubator-devlake/core/collectionjournal"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
	mockdal "github.com/apache/incubator-devlake/mocks/core/dal"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

type journalTaskContext struct {
	plugin.TaskContext
	policy *models.SyncPolicy
}

func (c journalTaskContext) GetName() string                { return "github" }
func (c journalTaskContext) SyncPolicy() *models.SyncPolicy { return c.policy }

type journalSubContext struct {
	plugin.SubTaskContext
	db     dal.Dal
	policy *models.SyncPolicy
}

func (c journalSubContext) GetName() string { return "collectPullRequests" }
func (c journalSubContext) GetDal() dal.Dal { return c.db }
func (c journalSubContext) TaskContext() plugin.TaskContext {
	return journalTaskContext{policy: c.policy}
}

type failedCollector struct{}

func (failedCollector) Execute() errors.Error { return errors.Default.New("page fetch failed") }

func TestJournalStatefulCollectorCapturesFirstAndEarlierLowerBound(t *testing.T) {
	lower := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	later := lower.Add(24 * time.Hour)
	for _, previous := range []*models.CollectorLatestState{{}, {TimeAfter: &later, LatestSuccessStart: &later}} {
		for _, fail := range []bool{false, true} {
			db := new(mockdal.Dal)
			db.On("First", mock.Anything, mock.Anything).Run(func(a mock.Arguments) { *a.Get(0).(*models.CollectorLatestState) = *previous }).Return(nil).Once()
			if !fail {
				db.On("Update", mock.Anything, mock.Anything).Return(nil).Once()
			}
			var events []models.CollectionObservation
			ctx := journalSubContext{db: db, policy: &models.SyncPolicy{TimeAfter: &lower}}
			err := collectionjournal.Run(ctx, 7, 11, func(ctx plugin.SubTaskContext) errors.Error {
				collector, err := NewStatefulApiCollector(RawDataSubTaskArgs{Ctx: ctx, Table: "github_api_pull_requests", Params: map[string]interface{}{"connectionId": 16, "name": "org/repo"}})
				if err != nil {
					return err
				}
				if fail {
					collector.nestedCollectors = append(collector.nestedCollectors, failedCollector{})
				}
				return collector.Execute()
			}, func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil })
			require.Equal(t, fail, err != nil)
			require.Equal(t, lower, *events[1].CursorSince)
			require.False(t, events[1].ManagerIncremental)
			require.False(t, events[1].FullSync)
			names := []string{}
			for _, e := range events {
				names = append(names, e.Event)
			}
			if fail {
				require.Equal(t, []string{"SUBTASK_STARTED", "HELPER_STARTED", "SUBTASK_FAILED"}, names)
			} else {
				require.Equal(t, []string{"SUBTASK_STARTED", "HELPER_STARTED", "HELPER_SUCCEEDED", "SUBTASK_SUCCEEDED"}, names)
			}
			db.AssertExpectations(t)
		}
	}
}

// Failure to persist processing state cannot yield a helper success observation.
func TestJournalProcessorStatePersistenceFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		db := new(mockdal.Dal)
		db.On("First", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
			*a.Get(0).(*models.SubtaskState) = models.SubtaskState{Plugin: "github", Subtask: "collectPullRequests", Params: "params"}
		}).Return(nil).Once()
		var persistenceError errors.Error
		if fail {
			persistenceError = errors.Default.New("state persistence failed")
		}
		db.On("CreateOrUpdate", mock.Anything, mock.Anything).Return(persistenceError).Once()
		var events []models.CollectionObservation
		err := collectionjournal.Run(journalSubContext{db: db, policy: &models.SyncPolicy{}}, 7, 11, func(ctx plugin.SubTaskContext) errors.Error {
			manager, err := NewSubtaskStateManager(&SubtaskCommonArgs{SubTaskContext: ctx, Table: "github_api_pull_requests", Params: map[string]interface{}{"connectionId": 16}, SubtaskConfig: map[string]string{"mapping": "sensitive"}})
			if err != nil {
				return err
			}
			return manager.Close()
		}, func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil })
		require.Equal(t, fail, err != nil)
		require.Equal(t, "PROCESSOR", events[1].Stage)
		require.Len(t, events[1].ConfigHash, 64)
		if fail {
			require.Len(t, events, 3)
			require.Equal(t, "SUBTASK_FAILED", events[2].Event)
		} else {
			require.Len(t, events, 4)
			require.Equal(t, "HELPER_SUCCEEDED", events[2].Event)
		}
		db.AssertExpectations(t)
	}
}
