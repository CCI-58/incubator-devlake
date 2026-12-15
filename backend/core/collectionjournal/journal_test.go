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

package collectionjournal

import (
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

type taskContext struct {
	plugin.TaskContext
	policy *models.SyncPolicy
}

func (c taskContext) GetName() string                { return "github" }
func (c taskContext) SyncPolicy() *models.SyncPolicy { return c.policy }

type subContext struct {
	plugin.SubTaskContext
	task taskContext
}

func (c subContext) GetName() string                 { return "collect PRs" }
func (c subContext) TaskContext() plugin.TaskContext { return c.task }

func TestJournalRecordsCursorInsteadOfTrustingFullSyncFlag(t *testing.T) {
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	until := from.Add(24 * time.Hour)
	ctx := subContext{task: taskContext{policy: &models.SyncPolicy{TimeAfter: &from}}}
	var events []models.CollectionObservation
	write := func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil }
	err := Run(ctx, 7, 11, func(ctx plugin.SubTaskContext) errors.Error {
		done, err := Start(ctx, "COLLECTOR", "_raw_github", "private-params", "private-config", false, &from, &until)
		require.Nil(t, err)
		// The first/invalidation-driven collection may replace raw rows despite full_sync=0.
		require.False(t, events[1].FullSync)
		require.False(t, events[1].ManagerIncremental)
		return done()
	}, write)
	require.Nil(t, err)
	require.Len(t, events, 4)
	require.Equal(t, []string{"SUBTASK_STARTED", "HELPER_STARTED", "HELPER_SUCCEEDED", "SUBTASK_SUCCEEDED"}, eventNames(events))
	require.Equal(t, events[1].HelperID, events[2].HelperID)
	require.Equal(t, events[0].AttemptID, events[3].AttemptID)
	require.Equal(t, from, *events[1].CursorSince)
	require.NotEqual(t, "private-params", events[1].ParamsHash)
	require.Len(t, events[1].ParamsHash, 64)
	require.NotEqual(t, "private-config", events[1].ConfigHash)
	old := *events[1].CursorSince
	from = from.Add(time.Hour)
	require.Equal(t, old, *events[1].CursorSince)
	ids := map[string]bool{}
	for _, e := range events {
		require.False(t, ids[e.ID])
		ids[e.ID] = true
	}
}

func TestJournalPreservesHelperSuccessButNotSubtaskSuccessAfterFailure(t *testing.T) {
	var events []models.CollectionObservation
	ctx := subContext{}
	err := Run(ctx, 7, 11, func(ctx plugin.SubTaskContext) errors.Error {
		done, err := Start(ctx, "PROCESSOR", "_raw_jira", "params", "mapping", true, nil, nil)
		require.Nil(t, err)
		require.Nil(t, done())
		return errors.Default.New("conversion failed after an earlier helper succeeded")
	}, func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil })
	require.NotNil(t, err)
	require.Equal(t, []string{"SUBTASK_STARTED", "HELPER_STARTED", "HELPER_SUCCEEDED", "SUBTASK_FAILED"}, eventNames(events))
}

func TestJournalWriteFailureDoesNotRunUnobservedMutation(t *testing.T) {
	for _, failEvent := range []string{"SUBTASK_STARTED", "HELPER_STARTED", "SUBTASK_SUCCEEDED"} {
		t.Run(failEvent, func(t *testing.T) {
			entered, mutated := false, false
			err := Run(subContext{}, 7, 11, func(ctx plugin.SubTaskContext) errors.Error {
				entered = true
				done, err := Start(ctx, "COLLECTOR", "_raw_test", "params", "", false, nil, nil)
				if err != nil {
					return err
				}
				mutated = true
				return done()
			}, func(r *models.CollectionObservation) errors.Error {
				if r.Event == failEvent {
					return errors.Default.New("journal unavailable")
				}
				return nil
			})
			require.NotNil(t, err)
			require.Equal(t, failEvent != "SUBTASK_STARTED", entered)
			require.Equal(t, failEvent == "SUBTASK_SUCCEEDED", mutated)
		})
	}
}

func TestJournalCrashAndRetryHaveSeparateIdentities(t *testing.T) {
	var events []models.CollectionObservation
	write := func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil }
	require.Panics(t, func() {
		_ = Run(subContext{}, 7, 11, func(plugin.SubTaskContext) errors.Error { panic("crash") }, write)
	})
	require.Nil(t, Run(subContext{}, 7, 11, func(plugin.SubTaskContext) errors.Error { return nil }, write))
	require.Equal(t, []string{"SUBTASK_STARTED", "SUBTASK_STARTED", "SUBTASK_SUCCEEDED"}, eventNames(events))
	require.NotEqual(t, events[0].AttemptID, events[1].AttemptID)
}

func TestJournalUnwrappedLegacyHelperIsNoOp(t *testing.T) {
	done, err := Start(nil, "COLLECTOR", "table", "params", "config", false, nil, nil)
	require.Nil(t, err)
	require.Nil(t, done())
}
func eventNames(events []models.CollectionObservation) []string {
	names := make([]string, len(events))
	for i, e := range events {
		names[i] = e.Event
	}
	return names
}

func TestJournalExecutionComesFromRunnerAndReturnsCopiedPeriod(t *testing.T) {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	original := from
	ctx := subContext{task: taskContext{policy: &models.SyncPolicy{TriggerSyncPolicy: models.TriggerSyncPolicy{FullSync: true}, TimeAfter: &from}}}
	_, ok := CurrentExecution(ctx)
	require.False(t, ok, "unobserved direct task has no durable identity")
	err := Run(ctx, 7, 11, func(observed plugin.SubTaskContext) errors.Error {
		identity, ok := CurrentExecution(observed)
		require.True(t, ok)
		require.EqualValues(t, 7, identity.Pipeline)
		require.EqualValues(t, 11, identity.Task)
		require.NotEmpty(t, identity.Attempt)
		require.Equal(t, "github", identity.Plugin)
		require.Equal(t, "collect PRs", identity.Subtask)
		require.True(t, identity.FullSync)
		require.Equal(t, original, *identity.RequestedSince)
		*identity.RequestedSince = original.Add(time.Hour)
		next, ok := CurrentExecution(observed)
		require.True(t, ok)
		require.Equal(t, original, *next.RequestedSince, "caller cannot mutate runner observation")
		return nil
	}, func(*models.CollectionObservation) errors.Error { return nil })
	require.Nil(t, err)
}

func TestJournalKnownSourceGapRemainsFailureAndRequiresBothEvents(t *testing.T) {
	for _, failedWrite := range []string{"", "SUBTASK_FAILED", "SUBTASK_SOURCE_INCOMPLETE"} {
		t.Run(failedWrite, func(t *testing.T) {
			original := errors.SourceIncomplete.New("known source gap")
			var events []models.CollectionObservation
			err := Run(subContext{}, 7, 11, func(plugin.SubTaskContext) errors.Error { return original }, func(r *models.CollectionObservation) errors.Error {
				if r.Event == failedWrite {
					return errors.Default.New("journal unavailable")
				}
				events = append(events, *r)
				return nil
			})
			require.Same(t, original, err)
			require.NotContains(t, eventNames(events), "SUBTASK_SUCCEEDED")
			if failedWrite == "" {
				require.Equal(t, []string{"SUBTASK_STARTED", "SUBTASK_FAILED", "SUBTASK_SOURCE_INCOMPLETE"}, eventNames(events))
				require.Equal(t, events[1].AttemptID, events[2].AttemptID)
			} else {
				require.NotContains(t, eventNames(events), "SUBTASK_SOURCE_INCOMPLETE")
			}
		})
	}
	// Identical text on an ordinary failure must never acquire the typed marker.
	var events []models.CollectionObservation
	err := Run(subContext{}, 7, 11, func(plugin.SubTaskContext) errors.Error { return errors.Default.New("known source gap") }, func(r *models.CollectionObservation) errors.Error { events = append(events, *r); return nil })
	require.NotNil(t, err)
	require.Equal(t, []string{"SUBTASK_STARTED", "SUBTASK_FAILED"}, eventNames(events))
}
