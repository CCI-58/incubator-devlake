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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

type resumeDal struct {
	dal.Dal
	records   []models.Subtask
	fail      errors.Error
	updates   []models.Subtask
	failWrite int
}

func (d *resumeDal) All(dst interface{}, clauses ...dal.Clause) errors.Error {
	*dst.(*[]models.Subtask) = append([]models.Subtask(nil), d.records...)
	return d.fail
}
func (d *resumeDal) Create(entity interface{}, clauses ...dal.Clause) errors.Error {
	if d.fail != nil {
		return d.fail
	}
	d.records = append(d.records, *entity.(*models.Subtask))
	return nil
}
func (d *resumeDal) UpdateColumns(entity interface{}, sets []dal.DalSet, clauses ...dal.Clause) errors.Error {
	d.updates = append(d.updates, *entity.(*models.Subtask))
	if len(d.updates) == d.failWrite {
		return errors.Default.New("evidence write failed")
	}
	return nil
}
func TestResumeReusesOriginalEvidence(t *testing.T) {
	now := time.Now()
	db := &resumeDal{records: []models.Subtask{{TaskID: 9, Name: "done", FinishedAt: &now}}}
	wanted := []models.Subtask{{TaskID: 9, Name: "done"}, {TaskID: 9, Name: "remaining"}}
	require.NoError(t, ensureSubtaskRecords(db, 9, wanted))
	require.NoError(t, ensureSubtaskRecords(db, 9, wanted))
	require.Len(t, db.records, 2)
	require.Equal(t, &now, db.records[0].FinishedAt)
	require.Nil(t, db.records[1].FinishedAt)
}
func TestResumeRejectsAmbiguousEvidenceAndReadFailure(t *testing.T) {
	db := &resumeDal{records: []models.Subtask{{Name: "duplicate"}, {Name: "duplicate"}}}
	require.ErrorContains(t, ensureSubtaskRecords(db, 9, nil), "duplicate subtask evidence")
	require.Len(t, db.records, 2)
	db.fail = errors.Default.New("database unavailable")
	require.Same(t, db.fail, ensureSubtaskRecords(db, 9, nil))
}
func TestFailedOrPanickedSubtaskCannotBeSkippedOnResume(t *testing.T) {
	for _, mode := range []string{"success", "failure", "panic"} {
		t.Run(mode, func(t *testing.T) {
			db := &resumeDal{}
			res := journalResources{db: db}
			execute := func() {
				_ = runSubtask(res, journalSubContext{}, 9, 1, func(plugin.SubTaskContext) errors.Error {
					if mode == "panic" {
						panic("interrupted")
					}
					if mode == "failure" {
						return errors.Default.New("collection failed")
					}
					return nil
				})
			}
			if mode == "panic" {
				require.Panics(t, execute)
			} else {
				execute()
			}
			require.Len(t, db.updates, 2)
			require.Nil(t, db.updates[0].FinishedAt)
			require.NotNil(t, db.updates[1].FinishedAt)
			require.Equal(t, mode != "success", db.updates[1].IsFailed)
		})
	}
}

func TestResumeDirectRunDoesNotMutatePersistedEvidence(t *testing.T) {
	db := &resumeDal{}
	require.NoError(t, runSubtask(journalResources{db: db}, journalSubContext{}, 0, 1, func(plugin.SubTaskContext) errors.Error { return nil }))
	require.Empty(t, db.updates)
}

func TestResumeEvidenceWriteFailureCannotSucceed(t *testing.T) {
	for _, at := range []int{1, 2} {
		db := &resumeDal{failWrite: at}
		called := false
		err := runSubtask(journalResources{db: db}, journalSubContext{}, 9, 1, func(plugin.SubTaskContext) errors.Error { called = true; return nil })
		require.ErrorContains(t, err, "evidence write failed")
		require.Equal(t, at == 2, called)
	}
}
