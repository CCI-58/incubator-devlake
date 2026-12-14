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

// Package collectionjournal records immutable execution observations. It does not
// assert API pagination completeness, domain-event coverage, or snapshot consistency.
package collectionjournal

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/google/uuid"
)

type Writer func(*models.CollectionObservation) errors.Error

type observedContext struct {
	plugin.SubTaskContext
	journal *Journal
}

func (c *observedContext) CollectionJournal() *Journal { return c.journal }

// Journal belongs to one actual subtask invocation, including a distinct resume/rerun attempt.
type Journal struct {
	base  models.CollectionObservation
	write Writer
}

// Run wraps the entry point, so a helper success followed by an entry-point error
// cannot be mistaken for a successful subtask. A panic/crash leaves no success event.
func Run(ctx plugin.SubTaskContext, pipeline, task uint64, entry plugin.SubTaskEntryPoint, write Writer) errors.Error {
	if pipeline == 0 || task == 0 || write == nil {
		return errors.Default.New("invalid collection journal identity")
	}
	j := &Journal{base: models.CollectionObservation{
		FormatVersion: 1, AttemptID: uuid.NewString(), PipelineID: pipeline, TaskID: task,
		Plugin: ctx.TaskContext().GetName(), Subtask: ctx.GetName(),
	}, write: write}
	if policy := ctx.TaskContext().SyncPolicy(); policy != nil {
		j.base.FullSync = policy.FullSync
		j.base.RequestedSince = copyTime(policy.TimeAfter)
	}
	if err := j.emit(j.base, "SUBTASK_STARTED"); err != nil {
		return err
	}
	err := entry(&observedContext{SubTaskContext: ctx, journal: j})
	event := "SUBTASK_SUCCEEDED"
	if err != nil {
		event = "SUBTASK_FAILED"
	}
	recorded := j.emit(j.base, event)
	// Keep the ordinary failure event for existing consumers. An additional
	// typed observation lets a new consumer distinguish known source gaps from
	// unknown failures without parsing error text. Missing either write can
	// never certify this outcome, and no writer-termination claim is made here.
	if err != nil && recorded == nil && err.As(errors.SourceIncomplete) != nil {
		recorded = j.emit(j.base, "SUBTASK_SOURCE_INCOMPLETE")
	}
	if err != nil {
		return err
	}
	return recorded
}

// Execution is runner-issued identity, not collection-completeness evidence.
// Plugins use it to bind writes to the actual persisted task; IDs supplied in
// public task options are never accepted as an execution identity.
type Execution struct {
	Pipeline       uint64
	Task           uint64
	Attempt        string
	Plugin         string
	Subtask        string
	FullSync       bool
	RequestedSince *time.Time
}

func CurrentExecution(ctx interface{}) (Execution, bool) {
	observed, ok := ctx.(interface{ CollectionJournal() *Journal })
	if !ok || observed.CollectionJournal() == nil {
		return Execution{}, false
	}
	record := observed.CollectionJournal().base
	if record.PipelineID == 0 || record.TaskID == 0 || record.AttemptID == "" {
		return Execution{}, false
	}
	return Execution{Pipeline: record.PipelineID, Task: record.TaskID, Attempt: record.AttemptID, Plugin: record.Plugin, Subtask: record.Subtask, FullSync: record.FullSync, RequestedSince: copyTime(record.RequestedSince)}, true
}

// Start captures the helper's effective cursor before it mutates raw/tool/domain data.
// Params and conversion configuration are hashed; payloads and credentials are never persisted.
// PROCESSOR cursors are raw processing timestamps, not source business-event dates.
func Start(ctx interface{}, stage, table, params, config string, incremental bool, since, until *time.Time) (func() errors.Error, errors.Error) {
	observed, ok := ctx.(interface{ CollectionJournal() *Journal })
	if !ok {
		return func() errors.Error { return nil }, nil
	}
	j := observed.CollectionJournal()
	record := j.base
	record.HelperID = uuid.NewString()
	record.Stage, record.RawTable = stage, table
	record.ParamsHash, record.ConfigHash = hash(params), hash(config)
	record.ManagerIncremental = incremental
	record.CursorSince, record.CursorUntil = copyTime(since), copyTime(until)
	if err := j.emit(record, "HELPER_STARTED"); err != nil {
		return nil, err
	}
	return func() errors.Error { return j.emit(record, "HELPER_SUCCEEDED") }, nil
}

func (j *Journal) emit(record models.CollectionObservation, event string) errors.Error {
	record.ID, record.Event, record.RecordedAt = uuid.NewString(), event, time.Now().UTC()
	return j.write(&record)
}
func hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := value.UTC()
	return &copied
}
