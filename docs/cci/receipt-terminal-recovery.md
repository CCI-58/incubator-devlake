<!--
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
-->
# Receipt failure termination

Implements specification A of CCI-58/cci#3885. Capability `failureTermination: 1`
is additive to protocol/receipts 1; CCI must explicitly check this capability.
The new `cancel_requested` column defaults to false and is additive to the
existing receipt table. Old images do not supply the new guarantee.

One backend writer per database is required (existing database lock and Recreate
deployment). Startup resume runs before receipt APIs become ready. Terminal
pipelines are not resumed; receipt pipeline/task reruns require a new request.

Lock order: receipt admission mutex (when resolving), collection dequeue mutex,
then database transaction or running-task mutex. Never wait for worker completion
while holding a database transaction or dequeue mutex. A pipeline registration
spans every stage, task join, progress drain and final pipeline write. Task cancel
signals cancellation without removing that registration. Duplicate task start
must not remove the original registration. Persisted cancellation prevents later
stages from starting, including after dequeue or restart.

Resolve closes only untouched rows of a failed/cancelled/partial receipt pipeline
with no pipeline writer. Task count/positions/status and subtask evidence must be
consistent. Unexplained started-but-unfinished work is not repaired automatically. Completed
history and the original errors stay unchanged. The normalization transaction
rolls back on errors; the receipt remains unconfirmed. Success checks remain strict.

CI adds pure inconsistent-evidence tests, cancel registration tests and isolated
MySQL persistence/immutable repeat resolve and injected-write rollback tests. Existing built-image cancellation,
restart and rerun smoke tests also check the new capability. Real test-environment
acceptance with CCI and the full concurrency/failure matrix remains a release gate;
this PR alone does not restore CCI queues or authorize rollout.

Writer join trace: `core/runner/run_task.go` defers each closeable plugin's Close
before persisting the task terminal status. GitHub REST, GitHub GraphQL and Jira
Close release their API schedulers; WorkerScheduler.Release waits for all queued
workers, and GraphqlAsyncClient.Release waits for its workers. BatchSave does
synchronous database writes and has no background flush goroutine. Thus even an
ApiCollector input-read error bypassing its final WaitAsync still reaches plugin
Close before the task/pipeline writer registration is removed. Progress updates
are drained separately in the service task runner before that removal.

## Review follow-up: cancellation across restart

Before startup status conversion and before workers/API readiness, the exclusive
backend closes interrupted RUNNING/RESUME tasks only for persisted cancelled
receipts. Unfinished subtasks become failed with finished_at; began_at, record
counts and pre-existing error messages are preserved. The pipeline is cancelled
with finished_at, including when RESUME_PIPELINES=false. If cancellation arrives
after startup while waiting for RESUME, the task-start fence closes unregistered
RESUME tasks across the pipeline before rejecting execution. Registered workers
are never closed by this path; their own runner must drain and finish. Other
started-but-unfinished evidence remains unconfirmed. MySQL tests cover both
cancellation timings and preservation of partial-work evidence.

A failed receipt read after worker completion now logs the pipeline ID and the
missing terminal-persistence confirmation. It does not fabricate a successful
terminal status during a database outage.

2026-12-08 16:34 JST pre-deployment read-only check (test / iod-cci): pipeline4946
is TASK_FAILED with finished_at and total_tasks=7. Four started tasks are terminal
with finished_at; the other three are untouched TASK_CREATED. All 19 unfinished
subtasks have began_at NULL, is_failed=0, message='', spent_seconds=0 and
finished_records=0. Task row/column positions have no duplicates. These observed
rows satisfy normalization prerequisites; this is not a resolve/deployment test.
Repeat the read immediately before deployment and record any changes.
