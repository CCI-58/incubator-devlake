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

# Collection execution observations

Implementation foundation for [CCI #3746](https://github.com/CCI-58/cci/pull/3746).

`CCI_COLLECTION_OBSERVATIONS_ENABLED=true` wraps each actually invoked plugin subtask and appends events to `_devlake_cci_collection_observations`. The flag uses the standard configuration reader (process environment or `.env`). Only tasks with persisted nonzero pipeline/task IDs are observed; `DirectRun` and plugin test helpers keep their original behavior. Default is off; existing collection flags, cursor updates, receipts and APIs remain unchanged. This change does not advertise a period-coverage capability and cannot make CCI metrics READY.

## Records

Format version 1 stores a random subtask attempt ID, separate helper IDs, pipeline/task/plugin/subtask identity, requested lower bound, the state manager's effective cursor and incremental decision, and lifecycle events. Resume skips produce no new successful attempt; an actually rerun subtask gets a new identity. The pipeline FULL flag is recorded separately from the helper incremental decision.

- `SUBTASK_STARTED` is persisted before entering plugin code.
- `HELPER_STARTED` is persisted before stateful collector initialization can delete raw data, or before extraction/conversion execution.
- `HELPER_SUCCEEDED` follows successful execution and cursor-state persistence.
- `SUBTASK_SUCCEEDED` follows the entire entry point, not just an earlier helper. An error produces `SUBTASK_FAILED`; a crash/panic cannot produce success. Failed event persistence propagates an error rather than claiming successful execution.

Writes use INSERT, never UPSERT. A failure after data or cursor mutation may leave only a start event; absence of terminal evidence is unknown, never success. No source payload, scope params, conversion config, error text or credentials are saved. Params/config hashes identify the exact serialization observed; they are not yet a canonical cross-plugin semantic identity.

`CursorUntil` is the state manager's start-time watermark, **not** a user-specified upper bound or proof of complete API acquisition. Processor cursors are processing timestamps, not business event dates. Some nested GraphQL collectors override incremental mode: the stored flag is the manager's decision, not a guarantee about every nested fetch. Non-stateful helpers have only entry-point lifecycle observations. Subtask success is not proof that all required collectors or dependent entities ran.

## Migration, rollout and limits

New migration `20261130000001` creates an independent table using a frozen schema definition; existing migration files and state tables are unchanged. The MySQL CI exercises that migration twice and verifies append-only attempts survive. Full image smoke also runs framework migrations and existing source-control checks. Deploying the image does not enable observations.

Do not enable this in a shared environment as a completed coverage feature. First define instance identity, source version, scope generations, semantic identity and plugin completion contracts, then link successful collection/extraction/conversion chains. Missing or concurrent generations must not be certified. Finite-period commands, cleanup coordination, immutable input snapshots, CCI evidence adoption and UI/publication provenance remain follow-up work.

Recording is fail-closed: failure to persist `HELPER_SUCCEEDED` or `SUBTASK_SUCCEEDED` can make the pipeline `TASK_FAILED` after data and cursor state have already advanced. Such failures can consume the CCI retry budget. Account for this availability cost, as well as database write capacity, before enabling the flag.

There is deliberately no automatic deletion in this foundation: deletion could invalidate future evidence references. Recording adds roughly two events per subtask plus two per stateful helper. Before enabling in any environment, establish capacity/retention ownership, measure event growth in the isolated acceptance database, and specify export/reference-aware retention. Do not enable across demo/staging by default. Disabling the flag stops new records, retains previous rows and does not alter running receipts or existing collected data; mixed enabled/disabled runs are unproven.

## Validation

`CCI DevLake image` runs the `TestJournal*` regression tests in journal, helper and runner packages with `-race` (existing package-wide unit tests remain in the separate unit-test workflow), plus the isolated MySQL migration/restart test. Regression fixtures cover full_sync=0 on first collection / earlier lower bound, fetch failure, helper success followed by entry-point failure, journal write failure, crash/retry identity and the disabled legacy context. Local builds/tests are delegated to CI.
