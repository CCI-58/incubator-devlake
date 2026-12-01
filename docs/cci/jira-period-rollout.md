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

# Jira period capability: rollout gates

`CCI_JIRA_PERIOD_ENABLED` remains false. This draft is not approved for enabling the capability.

When enabled, all Jira tasks using the same connection serialize within the backend process, including normal collections and DirectRun. Different connections remain concurrent. Waiting tasks occupy their pipeline execution slot. The runner logs `Jira connection gate task=<id> wait=<duration>` on acquisition or cancellation; this is lock waiting, not collection duration. Disabling the capability preserves legacy scheduling.

Before enabling:

- Use a single writer process per DevLake database. Do not assume the process-local gate protects another backend or DirectRun process.
- Measure queue, connection-gate wait, and collection durations with the actual shared connection / multi-board workload. Verify the CCI six-hour recovery deadline is not exceeded; do not count the gate log alone as acceptance.
- Accept the normal FULL → period → issue removed from board → normal FULL sequence, including other projects sharing that connection. Period issue extraction/conversion now runs the normal transformation functions without persisting tool/domain issue rows. Only request-local raw input and the immutable final snapshot are stored. The HTTP regression exercises FULL → period → removal → FULL and checks that the other board and prior snapshot survive. Require both database CI runs to pass before accepting this change.
- Pass PostgreSQL and MySQL migration CI using the registered migration, including with capability disabled.
- Complete CCI request-to-publication/UI integration, audited-version promotion, restart and failure acceptance.

No shared-table cleanup or configuration mutation is part of these operational instructions.

The bounded request requires a manual Jira-only Blueprint (`isManual=true`), so native cron cannot collect outside the saved period. The CCI source-application step sets this field before restoring the Blueprint enable state. Immutable payloads are limited to 8 MiB; the escaped receipt fits the CCI dedicated 32 MiB response budget and 35 MB durable receipt limit. Exceeding the limit fails without issuing coverage.

## Retention and capacity

Each period request retains request-scoped `_raw_jira_api_issues` rows. The status, issue-type, issue-field and board subtasks still update shared metadata; they must not be deleted as request-local data. The 32 MiB input and 8 MiB snapshot limits bound one request, not total database growth. No automatic retention job is provided by this change.

Before enabling sustained collection, approve a retention duration and capacity budget using the actual request volume, monitor raw/snapshot storage, and deliver a tested request-scoped cleanup job. Raw input may be removed only after a request is terminal and its immutable snapshot/receipt has been validated, with no running or recoverable task depending on it. Never truncate shared raw tables. Retain request tombstones and immutable snapshots while referenced by CCI coverage or published results; deleting them requires coordinated evidence retirement, not the raw-data retention rule. Until that cleanup and retention acceptance exists, keep the capability disabled outside bounded acceptance runs and stop new requests before the capacity budget is reached.
