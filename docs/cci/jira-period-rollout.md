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
