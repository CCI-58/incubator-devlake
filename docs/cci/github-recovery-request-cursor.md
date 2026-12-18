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

# GitHub recovery request cursor and downstream execution

The bounded recovery collector uses the root request and at most three child
requests, each with 100 HTTP reservations. After the root was exhausted,
`ReserveRecoveryProbe` restarted at ordinal zero on every HTTP call. Encountering
that already-exhausted root cleared the ongoing family's turn again, even when
its previous HTTP call had already used a child request. With another eligible
family in the queue, multi-call verification repeatedly yielded after its first
call and consumed child reservations without completing.

On 2026-12-18, test pipeline5040 reached 18,998 confirmed families and 24 source
unavailable families. The usage then increased from 100 to 250 while those counts
remained unchanged; the pending diagnostics returned to QUEUE_WAIT. The code path
above explains the observed loss of progress after the first request boundary.
This is distinct from intermittent GraphQL response/502 retries during the
initial collection.

A fetch-local `RecoveryProbeCursor` now retains the current ordinal and the
family's started flag between HTTP calls. Only exhausting that current request
clears the turn before moving to the next child. New fetches and process restarts
start with an empty cursor and rejoin the durable queue. Cursor state does not
create quota: each reservation still validates ownership/cancellation and reads
the persisted request usage, shared hourly allowance, and 24-hour deadline.
No database migration or protocol version change is required.

The MySQL regression adds a competing family before the 100th call, verifies
that crossing the boundary yields to that family, then verifies that its second
child-request HTTP call retains the turn. A new fetch must yield again. Existing
400-call, hourly-window, restart, cancellation and expiry tests remain enabled.
CI runs these in the CCI DevLake image workflow; no local test suite substitutes
for that result.

This fixes bounded recovery progress, not the separate metric publication
constraint. The same real workset includes 1,572 unlisted histories; a 400-HTTP
series cannot verify all of them. Unconfirmed dependencies still prevent DORA
publication where independence cannot be proven. History is not deleted or
counted as zero, and collection failure is not rewritten as success.

After merge, use the exact CI-built main commit/image together with CCI's
supported-version pin and the GitOps image pin. Finish or safely terminate the
existing writer before deployment; do not reset its persisted quotas to retry.

## Downstream runner identity

The same pipeline finished at 13:30:17 UTC with 1,625 unconfirmed families. The
first DORA task failed separately with `metric recovery requires runner identity
and full collection`, despite `full_sync=1` and `skip_collectors=0`. Its journal
had no entries, while the GitHub task had 63. The global diagnostic observation
flag was not enabled in the deployment.

The runner already attaches its journal unconditionally for explicit GitHub
snapshot and Jira period modes. It now does the same for DORA/refdiff with exact
numeric `cciMetricRecoveryVersion=1`. Legacy and unknown modes keep the original
flag behavior. Missing persisted runner IDs are still refused. The isolated
metric output guard still requires actual full collection and an active receipt;
it never trusts identity supplied in public options.

Runner tests pass the actual wrapped subtask context to `metricrecovery.Pipeline`
with the global flag disabled. Both DORA and refdiff obtain the real generation;
incremental collection, inactive receipt, missing runner identity, unsupported
version and unrelated plugins remain rejected. This failure had also prevented
CCI from classifying the pipeline as a GitHub-only incompleteness failure, so
Jira/Sonar values were retained with EVIDENCE_ERROR rather than updated. Fixing
the runner identity is necessary before repeating that non-regression check.
