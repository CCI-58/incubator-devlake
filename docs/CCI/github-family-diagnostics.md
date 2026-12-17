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

# GitHub family fallback diagnostics

This is the first implementation slice of [CCI #4072](https://github.com/CCI-58/cci/pull/4072), plan A. It does not enable recovery requests, change the queue order, relax metric publication, or complete the plan.

`_tool_github_family_diagnostics` stores the latest fallback/pending outcome per task and run. Task, request, instance, scope, attempt and generation identify the observation. Old tasks with no diagnostic rows are **unknown**, not successful. Rows are fenced by the existing receipt, running task, credential and scope-generation checks. They are operational diagnostics, not immutable collection/period proof. The existing version-1 frozen family observation remains unchanged.

`trigger` describes why the family needed another check:

- `PARENT_UPDATED`: the GraphQL parent advanced beyond the listed parent.
- `GRAPHQL_TARGET_UNAVAILABLE`: a typed GraphQL target error; not a deletion proof.
- `NOT_LISTED`: a known run is absent from the fixed listing.
- `IDENTITY_UNKNOWN`: the stored run does not yet have a valid attempt/suite identity.
- `SUITE_PENDING`: a listed, unfinished run has no suite yet.

`outcome` describes the most recent decision:

- `COMPLETE` / `SOURCE_UNAVAILABLE`: the existing exact-family resolver's result.
- `REQUEST_BUDGET`: this durable request has used 100 reservations.
- `QUOTA_UNCONFIRMED`: no positive upstream REST allowance was confirmed.
- `CONNECTION_BUDGET` / `SCOPE_BUDGET`: the shared window or repository allocation is exhausted/unavailable.
- `QUEUE_WAIT`: this target is not the eligible FIFO head.
- `BACKOFF`: the existing unavailable/identity retry schedule prevents this probe.
- `IDENTITY_PENDING`: identity lookup did not produce a valid full identity (HTTP 403/404 or missing suite). This is not a certified unavailable family.
- `SUITE_PENDING`: no Jobs query can be issued yet.
- `REST_ERROR`: an unexpected HTTP/transport/response error. Collection still fails.

The HTTP field records a non-success response in the resolver, even when a later visibility check returns 200. A deferred probe without HTTP has status 0; it must not inherit the previous attempt's error. Identity lookup may record 200 with `IDENTITY_PENDING` when a valid suite is not available. No body, URL, token or arbitrary exception text is stored.

`observed_at` is the local diagnostic decision time, not an assertion that HTTP succeeded at that time. `next_probe` copies the target's eligibility time; request and connection budgets can still prevent execution. A completed family clears HTTP and schedule information. Healthy families without fallback history do not create rows. Publication clears existing deferred diagnostics in its transaction so a crash after publication does not leave that earlier deferral in place.

## Inspection

Use read-only access and constrain queries by task. Counts below describe fallback decisions only; they are not the total selected/unconfirmed count. For completeness use the existing frozen family observation and current-task snapshot identity. A crash before diagnostic persistence can leave a row absent or older; never infer success from it.

```sql
SELECT `trigger`, outcome, http_status, COUNT(*) AS runs
FROM _tool_github_family_diagnostics
WHERE task = :task_id
GROUP BY `trigger`, outcome, http_status;
```

Migration `20261218000000` adds a separate table and performs no backfill or history deletion. Old binaries ignore it. A rollback retains the table and returns to the previous writer behavior. CCI's deployed DevLake version allowlists must be updated for the eventual merged image before rollout, as with CCI #4051. This PR alone is not a deployment request.

CI exercises the existing MySQL publication/restart fixtures, request/window/repository budget limits, GraphQL parent-update phases, and stale/cancelled diagnostic writers. No production DB mutation or extra collection is required to verify this change.

Remaining plan A work: frozen diagnostic aggregates/usage, restart-safe finalization and metric-dependent fair scheduling. Plans B/C/D remain unimplemented; this slice must not be reported as recovery or metric-update completion.
