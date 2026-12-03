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

# Collection integrity follow-up

## Observed failures

On 2026-12-02, staging pipeline 8033 / task 24038 spent 2,790 seconds in Collect Job Runs. Seventeen HTTP 502 responses caused 2,040 seconds of fixed 120-second retry waits because GraphqlAsyncClient reused API_TIMEOUT. The upstream cause of the 502 responses is not established; this change does not claim to eliminate upstream failures.

A real GitHub suite with 22 jobs returned totalCount=22 and hasNextPage=true with first=20. The previous default batching collector discarded the remaining page. The same resumed task had 82 subtask rows for 41 names, with 8 unfinished duplicates. This pipeline is not referenced by current CCI configuration; these observations demonstrate collector defects, not the direct cause of the Jira acceptance project's missing metric.

## Behavior after this change

- Request timeout remains an HTTP-client concern. GraphQL retries use exponential backoff (1, 2, 4, 8, 16, then at most 30 seconds), never waiting after the last attempt. API_RETRY continues to count maximum attempts. Cancellation interrupts retry/rate waits and is reported as an error; cancelled scheduled callbacks always balance their wait group.
- Jobs retain BATCHING as the default (10 runs per initial request). Only suites with additional pages incur extra requests; each suite's cursor is followed independently. Explicit PAGINATING remains available. Failed/partial GraphQL responses and non-advancing cursors fail collection. Old or undated jobs do not terminate the remaining input. Job step detail remains subject to the existing first=50 limit; this change addresses the job list, not a new step-history contract.
- Parser errors survive successful persistence of partial raw rows. The collector cannot publish successful completion on that basis. Existing ErrFinishCollect semantics are retained.
- Resuming a task reuses its original subtask rows and creates only missing ones. Only finished, non-failed subtasks are skipped. Failure and panic keep an end timestamp and failure marker; retry resets stale failure state. Existing duplicate rows are rejected without deleting or manufacturing historical evidence. Direct runs without a persisted task do not create task-zero placeholders.

## Validation and rollout

Regression tests cover 22 jobs plus a second suite, old/undated jobs, pagination failure, retry/cancellation, parser-error propagation, repeated resume, duplicate evidence, and failed/panicked subtasks. The CCI image workflow runs these with the race detector in addition to existing source-control, journal and period tests. Full tests/builds run in CI, not duplicated locally.

CCI PR #3830 separately identifies metrics unsupported by period collection rather than presenting them as pending. Before deploying a new DevLake image, add its exact merged runtime version to CCI's supported-version list while retaining existing versions; deploy compatible CCI first, then update the pinned GitOps image. Do not use a wildcard allowlist.

After deployment, use the CCI UI through Playwright to recollect the affected scope and verify the stored jobs and resulting metric. On staging project 20201 (Jira期間収集受入_20261201), verify the 2026-11-16 through 2026-11-20 period produces the expected two-day Jira lead time and unsupported metric 600 is not labelled as waiting. Old truncated/ambiguous runs require a fresh UI collection; this patch does not repair them by mutating database records. Live acceptance is pending deployment.

## Compatibility and deployment checks

- Backoff does not increase API_RETRY: the default three attempts have two waits (1 and 2 seconds), so a longer upstream outage can still fail the task. Do not silently increase the collection retry budget. For staging acceptance, compare HTTP 502/504 counts, attempts, task failures, rate-limit remaining/reset, and collection duration for the same scopes before/after deployment. Sustained upstream failures remain an investigation item rather than proof of successful collection.
- Keep the existing batching configuration during initial rollout; do not switch every connection to single-run pagination. Incremental collection still selects runs by github_updated_at, but must traverse all pages within selected runs because check runs are not ordered by completion time.
- Recollect affected failed/interrupted pre-upgrade tasks through the UI instead of resuming them when their subtask success evidence is ambiguous, including finished rows whose failure flag was not reliably persisted. The old runner normally set is_failed in its outer error handler, but panic/interruption/write failures can leave ambiguous rows; the patch cannot retroactively certify them.
- Subtask status-write failure now fails the task for all persisted pipelines, regardless of observation flags. This intentionally includes a transient database failure after collection: successful data retrieval alone cannot certify durable execution evidence. Follow normal UI retry/recollection after DB recovery; no database edits are required.
