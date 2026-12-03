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

- GraphQL preserves the existing retry count and fixed interval: API_RETRY counts maximum attempts; API_TIMEOUT also retains its historical retry-interval meaning (30 seconds when unset). Current environments keep three attempts with two 120-second waits. Only the useless wait after the last failed attempt is removed. API_TIMEOUT now additionally bounds each actual HTTP query, including initial/periodic rate queries (120-second request default when unset). Cancellation interrupts retry/rate waits and is reported as an error; cancelled scheduled callbacks always balance their wait group.
- Jobs retain BATCHING as the default (10 runs per initial request). Only suites with additional pages incur extra requests; each suite's cursor is followed independently. Explicit PAGINATING remains available. Failed/partial GraphQL responses and non-advancing cursors fail collection. Old or undated jobs do not terminate the remaining input. Job step detail remains subject to the existing first=50 limit; this change addresses the job list, not a new step-history contract.
- Parser errors survive successful persistence of partial raw rows. The collector cannot publish successful completion on that basis. Existing ErrFinishCollect semantics are retained.
- Resuming a task reuses its original subtask rows and creates only missing ones. Only finished, non-failed subtasks are skipped. Failure and panic keep an end timestamp and failure marker; retry resets stale failure state. Existing duplicate rows are rejected without deleting or manufacturing historical evidence. Direct runs without a persisted task do not create task-zero placeholders.

## Validation and rollout

Regression tests cover 22 jobs plus a second suite, old/undated jobs, pagination failure, retry/cancellation, parser-error propagation, repeated resume, duplicate evidence, and failed/panicked subtasks. The CCI image workflow runs these with the race detector in addition to existing source-control, journal and period tests. Full tests/builds run in CI, not duplicated locally.

CCI PR #3830 separately identifies metrics unsupported by period collection rather than presenting them as pending. Before deploying a new DevLake image, add its exact merged runtime version to CCI's supported-version list while retaining existing versions; deploy compatible CCI first, then update the pinned GitOps image. Do not use a wildcard allowlist.

After deployment, use the CCI UI through Playwright to recollect the affected scope and verify the stored jobs and resulting metric. On staging project 20201 (Jira期間収集受入_20261201), verify the 2026-11-16 through 2026-11-20 period produces the expected two-day Jira lead time and unsupported metric 600 is not labelled as waiting. Old truncated/ambiguous runs require a fresh UI collection; this patch does not repair them by mutating database records. Live acceptance is pending deployment.

## Compatibility and deployment checks

- Before deployment, check the effective `.env` and Helm values (including environment overrides): when explicitly set, `API_TIMEOUT` must be a positive duration and `API_RETRY` a positive integer. Zero/negative values now reject client creation; in particular, the old `API_TIMEOUT=0s` no-wait setting is no longer accepted. The checked-in `env.example` and GitOps values for develop, staging, demo-a, demo-b, release-beta and the base template currently specify `120s` / `3`; verify the deployed overrides separately.

- Do not shorten the existing recovery window or increase API_RETRY implicitly. The earlier 1/2-second backoff proposal is withdrawn: a 90/180-second upstream outage could previously recover at the second/third attempt but fail within three seconds under that proposal. CCI does not guarantee automatic replay of ordinary failed collections. For staging acceptance, compare HTTP 502/504 counts, attempts, task failures, rate-limit remaining/reset, and collection duration for the same scopes before/after deployment. Sustained upstream failures remain an investigation item rather than proof of successful collection.
- Keep the existing batching configuration during initial rollout; do not switch every connection to single-run pagination. Incremental collection still selects runs by github_updated_at, but must traverse all pages within selected runs because check runs are not ordered by completion time.
- Recollect affected failed/interrupted pre-upgrade tasks through the UI instead of resuming them when their subtask success evidence is ambiguous, including finished rows whose failure flag was not reliably persisted. The old runner normally set is_failed in its outer error handler, but panic/interruption/write failures can leave ambiguous rows; the patch cannot retroactively certify them.
- Subtask status-write failure now fails the task for all persisted pipelines, regardless of observation flags. This intentionally includes a transient database failure after collection: successful data retrieval alone cannot certify durable execution evidence. Follow normal UI retry/recollection after DB recovery; no database edits are required.

## Retry and failure reasoning before deployment

CCI `DevLakePipelineWatcherService.handleJobFailed` closes ordinary failed collections. Its stale-pipeline cancellation/recovery path is conditional, not a general transport retry. `NativeCollectionRecovery.recover` reconciles an existing receipt and may cancel an overdue run; it does not guarantee replay of a failed HTTP request. The DevLake retry policy must therefore stand on its own.

| Condition | Decision and regression boundary |
| --- | --- |
| HTTP 502/504 or other transport errors | Keep the previous maximum attempt count and fixed interval. A deterministic HTTP test simulates recovery at 90 and 180 seconds and failure after the existing 240-second window for immediate responses. No extra attempt or final sleep. |
| Request hangs or body never finishes | Apply API_TIMEOUT to each request and propagate parent cancellation. Previously the GraphQL OAuth HTTP client had no request timeout: a response taking more than the configured limit could eventually succeed; it will now time out and consume an attempt. This is an intentional bound, not a claim of identical behavior for arbitrarily slow requests. Three 120-second attempts plus two 120-second waits bound one query at approximately 600 seconds, excluding queue/rate waits. |
| Authentication/permission error or HTTP rate-limit response | Preserve bounded transport retries; do not invent unlimited retries or increase request count. The current GraphQL dependency discards response headers, so this patch does not claim Retry-After-aware retries. GraphQL response errors remain errors and cannot certify partial collection as complete. |
| Primary quota exhausted | Preserve the existing remaining/reset polling and batch size. Cancellation wakes waiting requests; rate-query failures become collection errors instead of panic or indefinite wait. Each rate query now receives the bounded child context, including at the GitHub plugin call site. |
| More than 20 jobs in a suite | Preserve ten-run batching; fetch only the missing pages. Cursor checks prevent looping and errors prevent success with truncated data. Complete data requires these extra requests; the previous low count reflected missing jobs. |
| Parser failure after raw persistence | Preserve the error. Partial rows are not completion evidence; do not run conversion as if collection succeeded. |
| Shared runner used by Jira/other plugins | Normal persisted successful subtasks still skip on resume. Failed/panicked subtasks rerun; duplicate evidence or DB status-write failure fails explicitly. Direct task-zero execution remains supported. This intentionally changes ambiguous historical resumes, which need fresh UI collection. |

The retry-wait injection in tests advances simulated time only; production uses a context-cancellable timer. Tests also cover configuration validation before network access, actual HTTP response-body timeout/release, initial and later rate-query deadlines, cancellation during quota/retry waits, and no final sleep. CI runs them with the race detector.

This conservative policy does **not** promise to remove the observed 2,040 seconds of retry waits: upstream 502 diagnosis remains open. Shortening those waits without an agreed recovery budget would trade collection reliability for apparent speed. No new configuration knob or automatic cross-layer retry is introduced in this change.
