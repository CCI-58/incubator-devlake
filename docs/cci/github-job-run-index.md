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

# GitHub Jobs の Run 単位更新のインデックス

`PublishRunFamily` は同じ接続・repository・run の Jobs を transaction 内で置換する。
`_tool_github_jobs` の既存主キーは `(connection_id, repo_id, id)` であり、
`run_id` を含まないため、Run ごとに repository 内の多数の行を走査・ロックしていた。

2026-12-17 test 環境 pipeline 5024/task 27470 の調査では、当該 DELETE が数秒以上継続し、
同表で約42,000件のレコードロックを観測した。同じ条件の SELECT の EXPLAIN は
主キーの先頭2列を使用し、推定144,978行だった（計画値であり実測走査行数ではない）。

追加する非ユニークインデックスは `idx_github_jobs_run (connection_id, repo_id, run_id)`。
既存キー・行・原子的な公開条件は変更しない。新規作成用のモデルと既存DB用migrationを揃える。

## MySQL の稼働中適用

通常は次の配備でmigrationが追加する。進行中の収集のために先行適用する場合は、
対象DBと既存同名indexの有無・ディスク空きを確認してから以下を実行する。
`LOCK=NONE` を満たせない場合やmetadata lockを5秒で取得できない場合は失敗させ、
強いロックへ切り替えない。migrationは同じ列順の先行適用を許容する。

```sql
SET SESSION lock_wait_timeout=5;
ALTER TABLE _tool_github_jobs
  ADD INDEX idx_github_jobs_run (connection_id, repo_id, run_id),
  ALGORITHM=INPLACE, LOCK=NONE;
```

適用後は SHOW INDEX、同条件の EXPLAIN、収集の進捗を確認する。
不要となった場合は当該indexだけを削除できるが、通常のrollback手順として削除しない。
これはDB更新の遅延対策であり、GitHubが404を返す過去Runや一覧の件数不一致を解消する変更ではない。
