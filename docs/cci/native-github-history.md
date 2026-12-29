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

# Native GitHub取得不能履歴の扱い

計画: CCI-58/cci#4199。実測: test project27851/pipeline5113のrun51438158062に対し、DevLakeの実認証と本人認証の双方でREST404/GraphQL NOT_FOUND、対照runは200。削除した主体・時刻は不明。

## 実装と指標への影響

- QueryWithMetadataを初回・追加ページに使う。要求suiteに一致するroot path、NOT_FOUND、応答の明示nullがそろう場合のみ継続する。metadata欠落/不整合、未知の型、認証・transport障害は失敗のまま。
- `_tool_github_native_job_gaps` はconnection/repository/suiteをキーにrun/task/pipeline/固定理由/観測時刻/解消時刻を記録する。生応答や認証情報を保存しない。family leaseや独立回復経路には依存しない。
- nativeのrun抽出はupsertとし、現在のGitHub一覧にない既存runを削除しない。job抽出も未解消欠落があるscopeでは既存jobを保持する。RawのFULL再取得は維持する。
- `ConvertGithubRun` は保存済みrunの元のconclusion/statusを、`ConvertGithubJob` は保存済みjobの元のresultと日付を変換する。欠落から空jobや成功結果を生成しない。DORAのdeployment generatorは既存pipeline/taskから通常どおり再計算するため、未知の履歴の完全性を保証するものではない。以前から取得できないjobがある場合、指標の母集団に欠落が残り得ることは収集状況の警告で示す。全指標停止や架空の0件補完は追加しない。
- receiptのrecoveryは表示専用。HISTORY_UNAVAILABLEは未解消件数、HISTORY_CLEARは記録済み未解消件数0を表し、全履歴の完全取得を認定する状態ではない。CCI側で割合表示には使用しない。

## 再確認と配備

sinceは通常どおり進む。古い欠落は更新された場合の増分またはFULLで再確認し、増分で未訪問の対象は解消扱いにしない。追加の自動再試行やAPI問い合わせループはない。

CCIの通常再収集はcollection receipt作成時にFullSync=trueを指定する既存経路。取得可能となったsuiteの全ページが成功し、収集が正常に終了した場合に欠落を解消する。後続の抽出や計算が失敗した場合は通常のtask/pipeline失敗として表示される。

CCI-58/cci#4201の表示対応とmerge版許可登録を先行配備し、GitOpsでDevLakeの公開digestをtestへ反映する。実/versionを照合して27851の通常再収集を1回実行し、GitHubと後続計算、Jira/Sonar、CCI指標の値と更新日時、欠落表示まで確認する。予約開始拒否は別問題。Nikonへの適用はtest確認後。

## 検証

CIでtyped metadata/nullの境界、初回と追加ページ、実MySQLの欠落記録→増分未訪問→FULL回復、partial抽出時の履歴保持を確認する。CI完了と実機結果はPRに追記し、未実施の成功を記載しない。

## 実機検証で判明した実行識別情報の欠落

2026-12-29 testのpipeline 5125（task 28252）で、NOT_FOUND分類後の診断保存が
`missing collection execution for GitHub diagnostic`で失敗した。原生収集にはsnapshotの
マーカーがなく、観測フラグも無効なためrunnerがjournalを渡していなかった。
永続化済みのgithub_graphqlタスクは設定フラグやsnapshot形式によらず既存journalを通す。
公開task optionsのIDは採用せず、DirectRunやID欠落には識別情報を作らない。
診断が実行IDを持つことと、収集が完全であることは別であり、成功判定は変更しない。
FULL・増分、観測フラグ無効、snapshotなし、偽ID options、永続ID欠落をrunnerテストで検証する。
