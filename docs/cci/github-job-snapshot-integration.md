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

# GitHub Jobs snapshotの組込み条件

CCI #3975 / DevLake #17。起動受付・collectorの組込みを実装中。以下の有効化条件をすべて満たすまではDraftを維持する。

## 期間と保持

通常の既知runは `github_created_at >= from AND github_created_at < until` に限定する。未解消の `SOURCE_UNAVAILABLE` とREST途中候補は別途残し、予算・次回照会時刻の対象とする。前回の一覧取得が途中で失敗した候補は、保存した作成日時が今回期間内の場合に再選択する。

`RunWorkItem.Selected` は今回の集合への所属で、`Listed` は今回のAPI一覧で確認できたことを表す。期間外の作業行、正常tool/domain行、payloadを削除しない。前回のSelectedを次の期間に流用しない。

作成日時のない旧tool行は `RunWorkset.UnknownDateCount` に記録する。期間外・消失・完全取得のいずれとも断定せず、全行を毎回RESTで再照合する代わりに網羅不明として扱う。駆動側と不変証拠はこの件数が非ゼロの範囲を完全取得と認定してはならない。

期間外を今回の収集集合から外すことは、DORAの参照期間からも独立である証明にはならない。下流SQLの参照期間と公開世代の検証は別の有効化条件として残す。

## receiptのない実行

新しい公開経路の所有証拠はCCI receiptに限定する。DevLake cron・UI・通常APIから起動したpipelineを、pipeline/task IDだけでこの所有証拠へ昇格させない。`AcquireScope` はreceiptなしを、scope変更・公開前に拒否する。MySQL回帰でこの順序を検証する。

ただし、既存collectorを無条件に新経路へ置き換えてはならない。`CCI_GITHUB_JOB_SNAPSHOT_ENABLED`（既定false）と明示的な`cciJobSnapshotVersion: 1`、全6段階と`finalizeGithubRunFamilies`、receiptを満たした場合だけ新collectorへ接続する。未切替scopeの既存収集は従来経路のまま動く。

組込み時は次を同時に満たす。

1. 新経路は明示的に切り替えたconnection/repositoryのみで有効にする。未切替scopeのcron/UI/API実行は従来の挙動を維持する。
2. 切替前に対象scopeを使う全blueprint・起動経路を確認する。CCIの定期収集ジョブが無効でDevLake cronへ依存している環境は、切替可能とは判定しない。CCI定期実行がreceipt経由となり、対象のDevLake cronが停止したことを照合する。フラグの既定値を根拠に有効と推測しない。
3. 切替済みscopeへのreceiptなし起動は、旧collectorがraw/tool/domainを変更する**前の起動受付**で拒否する。APIは明示的な競合理由を返し、UIには「この接続の収集はCCIのデータ接続画面から実行してください」と案内する。collector内部のnot foundだけを利用者へ返す方式にしない。
4. 同じconnection/repositoryを共有する別blueprintにも同じ保護を適用する。receipt取得に失敗したときに旧経路へフォールバックしない。切戻しでは対象をUIから停止し、旧全量削除が保持データへ到達しないことを先に確認する。
5. 未切替scopeのnative cron/UI実行、切替済みscopeのreceipt起動、receiptなし起動の事前拒否、共有scope、次回定期実行を通しで試験する。これらと利用者向け表示が未実装の間は、Draft解除・有効化をしない。

この方針は「receiptなしの所有権を新たに設計せず、移行対象の起動をCCI経由へ統一する」という選択である。DevLake単体利用全体を停止するものではない。部品の拒否テストの成功を、上記起動制御の実装完了とは扱わない。

## 実装済みの経路と未完了条件

- 受付・タスク開始・再実行で切替scopeへの旧writerを拒否する。新起動時に既存writerを照合し、receiptと同じトランザクションでscopeを予約する。予約失敗はロールバックし、起動後の失敗は旧経路へ戻さない。
- 通常一覧を固定期間のworksetへ格納し、通常GraphQLバッチからRun/Jobs/tool/domainを家族単位で公開する。通常REST一覧と補完RESTはGraphQLと同一の認証transportを使う。旧Run/Jobsのraw抽出・全体削除・変換を新経路だけで迂回する。
- 実行中Workflowも全ページの整合性を確認できれば、既存converterのIN_PROGRESS等を保持する。Completeは現在取得の完全性であり、Workflowの成功・終了を意味しない。まだsuiteのない未完了Workflowは未確認のまま保持する。
- 未掲載の既知Runは実際に観測済みのattempt/suiteでREST照合する。識別情報不足は推測で補わず未確認とする。再照会時刻前・REST予算切れは未完了のまま、正常値を維持する。
- 既知の取得不能・未確認では他エンティティの処理を継続し、最終subtaskで失敗にする。未知のAPIエラー等はその場で失敗する。runnerの一般的な失敗継続やreceiptSucceededの意味は変えない。
- 再開は同じ固定worksetを読み直し、同じ正常familyの再公開で成功日時・世代を進めない。最終判定時も永続所有権を照合する。

最終subtaskでは`TaskObservation`へinstance/request/pipeline/task・設定hash・固定期間・一覧digest・scope世代・未確認件数を一度だけ保存する。同じ結果の再開は成功日時を変えず、異なる結果への上書きを拒否する。これはcollectorの観測であり、まだwriter停止・journalによる実subtask成功・CCI設定版照合まで含む指標利用証拠ではない。`PlannedSubtasks`を実行成功リストとして扱ってはならない。

未完了: connectionをまたぐ公平な再照会の駆動、古い候補・履歴の保持上限、識別情報不足の旧Runの回復、不変な収集証拠とCCIの依存別判定、利用者向け理由表示・再確認UI、下流DORAの期間参照、対応SHAと配備・実機受入。CIの部品・driver回帰成功だけでこれらの有効化条件を満たしたとは扱わない。

## 終端観測の読取契約（実装中）

`GET /cci/collection-requests/:request/github-observations?instance=<uuid>&afterTask=<id>` は既存API認証と`X-CCI-Control-Key`、ready条件を必要とする。既存receiptのwriter停止・終端を確認し、取消要求を拒否する。1ページ最大25task・payload合計1MiB、個別payload最大64KiB。`nextTask=0`は最終ページであり、空ページは収集の完全性を表さない。

`payload`は保存したJSONそのものを**文字列**で返す。受信側はUTF-8のSHA-256を`hash`と照合してからJSONとして解釈する。言語間のJSON再シリアライズでhashが変わるため、パース後のオブジェクトからhashを再計算しない。task/options/固定期間/receiptの対応も確認して返す。`generationCurrent`は読取時点の一致であり、計算開始時・公開時の再照合を代替しない。

既知欠損の最終subtaskは通常の`SUBTASK_FAILED`に加えて、同じattemptの`SUBTASK_SOURCE_INCOMPLETE`を記録する。失敗は維持し、文字列一致だけで既知欠損と判定しない。両方の記録が必要であり、未知エラー・取消・記録失敗・未実行の下流処理を許可へ変えない。このAPIのみでは指標利用を許可せず、対応capabilityの宣言・CCIでの実journal/依存/版の照合は引き続き実装中。

観測APIはさらに、実subtask行とappend-only journalを照合する。各予定stageで最新attemptの開始・終了イベントを求め、名前だけの成功、helperだけの成功、欠けた終端、重複・同時刻で順序不明の最新attempt、別task/期間、未知失敗を拒否する。未確認件数がある場合だけ、最後のfinalizerが失敗し、同attemptの型付き不足イベントを持つことを確認する。返す`execution`には各stageのattempt/start/end/不足イベントIDを含め、CCI側も予定stageの全件対応とID重複を検証する。これは当該taskの証拠であり、他task・下流・指標期間・CCI設定版の照合は別途必要である。

### 失敗理由表示と未着手の後続処理

観測APIの `unsuccessfulTasks` は独立した失敗を数える診断用の値であり、後続処理の実行証拠ではない。終了処理が付けた `Not started: receipt pipeline terminated` を持ち、`TASK_CANCELLED`・開始時刻なし・subtask行なしの全条件を満たすtaskだけは除外する。GitHub取得不能のため未着手となったDORA/refdiffが、取得不能理由の表示を妨げないようにするためである。開始済み取消、通常の失敗、subtask実行証拠あり、別の取消理由は引き続き数える。ユーザーによる収集取消は従来どおりAPIが拒否する。

未着手taskを除外してもreceiptは失敗のままであり、DORAの計算・公開を許可する根拠にはならない。MySQL回帰では、実際の終了処理によるCREATEDからCANCELLEDへの遷移、GitHub finalizerの型付き失敗、後続DORA/refdiff、同一stageの追加失敗を一緒に検証する。

## 2026-12-15 実装の接続

CCI #3986 と組み合わせ、対象別の読取り・再確認 API、耐久 FIFO と repository 別の時間窓配分、再出現の検知、scope 削除時の清掃を追加した。再確認は照会時刻だけを変更し、通常の receipt 再試行を使う。予算、前回正常値、不変観測は消さない。

旧 Run の attempt/suite 不足には、同じ認証 transport・耐久予算内で stable repository/run ID のメタデータ照会を行う。日時不明の ID もローカル workset に含めるが、HTTP は同じ上限内に留める。取得できた識別情報は候補に保存するだけで、正確な attempt の全 Jobs と親の前後検証を通るまで公開しない。404/403 は欠損の確定にも空の成功にもせず、未確認のまま保持する。公開済みデータを消して移行を成功させない。

新規受付は `githubRunFamilies: 1` の capability と CCI の明示要求が一致する場合だけ新 plan へ切り替える。capability は既定 false のフラグと全関連テーブル・列の存在を確認する。旧クライアント、REST plan、部分 plan を自動移行しない。切替済み scope の旧 writer 拒否は維持する。

CCI は FULL の固定期間、完了 receipt、実 task/subtask、封印 workset、不変観測、最新 attempt の完全公開を照合して計算候補にも証拠を保持する。DORA が参照する保持履歴まで今回の完全公開と照合できない場合は公開を保留する。これは数値表示の受入成功を意味しない。正式マージ SHA、配備順、UI 通し受入と性能は実行結果を別途確認する。

### 識別不能の旧 Run の再照会終端

識別情報不足の404/403・未確定のsuiteも耐久的な不足履歴に記録する。通常の照会失敗後は共有予算の1時間窓分だけ先頭から外し、別の対象に順番を渡す。独立した3要求・24時間以上の確認で継続取得不能とし、以後は7日後に再照会する。同じ要求の再開・再起動では回数と予算を増やさない。権限主体の変更時は不足履歴の判定をやり直すが共有予算は戻さない。

取得不能は算出不可の終端理由であり、削除や完全取得ではない。日時不明の行を期間判定から除外して成功させない。gap API/UIはattempt 0を「識別未確認」として明示し、永続判定・最終確認・次回時刻と再確認操作を提供する。正のattemptを捏造せず、snapshot公開表にattempt 0を作らない。明示再確認は時刻だけを進め、履歴・予算を維持する。


## 収集中に同じRun attemptの更新日時が進む場合

一覧取得時の親と、Jobs取得時のGraphQL親は更新日時まで照合する。
repository・Run・attempt・Check Suiteがすべて同一で更新日時だけが前進した場合、
そのGraphQL候補を破棄して既存の回数制限付きREST補完へ回す。最初のページ、途中ページ、
公開直前の再照合に適用し、古い親JSON・途中Jobsを新しいREST候補へ混ぜない。
RESTでも親の前後一致と全Jobsページを確認できた場合だけ公開する。
予算拒否は未確認として保持し、404などの対象取得不能と同様に正常な他対象の収集を続ける。
未確認が残れば最終確認はSOURCE_INCOMPLETEとなり、最新の完全成功ではない。
ID/attemptの不一致、更新日時のゼロ値・巻き戻り、同じ親での説明できない件数変化は従来どおり失敗させる。

2026-12-17 test環境pipeline5024/task27470は一覧19,153件の完全取得後、Jobs正常確認6,810件で
`GitHub suite identity or pagination changed` により01:02:14UTCに失敗した。
直後の同一認証による次バッチ照合では、Run 32198090249の一覧親は
`updated_at=2026-08-18T23:45:33Z`、GraphQL親は`2026-12-17T00:54:56Z`で、
Run ID・attempt 1・repository ID・Check Suite IDは一致した。
隣接Run 32198148248/32198150109にも同じ更新日時の前進を確認した。
更新の理由（ログ期限・人手操作など）は確認できておらず断定しない。
一覧の件数不足、既存Runの404、DBのindex不足とは別の停止要因である。
