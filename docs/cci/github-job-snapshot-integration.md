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

CCI #3975 / DevLake #17。部品の実装条件であり、以下の有効化・画面・起動制御はまだ実装完了していない。

## 期間と保持

通常の既知runは `github_created_at >= from AND github_created_at < until` に限定する。未解消の `SOURCE_UNAVAILABLE` とREST途中候補は別途残し、予算・次回照会時刻の対象とする。前回の一覧取得が途中で失敗した候補は、保存した作成日時が今回期間内の場合に再選択する。

`RunWorkItem.Selected` は今回の集合への所属で、`Listed` は今回のAPI一覧で確認できたことを表す。期間外の作業行、正常tool/domain行、payloadを削除しない。前回のSelectedを次の期間に流用しない。

作成日時のない旧tool行は `RunWorkset.UnknownDateCount` に記録する。期間外・消失・完全取得のいずれとも断定せず、全行を毎回RESTで再照合する代わりに網羅不明として扱う。駆動側と不変証拠はこの件数が非ゼロの範囲を完全取得と認定してはならない。

期間外を今回の収集集合から外すことは、DORAの参照期間からも独立である証明にはならない。下流SQLの参照期間と公開世代の検証は別の有効化条件として残す。

## receiptのない実行

新しい公開経路の所有証拠はCCI receiptに限定する。DevLake cron・UI・通常APIから起動したpipelineを、pipeline/task IDだけでこの所有証拠へ昇格させない。`AcquireScope` はreceiptなしを、scope変更・公開前に拒否する。MySQL回帰でこの順序を検証する。

ただし、既存collectorを無条件に新経路へ置き換えてはならない。現在は新部品をcollectorから呼んでおらず、receiptなしの既存収集は従来経路のまま動く。

組込み時は次を同時に満たす。

1. 新経路は明示的に切り替えたconnection/repositoryのみで有効にする。未切替scopeのcron/UI/API実行は従来の挙動を維持する。
2. 切替前に対象scopeを使う全blueprint・起動経路を確認する。CCIの定期収集ジョブが無効でDevLake cronへ依存している環境は、切替可能とは判定しない。CCI定期実行がreceipt経由となり、対象のDevLake cronが停止したことを照合する。フラグの既定値を根拠に有効と推測しない。
3. 切替済みscopeへのreceiptなし起動は、旧collectorがraw/tool/domainを変更する**前の起動受付**で拒否する。APIは明示的な競合理由を返し、UIには「この接続の収集はCCIのデータ接続画面から実行してください」と案内する。collector内部のnot foundだけを利用者へ返す方式にしない。
4. 同じconnection/repositoryを共有する別blueprintにも同じ保護を適用する。receipt取得に失敗したときに旧経路へフォールバックしない。切戻しでは対象をUIから停止し、旧全量削除が保持データへ到達しないことを先に確認する。
5. 未切替scopeのnative cron/UI実行、切替済みscopeのreceipt起動、receiptなし起動の事前拒否、共有scope、次回定期実行を通しで試験する。これらと利用者向け表示が未実装の間は、Draft解除・有効化をしない。

この方針は「receiptなしの所有権を新たに設計せず、移行対象の起動をCCI経由へ統一する」という選択である。DevLake単体利用全体を停止するものではない。部品の拒否テストの成功を、上記起動制御の実装完了とは扱わない。
