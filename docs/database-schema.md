# 日次観測の SQLite スキーマ

保存先は出力ディレクトリの `history.sqlite3`。累積のホスト一覧には `hosts`、特定の実行で subfinder が返した名前には `observations` を使う。同じ日に再実行すると `runs.day` は同じでも `runs.id` が変わる。列・制約の正本は [store.py の SCHEMA](../open_edge/store.py) にある。

## テーブルの関係

図の実線は SQLite の外部キー、破線はアプリケーションが列や JSON の値でたどる関係を示す。書き込み時は `PRAGMA foreign_keys=ON` を使う。

```mermaid
erDiagram
    runs ||--o{ sources : run_id
    runs ||--o{ observations : run_id
    runs ||--o{ evaluations : run_id
    runs ||--o{ findings : run_id
    runs ||--o{ events : run_id
    runs ||--o{ outbox : run_id
    runs ||--o{ annotations : run_id
    runs ||--o| evaluation_inputs : run_id
    hosts ||..o{ observations : "root, host"
    observations ||..o{ annotations : observation_id
    summaries |o..o{ annotations : input_fingerprint
```

## 列と制約

下表の列は記載順に定義されている。型は原則 `TEXT`、括弧内に示した列は `INTEGER`。主キー以外は `NOT NULL` で、例外は `runs.ended` と `events.previous_state`。各 `run_id` は `runs.id` への外部キー。

| テーブル | 列 | 主キー | 1行の意味 |
|---|---|---|---|
| runs | id, day, started, ended, status, config, rule_version, finalized (INTEGER), report_ready (INTEGER) | id | 1回の実行。対象日、開始・終了時刻、状態、設定、適用ルール版 |
| sources | id (INTEGER), run_id, name, status, data | id | 1回のツール呼び出しまたは工程結果。同じ実行で同じツールが複数行になり得る |
| hosts | root, host | (root, host) | 起点と正規化ホスト名の組。過去に登録した名前を次回の候補に含める |
| observations | id (INTEGER), run_id, root, host, kind, target, observed_at, data | id | 1件の観測。対象・時刻・出典を証拠とともに追記する |
| evaluations | run_id, key, data | (run_id, key) | その実行で対象にルールを適用した結果 |
| findings | key, state, first_seen, last_seen, run_id | key | 所見の現在状態と更新元の実行。初回時刻を保持して更新する |
| events | id, run_id, key, kind, previous_state, state | id | 所見に発生した状態遷移 |
| outbox | key, run_id, kind, payload, delivered (INTEGER) | key | 通知1件。日次通知は対象日ごとに更新し、違反通知はイベント ID ごとに保持する |
| summaries | key, model, data | key | 入力指紋をキーとするモデル出力のキャッシュ |
| annotations | run_id, observation_id (INTEGER), status, data | (run_id, observation_id) | 実行内の AI 補足説明。ホストの代表観測 ID に関連付ける |
| evaluation_inputs | run_id, data | run_id | オフライン再判定用に固定した実行時の入力一式 |

`finalized`、`report_ready`、`delivered` は既定値 0。順に「比較履歴に使える確定判定あり」「レポート作成済み」「通知配送済み」を 1 で表す。明示的な索引は `runs_day(day, started)` と `observations_target(root, host, kind, target, observed_at)`。

## JSON の読み方

ルール版5では `evaluation_inputs.data.builtin_profiles` に標準条件と上流版を保存する。選定した標準条件は判定の `data.profile`、一致した条件文言は `data.matched_message` に入る。選定はCNAMEの最長サフィックス一致、同じサフィックスでは利用者設定が優先。

ルール版4では判定入力に登録ドメイン一覧 `roots` を保存し、候補の `data.signal` は外部CNAMEと404なら `external_cname_404`、サービス固有条件との一致なら `service_response` とする。WEB-001のdata.statusにはHTTPステータスを保持する。

ルール版3から判定入力に `takeover_profiles` を保存する。TAKEOVER-001の過去判定には
比較したCNAME・条件、通常応答の日付と証拠ID、初回候補の証拠ID、検出日一覧と欠測フラグを保持する。
新しい条件を導入する前の履歴には比較用の状態がない。旧ルール版のreplayには当時のコードを使う。

判定入力の `enabled_rules` はその実行の有効ルール一覧。未記録またはnullは従来の全ルール。
対象限定の再観測では sources の selection 行に source_run（元実行ID）を記録する。

JSON は TEXT 列に保存する。キーの意味は保存先で異なる。

| 列 | 主な内容 |
|---|---|
| runs.config | 実行時の設定。起点、ポート、ツール設定、上限、AI 設定 |
| sources.data | 工程名と成否。ツール工程では入力・引数・版・ハッシュ・終了コード、省略した工程では理由・件数など |
| observations.data | 観測全体。共通項目は id, root, host, kind, target, result, observed_at, source, evidence |
| evaluations.data | rule, root, host, target, verdict, detail, evidence（観測 ID の配列）, data（ルール固有値）, state, baseline |
| evaluations.key / findings.key / events.key | 同じ対象の判定を履歴間で結ぶ JSON 配列 `[rule, root, host, target]` |
| outbox.payload | 日次は day, status, missing_sources, missing_targets。違反は event, finding |
| summaries.data | AI の分類、説明、根拠、管理者への確認提案、観測参照 |
| annotations.data | モデル、入力指紋、プロンプト版、入力の文脈、観測 ID への対応、出力。旧ページ要約は保存当時の形式 |
| evaluation_inputs.data | rule_version, day, observations, previous。過去状態も保存するので後日の実行を追加しても比較条件を復元できる |

観測の `evidence` は種類ごとに変わる。列挙では取得元の配列、DNS では問い合わせ別の応答コードと値、TCP では IP ごとの接続結果、Web ではステータス・タイトル・本文抜粋などを持つ。欠測時は理由など取得できた項目だけを読む。判定側の `evidence` に入る整数は `observations.id` を指す。

新しい実行の TCP 観測は接続成功（`kind=tcp`、`result=open`）だけを保存する。TCP 工程の結果は同じ `run_id` の `sources.name=tcp` の 1 行に集約する。`data.host_port_counts` はホスト・ポートの組数を open、refused、missing 別に示す。missing には DNS 欠測などで接続できなかった組も含む。`data.naabu_calls` はポート別の呼び出し記録で、空配列なら naabu の呼び出し記録はない。個別行がないポートの閉鎖は断定できない。旧形式の履歴には拒否・欠測の個別行もある。

## 実行ごとに確定した対象

列挙後の件数ゲートで停止した場合は、DNS前に候補のみ保存する。全候補の
`evidence.selected=false` とし、`sources.name=discovery_gate` に `code`
（`candidate_limit` または `discovery_incomplete`）、`candidate_count`、`threshold`、理由を保存する。
candidate_countは起点・履歴・列挙を統合したユニークホスト数。件数超過はpartial、CLI終了コード4。

実観測では列挙と DNS が終わると、CLI は両工程の記録と観測を同一トランザクションで保存し、コミット後に TCP 工程を開始する。日付は `runs.day`、同日の実行の区別には `run_id` を使う。対象上限で省いた候補も discovery 行として残し、選定した名前には `evidence.selected=true` を記録する。DNS 欠測や公開 IP がゼロのホストも選定一覧に含む。DNS 行の `evidence.public_ips` は接続可能範囲として選別したアドレス、`excluded_addresses` は除外した値。到達性の判断には後続の TCP 観測を使う。

```sql
SELECT d.root, d.host, json_extract(n.data, '$.evidence.public_ips') AS public_ips
FROM observations AS d
LEFT JOIN observations AS n ON n.run_id = d.run_id AND n.root = d.root
  AND n.host = d.host AND n.kind = 'dns'
WHERE d.run_id = :run_id AND d.kind = 'discovery'
  AND json_extract(d.data, '$.evidence.selected') = 1
ORDER BY d.root, d.host;
```

この記録形式を導入する前の履歴や、選定を経由しない合成入力では `selected` が未記録の場合がある。その場合、当時の選定結果は不明として扱う。

## 列挙リストを取り出す例

下記の `:run_id` と `:root` はバインドする値。今回 subfinder が返した候補だけを一覧にする。過去の候補と起点を加えた行には `source = 'history-or-root'` が入る。

```sql
SELECT host, observed_at, json_extract(data, '$.evidence.sources') AS providers
FROM observations
WHERE run_id = :run_id AND root = :root AND kind = 'discovery'
  AND json_extract(data, '$.source') = 'subfinder'
ORDER BY host;
```

| host（例） | observed_at | providers |
|---|---|---|
| api.example.test | 2026-01-01T00:00:00+00:00 | `["crtsh"]` |
| www.example.test | 2026-01-01T00:00:00+00:00 | `["anubis","crtsh"]` |

初回からの累積一覧には `SELECT host FROM hosts WHERE root = :root ORDER BY host` を使う。名前解決やポート到達を確認するときは、同じ実行・起点・ホストの DNS、TCP 観測を参照する。

## 版と移行

DB 形式の版は `PRAGMA user_version` で確認する。現在は 2。判定ロジックの版は別に `runs.rule_version` に保存する。

通常起動は DB 版 0・1・2 を受け付け、定義にある未作成テーブルと索引を作成して版 2 を設定する。版 1 からは `evaluation_inputs` を追加する。旧実行の入力スナップショットは補完されないため、その実行で replay を指定すると入力不足として終了する。未対応の版は起動時にエラーになる。

列や制約の変更時は、既存テーブルに対する移行処理も定義する。`CREATE TABLE IF NOT EXISTS` だけでは既存列は変わらない。DDL、JSON の読み書き、旧履歴の取り扱い、本資料を同じ変更で更新する。
