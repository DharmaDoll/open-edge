# open-edge

自社ドメインの公開状態を日次で記録する Python / uv のローカル PoC。subfinder で名前を列挙し、dnsx で DNS、naabu で設定済みポート、httpx でトップページを観測する。SQLite に各実行の履歴を残し、静的 HTML と管理者のローカル受信箱を生成する。

本プロジェクトでは **パスワード試行と脆弱性の悪用を一切行わない**。この制約は将来の拡張にも適用する。脆弱性の有無を調べる非破壊的な挙動確認は許容し、境界は [運用要件](docs/requirements.md#恒久的な禁止事項と許容する確認) に定める。

## 合成データで実行する

Python 3.11 以上と uv を使う。Python パッケージの追加依存はない。合成入力の起点は `example.test` で、ツールの起動やネットワーク接続を伴わない。

```sh
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day1.json --date 2026-01-01 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day2-first.json --date 2026-01-02 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day2-repeat.json --date 2026-01-02 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day3-partial.json --date 2026-01-03 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day3-recovered.json --date 2026-01-03 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day4.json --date 2026-01-04 --output data/demo
```

`day3-partial` の終了コードは 1、ほかは 0。空の出力先から実行すると履歴は 6 回、違反通知は新規・再発の計 2 件、日次通知は 4 日分になる。再度試す場合は別の出力先を指定する。

- `data/demo/history.sqlite3` に観測・判定・イベント・配送待ちを保存する。
- `data/demo/reports/index.html` から日付と各実行を参照する。
- `data/demo/inbox/` に日次通知と違反通知を出力する。

uv のキャッシュ先が書き込めない環境では `UV_CACHE_DIR=.cache/uv` を付ける。使用する Python を指定する場合は `uv run --python /path/to/python3 ...` とする。

## 実際の観測を設定する

[設定例](config/example.toml) を `config/local.toml` にコピーし、自社の起点ドメインと観測ポートを設定する。合成データと実観測は出力ディレクトリを分ける。ポート一覧が空の場合は TCP と Web の工程をスキップする。

ProjectDiscovery のツールは pdtm で導入・更新する。pdtm 自体は公式リリースの実行バイナリを取得するか、リリースが要求する Go 環境でビルドする。pdtm の `-bp` で配置先を指定できる。[pdtm 公式手順](https://github.com/projectdiscovery/pdtm)

```sh
mkdir -p data/pdtm/bin data/pdtm/xdg
printf '{}\n' > data/pdtm/config.yaml
XDG_CONFIG_HOME="$PWD/data/pdtm/xdg" pdtm -config "$PWD/data/pdtm/config.yaml" -bp "$PWD/data/pdtm/bin" -i subfinder,dnsx,naabu,httpx -duc -dc
```

導入後、次の設定を `config/local.toml` に追加する。各パスはプロジェクト内の絶対パスに置き換える。`work_dir` は観測時の一時設定・入力の作業領域で、終了時に今回分を片付ける。

```toml
[tools]
subfinder = "/absolute/path/open-edge/data/pdtm/bin/subfinder"
dnsx = "/absolute/path/open-edge/data/pdtm/bin/dnsx"
naabu = "/absolute/path/open-edge/data/pdtm/bin/naabu"
httpx = "/absolute/path/open-edge/data/pdtm/bin/httpx"
lock = "config/tools.lock.json"
work_dir = "/absolute/path/open-edge/data/pdtm/work"
# provider_config = "/absolute/path/open-edge/data/pdtm/bin/subfinder-provider.yaml"

[limits]
timeout = 10
rate = 10
# 既定は10。最大20件を同時に処理したい場合は20を指定する。
concurrency = 10
process_timeout = 600
# 起点を優先して DNS・TCP・Web を確認するホスト数の上限
max_hosts = 100
```

pdtm の導入結果を `tools-lock` で固定し、バージョン・SHA256・絶対パスを記録する。日次実行では固定済みのバイナリを使う。更新時は同じ `-config`・`-bp` を指定した `pdtm -u subfinder,dnsx,naabu,httpx -duc -dc` を手動で実行し、新しいロックファイル名で検証結果を保存して `tools.lock` を切り替える。

```sh
uv run python -m open_edge tools-lock --config config/local.toml --output config/tools.lock.json
uv run python -m open_edge run --config config/local.toml --output data/live
```

`max_hosts` 超過時も列挙名を SQLite に保存し、選択された起点・配下名だけで DNS・TCP・Web を続ける。省略件数を工程結果に記録し、実行結果を部分欠測とする。上限は運用対象数に合わせて設定する。

版確認と観測時の子プロセスには専用の `XDG_CONFIG_HOME` を渡す。実行時はバイナリの SHA256 を照合する。ツール欠落・版の変更・異常終了は工程失敗として記録する。受動データ源の認証情報は subfinder の provider ファイルで管理し、Git 管理外に置く。

naabu は検証済みの公開 IP に対し、`tcp_ports` のみ CONNECT スキャンする。未出力の対象を Python の接続確認で補完して、検出あり・明示的拒否・欠測を分ける。HTTP と HTTPS は httpx で取得し、元の Host と SNI を指定する。httpx の可変値引数は `-bp=4000 -strip=html` と明示して Host 指定の解釈を保つ。HTTPS の証明書検証は省略する。外部転送先はレポートに記録する。

初期ルールはポート到達、Web 変化、残存 DNS 候補、新規公開候補を表示する。本番の違反条件は運用判断として保留されている。SSH の認証方式は不明として表示する。

TCP 補完と Web 取得では、登録ドメインが単一の公開 IP に解決される場合に異なる IP を並列処理する。同じ IP のホスト名は順番に扱う。複数 IP のホストや列挙で追加されたホストが使う IP は直列で処理する。`limits.concurrency` が同時作業数（既定 10、dnsx の同時問い合わせ数にも適用）、`limits.rate` が全ワーカー合計の作業開始数（毎秒）、`limits.ip_interval_ms` が同じ IP の前回作業終了から次の開始までの最小間隔（既定 100 ms）。これらはツール起動・TCP 補完の単位で適用する。naabu はポートごとに重複のない IP をまとめ、並列数 1 と指定レートで実行する。ポート数に応じてツール起動回数が増える。

## 日次起動と復旧

初めて使う場合は [設定と運用ガイド](docs/runbook.md) を参照する。自社ドメイン・ポート・ルールの扱い、初回実行、cron 登録、経過と結果の確認、Agent に依頼できる調査シナリオをまとめている。

Linux の cron で毎日 09:00 に起動する例を示す。パスと時刻は実行端末に合わせる。cron の時刻は端末のタイムゾーンに従う。端末が停止していた日は、次回の索引生成で「実行なし」と表示する。

```cron
0 9 * * * cd /absolute/path/open-edge && /absolute/path/uv run python -m open_edge run --config config/local.toml --output data/live >> data/daily.log 2>&1
```

事前に `data/` を作成する。重複起動は同じ出力先のファイルロックで防ぐ。終了コードは正常完了 0、部分欠測 1、入力・実行・出力失敗 2、重複起動の見送り 3。

途中終了した実行は次回起動時に中断として記録する。未配送通知は同じファイル名で再処理する。HTML と受信箱だけを復旧する場合は次を使う。

```sh
uv run python -m open_edge report --output data/live --through 2026-11-28
```

SQLite とレポートは端末内で参照する。起動登録と管理者向け外部通知媒体の選択は運用時に行う。

## 任意の AI 補足説明

初期実装のモデル接続先には、端末内の Ollama を採用した。`llm_summary = true` とし、次を設定する。モデルはあらかじめ端末に用意する。

```toml
[summary]
model = "your-local-model"
endpoint = "http://127.0.0.1:11434/api/chat"
max_calls_per_run = 5
```

DNS・TCP・Web を観測したホストごとに、正規化した観測、固定判定、過去状態との差分、欠測情報を渡す。AI は分類・説明・根拠・管理者への確認提案を返し、固定判定とは別の参考情報として表示する。列挙だけで後続観測を省いたホストは送らない。モデル・入力指紋・プロンプト版で再利用する。観測時刻・DB の ID は指紋から除外する。1 ホストの観測・判定はそれぞれ最大 64 件、入力は 32,000 バイト、生成は最大 256 トークン、接続待ちは 10 秒とする。超過時は切り捨てず、そのホストの説明をスキップする。モデル停止・無効な根拠参照・予算超過を注釈に残し、固定ルールは完走する。出力を操作や通知の指示として実行しない。[Ollama API](https://docs.ollama.com/api/chat)

## 検証とルール追加

```sh
uv run python -m unittest discover -s tests -v
```

テストは合成観測、一時 SQLite、模擬ツールを使う。判定は `open_edge/rules.py` の純粋関数に置く。新しいルールは `RULES` に関数を登録し、`RULE_CONTRACTS` に安定 ID・必要証拠・合成例を追加する。所見キーはルール ID、起点、ホスト、対象の組。`violation` と `pass` が違反状態の遷移に使われ、`unknown` では前状態を保持する。保存と通知は共通処理を使う。

- [運用要件](docs/requirements.md)
- [実装計画と検証状況](docs/implementation.md)
- [初期 PoC 設計書](docs/design.md)
- [SQLite スキーマと列挙リストの取得例](docs/database-schema.md)
- [実装指針](AGENTS.md)


## 保存済みの証拠を再判定する

```sh
uv run python -m open_edge replay --output data/live --run-id <実行ID>
```

実行時の観測・過去の判定・評価日・ルール版を SQLite に保存する。`replay` は読み取り専用で、ネットワーク・外部ツール・AI を呼ばずに判定を再計算する。元の判定と一致すれば `matches_saved: true`、終了コード 0、不一致なら 1。入力のない旧履歴やルール版の相違は終了コード 2 と理由を返す。新しい履歴や通知は作らない。

通常起動時に既存の SQLite スキーマ 1 は 2 へ更新し、再判定入力用のテーブルを追加する。旧履歴の表示は維持するが、当時保存していない再判定入力は補完しない。
