# open-edge

自社ドメインの公開状態を日次で記録する Python / uv のローカル PoC。subfinder で名前を列挙し、dnsx で DNS、naabu で設定済みポート、httpx でトップページを観測する。SQLite に各実行の履歴を残し、静的 HTML と管理者のローカル受信箱を生成する。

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

ProjectDiscovery の subfinder、dnsx、naabu、httpx をインストールした環境で、次の設定を追加する。`httpx` は ProjectDiscovery の実行バイナリを指定する。

```toml
[tools]
subfinder = "/path/to/subfinder"
dnsx = "/path/to/dnsx"
naabu = "/path/to/naabu"
httpx = "/path/to/httpx"
lock = "config/tools.lock.json"
# provider_config = "/path/to/subfinder-provider.yaml"

[limits]
timeout = 10
rate = 10
concurrency = 2
process_timeout = 600
```

各ツールの導入方法は公式資料を参照する。個別のリリース版を選んで導入し、次のコマンドでローカルバイナリのバージョン・SHA256・絶対パスを固定する。更新時は新しいロックファイル名を指定し、設定の `tools.lock` を切り替える。[subfinder](https://docs.projectdiscovery.io/opensource/subfinder/install)、[dnsx](https://docs.projectdiscovery.io/opensource/dnsx/install)、[naabu](https://docs.projectdiscovery.io/opensource/naabu/install)、[httpx](https://docs.projectdiscovery.io/opensource/httpx/install)

```sh
uv run python -m open_edge tools-lock --config config/local.toml --output config/tools.lock.json
uv run python -m open_edge run --config config/local.toml --output data/live
```

実行時はバイナリの SHA256 を照合する。ツール欠落・版の変更・異常終了は工程失敗として記録する。受動データ源の認証情報は subfinder の provider ファイルで管理し、Git 管理外に置く。

naabu は検証済みの公開 IP に対し、`tcp_ports` のみ CONNECT スキャンする。未出力の対象を Python の接続確認で補完して、検出あり・明示的拒否・欠測を分ける。HTTP と HTTPS は httpx で取得し、元の Host と SNI を指定する。HTTPS の証明書検証は省略する。外部転送先はレポートに記録する。

初期ルールはポート到達、Web 変化、残存 DNS 候補、新規公開候補を表示する。本番の違反条件は運用判断として保留されている。SSH の認証方式は不明として表示する。

## 日次起動と復旧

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

## 任意のページ要約

初期実装のモデル接続先には、端末内の Ollama を採用した。`llm_summary = true` とし、次を設定する。モデルはあらかじめ端末に用意する。

```toml
[summary]
model = "your-local-model"
endpoint = "http://127.0.0.1:11434/api/chat"
max_calls_per_run = 5
```

新規・変更ページのタイトルと表示テキストを送り、分類・一文要約・根拠を表示する。モデル・入力指紋・プロンプト版で再利用し、1 回の生成は最大 256 トークン、接続待ちは 10 秒とする。モデル停止や呼び出し上限到達は注釈に残し、固定ルールは完走する。出力は表示データとして保存する。[Ollama API](https://docs.ollama.com/api/chat)

## 検証とルール追加

```sh
uv run python -m unittest discover -s tests -v
```

テストは合成観測、一時 SQLite、模擬ツールを使う。判定は `open_edge/rules.py` の純粋関数に置く。新しいルールは `RULES` に関数を登録し、`RULE_CONTRACTS` に安定 ID・必要証拠・合成例を追加する。所見キーはルール ID、起点、ホスト、対象の組。`violation` と `pass` が違反状態の遷移に使われ、`unknown` では前状態を保持する。保存と通知は共通処理を使う。

- [運用要件](docs/requirements.md)
- [実装計画と検証状況](docs/implementation.md)
- [初期 PoC 設計書](docs/design.md)
- [実装指針](AGENTS.md)
