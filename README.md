# open-edge

自社ドメインの公開状態を定期観測し、「どのホストが初めて見つかったか」「どのポートに到達できたか」「トップページが前回からどう変わったか」を実行別のHTMLで確認できるローカル運用向けのPoCです。観測時刻、判定に使った証拠、欠測理由をSQLiteに保存します。

自社環境への導入、cron登録、障害時の復旧手順は[設定と運用ガイド](docs/runbook.md)にまとめています。

Mac＋OrbStackを含むDocker環境で、公開イメージの取得から定期実行、コンテナ内のDB確認まで進めるには「[Docker Composeで運用する](docs/runbook.md#docker-composeで運用する)」を参照してください。

<a id="合成データで実行する"></a>

## サンプルデータでレポートを試す

デモには、架空のドメインで何が見つかったかを記録したサンプルデータが付属しています。自社ドメインを設定せずに、レポートの表示を確認できます。

Docker EngineとCompose v2があるLinux環境では、リポジトリ直下で以下を実行すると、
Pythonと観測ツールを含むイメージをビルドしてデモを試せます。初版はlinux/amd64用です。

```sh
mkdir -p data
export OPEN_EDGE_UID=$(id -u) OPEN_EDGE_GID=$(id -g)
docker compose build demo
docker compose run --rm demo
```

`data/demo/reports/index.html` をブラウザで開きます。SQLiteとHTMLはコンテナ終了後もホスト側に残ります。
デモはネットワークを無効にして実行します。自社環境の観測には以下のDocker用設定を使います。

```sh
cp -n config/docker.example.toml config/local.toml
# config/local.toml の domains を自社ドメインに変更してから実行
docker compose run --rm observe
```

設定ファイルは読み取り専用でマウントします。観測結果は `data/live/reports/index.html` から確認できます。
既存のlocal.tomlを使う場合、ツールのlockにはコンテナ内の `/app/config/tools.lock.json` を指定します。
cronでは同じユーザーでリポジトリに移動して `docker compose run --rm -T observe` を実行します。
UID/GIDが既定の1000と異なる場合はcronにも上記の環境変数を設定してください。
配布イメージを使う場合は `OPEN_EDGE_IMAGE=ghcr.io/dharmadoll/open-edge:<公開済みタグ>` を
exportし、ビルドの代わりに `docker compose pull demo` を実行します。

メンテナーがGitHub Releaseを公開すると、Actionsの **Publish container image** が
linux/amd64イメージをビルドし、デモのHTML・DBを確認してからリリースタグでGHCRへpushします。
手動公開はActions画面で同じワークフローを選び、masterから **Run workflow** を実行します。
手動時のタグは `sha-<コミットの完全なSHA>` です。公開ジョブはGitHub発行の短期トークンを使用します。
初回配布時にはGitHub Packages側のVisibilityをPublicに設定し、匿名でpullできることを確認してください。

### Pythonとuvで試す場合

Python 3.11以上とuvを用意し、リポジトリ直下で次の2回を順に実行します。付属データを使うので、自社ドメインや外部の観測ツールは不要です。

```sh
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day1.json --date 2026-01-01 --output data/demo
uv run python -m open_edge run --config fixtures/config.toml --fixture fixtures/day2-first.json --date 2026-01-02 --output data/demo
```

ブラウザで `data/demo/reports/index.html` を開き、1月2日の実行を選ぶと、初回のベースラインに続く判定と証拠を確認できます。管理者向けの通知は `data/demo/inbox/`、元の履歴は `data/demo/history.sqlite3` にあります。

## 自社ドメインで運用する

1. Linux環境にuvとProjectDiscoveryのsubfinder、dnsx、naabu、httpxを導入します。
2. [設定例](config/example.toml)を `config/local.toml` にコピーします。`domains` を自社の起点ドメインに置き換え、TCP・Webの対象ポートとツールのパスを設定します。
3. runbookの `tools-lock` 手順でツールの版とハッシュを固定し、次のバッチを手動実行します。実運用の出力先は `data/live` です。

```sh
sh scripts/run_batch.sh config/local.toml data/live
```

結果を確認したら、同じバッチをcronで日次または12時間ごとに起動します。実行中のログは `data/live/logs/`、終了後のレポートは `data/live/reports/index.html` から確認できます。起点・列挙結果・過去の対象を合わせたユニークホスト数が既定の1,000件を超えると、候補を保存してDNS以降を停止します（終了コード4）。

## 観測と判定

| ルール | レポートで確認できること |
|---|---|
| `EXPOSURE-001` | 初めて観測した名前、到達ポート、Webページ |
| `DNS-001` | CNAMEと参照先の応答から見た残存DNSの候補 |
| `TAKEOVER-001` | 自社で設定したサービスのCNAMEと設定不在時のHTTP応答を照合し、確認候補と過去の観測日を表示 |
| `PORT-001` | 設定したTCPポートへの到達。欠測は閉鎖と区別する |
| `WEB-001` | トップページの初観測と、タイトル・表示本文の抜粋に基づく変更 |

日次の判定対象は `config/local.toml` の `[rules]` で指定します。省略時は全ルールを適用します。たとえば `enabled = ["DNS-001", "WEB-001"]` なら、DNSとWebの判定を記録します。任意のローカルOllamaを有効にすると、固定ルールの判定に管理者向けの説明を添えられます。

観測は自社管理下の対象に限ります。パスワード試行と脆弱性の悪用は恒久的に禁止しています。[観測範囲と運用要件](docs/requirements.md)

## 気になるホストを再確認する

`RUN_ID` は実行別レポートのIDに置き換えます。たとえば、新しく見つかったホストのDNSを確認したいときは、目的に合わせて次のコマンドを使います。

| 目的 | `uv run python -m open_edge` に続けるコマンド |
|---|---|
| 指定回に初検出されたホストの保存済み証拠をDNSルールで読み直す | `reassess --output data/live --run-id RUN_ID --new-only --rule DNS-001` |
| 同じホストのDNSを今取り直し、新しい実行として保存する | `run --config config/local.toml --output data/live --new-from RUN_ID --rule DNS-001` |
| 当時の入力・ルールで判定が再現できるか検証する | `replay --output data/live --run-id RUN_ID` |

## 開発・調査

テストは `uv run python -m unittest discover -s tests -v` で実行します。合成観測、一時SQLite、模擬ツールを使います。

- [SQLiteスキーマとクエリ例](docs/database-schema.md)
- [実装計画と検証状況](docs/implementation.md)
- [定期観測バッチの進捗と計画](docs/batch-plan.md)
- [開発時の実装指針](AGENTS.md)
