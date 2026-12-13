# open-edge

自社ドメインの公開状態を定期観測し、「どのホストが初めて見つかったか」「どのポートに到達できたか」「トップページが前回からどう変わったか」を実行別のHTMLで確認できるローカル運用向けのPoCです。観測時刻、判定に使った証拠、欠測理由をSQLiteに保存します。

自社環境への導入、cron登録、障害時の復旧手順は[設定と運用ガイド](docs/runbook.md)にまとめています。

Mac＋OrbStackを含むDocker環境で、公開イメージの取得から定期実行、コンテナ内のDB確認まで進めるには「[Docker Composeで運用する](docs/runbook.md#docker-composeで運用する)」を参照してください。

## Design Philosophy

open-edgeは、攻撃者が利用可能な公開情報を起点として、組織の外部公開資産と潜在的なリスクを継続的に観測する。

- 内部の特権情報に依存しない
- 資産の網羅的な事前登録を要求しない
- 攻撃者の偵察活動を低侵襲かつ継続的に再現する
- 推測と観測事実を明確に区別する
- 欠測を安全な状態とみなさない
- 検出結果を具体的な是正活動につなげる

すべての資産を把握することではなく、外部から発見可能な攻撃機会を早期に把握し、縮小することを目的とする。

### 資産の種類によって情報源を使い分ける

外部から見える状態は公開情報とopen-edgeの観測で確認する。将来、CSPM（クラウドのセキュリティ設定を把握する仕組み）と連携する場合は、自社ドメインからたどれない資産を補う情報源として使う。以下は情報源の選び方で、CSPM連携とGitHub検索は今後の拡張候補である。

| 対象 | 推奨する情報源 | 理由 |
|---|---|---|
| サブドメイン | subfinder・公開DNS・証明書透明性（CT）ログ | 外部の第三者でも発見できるホスト名を収集できる |
| DNSレコード | 外部からのDNS問い合わせ | 問い合わせ時点で外部に返される値を確認できる |
| 公開IP | CSPM | 自社ドメインのDNSに紐づかないクラウド資産も把握できる |
| クラウド固有の公開URL | CSPM | 自社ドメインからたどれないサービスのURLを把握できる |
| 公開ポート | open-edge | 観測地点から実際に接続できたポートを確認できる |
| Webページ | open-edge | 外部から取得できるステータス、タイトル、本文抜粋を確認できる |
| サブドメインテイクオーバーの候補 | open-edge | DNSの参照先とHTTP応答から、設定が残存している可能性を評価できる |
| 公開リポジトリ | GitHub検索 | 組織に関連する公開リポジトリを第三者と同じ条件で探せる |

### 発見経路を区別する

将来CSPMの資産一覧を取り込む場合も、資産ごとに発見元と観測日時を保持する。以下は架空の例で、○はその経路で確認できたこと、×は照合時点の取得結果に含まれなかったことを示す。取得に失敗した場合は「欠測」として区別する。

| 資産（架空） | 外部からの発見 | CSPM | 読み方 |
|---|---|---|---|
| `api.example.com` | ○ | ○ | 外部から発見でき、CSPMにも登録されている |
| `dev.example.com` | ○ | × | CSPMの収集範囲と、このホストの管理元を確認する |
| `203.0.113.10` | × | ○ | CSPMが把握し、今回の外部観測では発見できなかったIP |
| `old.example.com` | ○ | × | 残存DNSや外部SaaSの利用が考えられる。参照先と応答、利用状況を確認する |
| `203.0.113.20` | ○ | ○ | 両方の情報源で把握したIP。ポートの到達性は接続結果で確認する |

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
配布イメージを使う場合は `OPEN_EDGE_IMAGE=ghcr.io/dharmadoll/open-edge@sha256:<配布サマリーの64桁の値>` を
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

ブラウザで `data/demo/reports/index.html` を開き、ドメイン一覧から `example.test` を選びます。1月2日の実行を開くと、初回のベースラインに続く判定と証拠を確認できます。管理者向けの通知は `data/demo/inbox/`、元の履歴は `data/demo/history.sqlite3` にあります。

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
| `TAKEOVER-001` | 外部CNAMEと404を弱い候補として記録。サービス固有の応答に一致した場合は根拠の文言も表示 |
| `TLS-001` | HTTPS証明書の有効期限・名前・信頼チェーンを確認 |
| `PORT-POLICY-001` | ホスト・ドメイン別の公開方針に照らし、許可外のTCPポートへの接続成功を違反として記録 |
| `PORT-001` | 設定したTCPポートへの到達。欠測は閉鎖と区別する |
| `WEB-001` | トップページの初観測と、タイトル・表示本文の抜粋に基づく変更 |

日次の判定対象は `config/local.toml` の `[rules]` で指定します。省略時は全ルールを適用します。たとえば `enabled = ["DNS-001", "WEB-001"]` なら、DNSとWebの判定を記録します。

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
