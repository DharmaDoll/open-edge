# 初めて使う人の設定と運用ガイド

## Docker Composeで運用する

Docker環境では、この節で初回設定から定期実行まで進められます。以下はリポジトリ直下で実行します。MacではOrbStackを起動してください。配布イメージはLinux/amd64用で、Apple SiliconではOrbStackのIntelエミュレーションを使います。

### 初回設定と動作確認

1. ホストに出力先を作り、リポジトリ直下の `.env` に次の3項目を設定します。Composeが毎回このファイルを読むので、手動実行とcronで同じイメージ・ユーザーを使えます。以下のUID・GIDは例です。**端末で `id -u` と `id -g` を実行し、その数値を記入**してください。

   ```sh
   mkdir -p data
   id -u
   id -g
   ```

   ```dotenv
   OPEN_EDGE_IMAGE=ghcr.io/dharmadoll/open-edge@sha256:7b1f50956de29944836a9c4ba495bd008490735afdfcd6708fb2250fba645424
   OPEN_EDGE_UID=501
   OPEN_EDGE_GID=20
   ```

   上記は既存の配布イメージで使える値です。新しい版を使うときはGitHub Actions の **Publish container image** の実行サマリーにある完全な参照を `OPEN_EDGE_IMAGE` にコピーします。シェルで以前の値をexportしていた場合は `unset OPEN_EDGE_IMAGE` で解除してください。

2. 公開イメージを取得し、付属のサンプルでレポートを確認します。Macでは最後のコマンドでブラウザが開きます。

   ```sh
   docker compose pull demo
   docker compose run --rm demo
   open data/demo/reports/index.html
   ```

3. 自社向け設定を用意します。下記でコピーした `config/local.toml` を開き、`domains` を自社の起点ドメインに変更してください。既存設定がある場合は `[tools]` の `lock` が `/app/config/tools.lock.json` であることも確認します。

   ```sh
   cp -n config/docker.example.toml config/local.toml
   ```

   ドメインの追加、ルールの選択、観測前の設定確認は「[config/local.toml の書き方](#local-config)」を参照してください。

4. `observe` は自社向け設定を使って1回観測するサービスです。初回の結果を確認し、次回以降も同じ場所から起動します。

   ```sh
   docker compose run --rm observe
   open data/live/reports/index.html
   ```

### 配布元と構成部品を検証する

署名に対応した配布では、**Publish container image** の `attest` ジョブが成功したことを確認します。GitHub CLIにログインし、リポジトリ直下で次を実行します。`image` には配布サマリーの完全な参照を、`commit` には期待するリリースのソースコミット（40桁）を指定します。

```bash
image='ghcr.io/dharmadoll/open-edge@sha256:<対象digest>'
commit='<リリースのソースコミット>'
policy=(--repo DharmaDoll/open-edge --signer-workflow DharmaDoll/open-edge/.github/workflows/publish-image.yml --source-digest "$commit")
gh attestation verify "oci://$image" "${policy[@]}"
gh attestation verify "oci://$image" "${policy[@]}" --predicate-type https://spdx.dev/Document --format json > verified-sbom.json
jq -r '.[0].verificationResult.statement.predicate.packages[] | [.name, .versionInfo] | @tsv' verified-sbom.json
```

来歴証明とSBOM証明は同じイメージdigestを対象にGitHubへ登録します。この変更より前に公開したイメージには当時の署名はありません。`publish` 成功後に `attest` が失敗した場合は、配布担当者が失敗したジョブを再実行してから利用者に案内してください。

### 配布イメージの更新と切り戻し

更新前に現在の `OPEN_EDGE_IMAGE` を控えます。`.env` の値を新しい配布サマリーの参照に置き換え、`docker compose pull demo` と `docker compose run --rm demo` で確認します。次回の `observe` もこの参照を使います。切り戻す場合は控えた参照に戻して同じ手順を実行します。これはイメージの切り戻しで、履歴DBを過去の状態に戻す操作は含みません。

### 定期実行とリトライ

手動実行に成功したOSユーザーのcrontabに登録します。以下は毎日09:17の例です。作業ディレクトリとDockerのパスを実際の絶対パスに置換します（Dockerの場所は `command -v docker`）。12時間ごとなら時の欄を `9,21` にします。時刻はcronホストのタイムゾーンに従います。

```cron
17 9 * * * cd /srv/open-edge && /usr/local/bin/docker compose run --rm -T observe >> data/cron.log 2>&1
```

端末とDockerが稼働している間に実行できます。経過は `data/cron.log`、実行結果は `data/live/reports/index.html`、ローカル通知は `data/live/inbox/` で確認します。終了コード0は正常、1は部分欠測、2は失敗、3は先行実行中、4は候補数超過です。

- 一時障害やスリープで実行できなかった場合は、原因解消後に同じ `docker compose run --rm observe` で再観測します。新しい実行IDで保存され、前回の結果も残ります。
- コード3なら先行実行の終了を待ちます。コード4なら実行別HTMLで候補数と範囲を確認し、必要に応じて設定を見直します。
- HTMLや未配送通知の復旧は `docker compose run --rm observe report --output /data/live` で行えます。保存済みの観測を使います。

### コンテナへの入り方とDBの永続化

`--rm` は終了したコンテナを削除します。コンテナ内の `/data` はホストの `./data` に接続されているので、SQLite、HTML、通知はそのまま残ります。設定ファイルはホストの `config/local.toml` を読み取り専用でマウントしています。

実行後に中身を調べるには、同じ設定とデータをマウントしたシェルを起動します。次のDB照会は読み取り専用です。

```sh
docker compose run --rm --entrypoint sh observe
# ここからコンテナ内
python -c "import sqlite3; db = sqlite3.connect('file:/data/live/history.sqlite3?mode=ro', uri=True); print(db.execute('SELECT id, status FROM runs ORDER BY started DESC LIMIT 1').fetchone())"
exit
```

観測中のコンテナに入る場合は、別端末で `docker ps` を実行し、そのコンテナIDを指定して `docker exec -it <コンテナID> sh` を使います。ホストから直接見る場合は `sqlite3 -readonly data/live/history.sqlite3` です。デモのDBは `data/demo/history.sqlite3` にあります。[SQLiteスキーマと照会例](database-schema.md)

## Pythonとuvで運用する

定期実行の拡張計画と進捗は [バッチ実装計画](batch-plan.md) を参照してください。
バッチ入口として `sh scripts/run_batch.sh config/local.toml data/live` を利用できます。
起動時に表示される `Log:` のパスを別端末で `tail -f ログのパス` に渡すと、RUN ID、経過秒数、工程、候補数、保存件数、終了状態を追えます。30秒ごとに直近の進捗を再表示します。CLI直接実行では進捗は標準エラー、最終結果のJSONは標準出力に出ます。
ログは `data/live/logs/batch-*.log`。cronではuvの絶対パスを `OPEN_EDGE_UV` で指定します。
例（JST、日次）: `17 9 * * * OPEN_EDGE_UV=/usr/local/bin/uv /bin/sh /srv/open-edge/scripts/run_batch.sh`
12時間ごとなら時欄を `9,21` にします。旧run直接起動との重複登録は避けてください。

列挙・起点・過去対象を統合したユニークホスト数が既定1,000件を超えると、候補とHTMLを保存し、
DNS/TCP/Webを開始せず終了コード4で停止します。`[limits] discovery_stop_threshold = 1000`
で変更できます。`max_hosts`による切り捨てより先に判定します。列挙失敗時も後続観測を停止します。
上限内の全候補を検査する本番設定では `max_hosts` を省略してください。
確認後の当面の回復は、設定を明示変更して通常のrunで再観測します。工程再開はまだ未実装です。

自社ドメインを設定し、公開状態を手動で確認してから、cron で日次または12時間ごとに観測する手順です。保存された結果の調べ方と Agent への依頼例も載せています。

## 1. 実行環境を用意する

必要なのは、定刻に稼働する Linux 環境、Python 3.11 以上、uv、ProjectDiscovery の pdtm、このリポジトリです。導入は [uv 公式手順](https://docs.astral.sh/uv/getting-started/installation/) と [pdtm 公式手順](https://github.com/projectdiscovery/pdtm) を参照してください。

以下はリポジトリルートで実行します。`/srv/open-edge` と `/usr/local/bin/uv` は配置例です。実際の配置先と `command -v uv` の結果に置き換え、手動と cron を同じ OS アカウントで実行してください。

```sh
cd /srv/open-edge
uv sync --python 3.11
mkdir -p data/live data/pdtm/bin data/pdtm/xdg data/pdtm/work .cache/uv
printf '{}\n' > data/pdtm/config.yaml
XDG_CONFIG_HOME="$PWD/data/pdtm/xdg" pdtm -config "$PWD/data/pdtm/config.yaml" -bp "$PWD/data/pdtm/bin" -i subfinder,dnsx,naabu,httpx -duc -dc
```

この段階は環境準備とツールのダウンロードです。自社ドメインへの観測はまだ始まりません。subfinder が名前を列挙し、dnsx が DNS、naabu が TCP、httpx が Web を観測します。httpx は Python の同名パッケージではなく ProjectDiscovery のバイナリです。

レポートの表示を確認するには、READMEの「[サンプルデータでレポートを試す](../README.md#サンプルデータでレポートを試す)」を参照してください。デモの出力先は `data/demo/`、自社ドメインの観測結果の保存先は `data/live/` です。

<a id="local-config"></a>

## 2. config/local.toml の書き方

`config/local.toml` は、**どの自社ドメインを、どのポートで観測し、どのルールで判定するか**を決めるファイルです。リポジトリ直下で、使う環境に合わせて次のどちらかを一度実行します。`-n` は既存の設定を上書きしません。以後はコピー先を編集します。

| 実行環境 | 初回のコピー | ツールの場所 |
|---|---|---|
| Docker Compose（OrbStackを含む） | `cp -n config/docker.example.toml config/local.toml` | イメージに同梱。`[tools]` の `lock = "/app/config/tools.lock.json"` を使う |
| ホストのPython＋uv | `cp -n config/example.toml config/local.toml` | PATHにあるツールを使うか、下のPython用の例で実際の絶対パスを指定する |

### Dockerで最初の1回を実行する設定例

次はファイル1個分の例です。**最初の1回は `domains` を自社の起点に置き換えるだけ**で、Web向けの80・443番を観測できます。

```toml
domains = ["example.co.jp", "example.net"]
tcp_ports = [80, 443]
web_ports = [80, 443]

[tools]
lock = "/app/config/tools.lock.json"
```

- **ドメインを追加する**ときは、先頭の `domains` 配列に名前を追加します。URL・パス・ワイルドカードは付けません。起点の配下は列挙対象になるので、既知のホストをすべて並べる必要はありません。
- **22番へのTCP到達も調べる**ときは `tcp_ports = [22, 80, 443]` にします。`web_ports` は上のままです。
- **有効ルールを絞る**ときは、ファイル末尾に下の2行を追加します。この例では残存DNSとサービス設定不在の候補を判定します。`[rules]` を省略すると全ルール、`enabled = []` なら観測のみです。日次の通信範囲はポート設定で調整します。

```toml
[rules]
enabled = ["DNS-001", "TAKEOVER-001"]
```

**TOMLの配置に注意してください。** `domains`、`tcp_ports`、`web_ports`、`report_timezone` は最初のセクション見出しより前に書きます。`[tools]` の後に書いた行は、次の見出しまでツール設定として読まれます。既に `[rules]` や `[limits]` がある場合は、その中の値を編集します。

### 編集結果を観測前に確認する

使う環境に対応するコマンドを1つ実行します。open-edgeの設定読み込み処理を使って対象ドメイン・ポート・有効ルールを表示します。DNS問い合わせやポート接続は行いません。

```sh
# Docker Compose（運用するイメージを取得した後）
docker compose run --rm --entrypoint python observe -c 'from open_edge.model import Config; c = Config.load("/app/config/local.toml"); print("domains:", c.domains, "tcp:", c.tcp_ports, "web:", c.web_ports, "rules:", c.rules.get("enabled", "all"))'

# ホストのPython＋uv
uv run --no-sync python -c 'from open_edge.model import Config; c = Config.load("config/local.toml"); print("domains:", c.domains, "tcp:", c.tcp_ports, "web:", c.web_ports, "rules:", c.rules.get("enabled", "all"))'
```

表示例は `domains: ['example.co.jp', 'example.net'] tcp: [80, 443] web: [80, 443] rules: ['DNS-001', 'TAKEOVER-001']` です。想定と違ったら、編集したファイルとセクションの位置を確認します。WebポートがTCPポートに含まれていない場合やルールIDの誤記は読み込みエラーになります。バイナリとlockの照合は実行時に行います。

### Pythonでツールの場所や観測上限も指定する例

設定全体の例です。`your-company.example` は置換用なので、実際の自社ドメイン名に変更します。`https://` や URL パスは含めません。

```toml
domains = ["your-company.example"]
tcp_ports = [22, 80, 443]
web_ports = [80, 443]
report_timezone = "Asia/Tokyo"

[tools]
subfinder = "/srv/open-edge/data/pdtm/bin/subfinder"
dnsx = "/srv/open-edge/data/pdtm/bin/dnsx"
naabu = "/srv/open-edge/data/pdtm/bin/naabu"
httpx = "/srv/open-edge/data/pdtm/bin/httpx"
lock = "config/tools.lock.json"
work_dir = "/srv/open-edge/data/pdtm/work"
# provider_config = "/srv/open-edge/config/subfinder-provider.yaml"

[limits]
discovery_stop_threshold = 1000
timeout = 10
process_timeout = 600
rate = 5
concurrency = 2
ip_interval_ms = 100
```

| 設定 | 決めること |
|---|---|
| `domains` | 起点ドメイン。複数指定可能。起点・列挙された配下名・過去に観測した配下名を対象とする |
| `tcp_ports` | 接続を確認するポート。空配列で TCP と Web の観測を停止 |
| `web_ports` | TCP 到達後にトップページを取得するポート。`tcp_ports` に含まれる80・443・8080・8443のみ指定可能。HTTP は80・8080、HTTPS は443・8443 |
| `report_timezone` | 対象日と表示のタイムゾーン。cron の発火時刻は変更しない |
| `discovery_stop_threshold` | 検査前に停止する候補数の閾値。既定は1,000。起点・今回の列挙・過去対象を統合したユニークホスト数が1,001件以上なら、候補を保存してDNS以降を全体停止 |
| `max_hosts` | 実際にDNS・TCP・Webを確認するホスト数の上限。例：100なら起点を優先して最大100件を検査し、残りは省略・部分欠測として記録。省略すると件数ゲート内の全候補が対象 |
| `timeout` | 1回の接続や応答を待つ時間（秒）。例：10なら待ち時間の指定は10秒。詳細な適用は各ツールに従う |
| `process_timeout` | 外部ツールを1回起動したときの制限時間（秒）。例：600なら最大10分。複数工程を含むバッチ全体の期限ではない |
| `rate` | **1秒あたり**の処理開始・要求の上限。例：5なら毎秒5件を指定。各ツールと内部スケジューラに適用され、バッチ全体の実通信数を厳密に毎秒5件とするものではない |
| `concurrency` | TCP・Webの内部スケジューラが同時に進める作業数の上限。例：2なら条件を満たすIP別作業を最大2つ並行実行。対象の条件により直列になる（下記参照） |
| `ip_interval_ms` | 同じIPで前の作業が終わってから次を始めるまでの最低間隔（ミリ秒）。例：100なら最低0.1秒空ける |

### 件数・速度・並列数の考え方

`discovery_stop_threshold` は「多すぎたら後続検査を全体停止」、`max_hosts` は「指定件数だけ検査して残りを省略」です。
上の設定例は、1,000件以下なら全件検査し、1,001件以上なら停止する本番向けの例です。
`max_hosts`も指定した場合は、件数ゲートを先に判定します。上限は複数起点を合わせた実行全体に適用されます。

並列アクセスを調整する項目は `concurrency` ですが、現行実装ではすべての列挙ホストを並列化するわけではありません。
`domains` に明示したホストで、接続対象の公開IPが1つだけの場合にIP別の並列処理候補になります。
同じIPの名前は同じ作業列にまとめ、複数IPを持つホストや列挙された配下名は直列処理します。
直列対象とIPを共有する場合も、そのIPは並列処理の対象から外れます。
したがって `concurrency = 2` は「必ず2ホストへ同時アクセスする」という保証ではありません。DNS工程の並列数もこの設定では制御しません。

`rate` は1秒あたりの開始頻度、`concurrency` は同時進行数です。例えば `rate = 5` なら内部スケジューラは
作業開始を最低0.2秒間隔にし、`concurrency = 2` なら並列対象の作業を最大2つまで同時に進めます。
同じIPへの待ち時間には `ip_interval_ms` も適用します。数値を上げると常に速くなるとは限りません。
すべてのlimits項目は正の整数で指定します。

認証が必要な列挙元を使う場合は subfinder の provider ファイルを別途用意し、`provider_config` にパスを指定します。認証値をこの TOML に直接書かず、provider ファイルは Git 管理外かつ限定したアクセス権で保管してください。

### 許可したポート以外の公開を検出する

`tcp_ports` は接続確認するポートです。`[[port_policies]]` はその結果を評価する設定で、指定しても検査先は増えません。例えば22番と443番を観測し、通常は443番だけ、管理ホストでは両方を許可する場合は、先頭に `tcp_ports = [22, 443]`、`web_ports = [443]` を設定し、次を末尾に追加します。

```toml
[[port_policies]]
domain = "example.co.jp"
allowed_ports = [443]

[[port_policies]]
host = "admin.example.co.jp"
allowed_ports = [22, 443]
```

個別ホストが最優先で、次に一致する最も具体的なドメイン（その名前自身と配下）を適用します。空の許可リストは「すべてのポート公開を禁止」です。該当する設定がないホストは通常どおり観測します。有効ルールを限定する場合は `rules.enabled` に `PORT-POLICY-001` を追加してください。許可外の接続成功はレポートの「違反」に記録し、欠測や観測行の不在では過去の違反を解消しません。

### HTTPS証明書の確認

`TLS-001` は `web_ports` に指定した443・8443番について、TCP接続に成功した公開IPごとにTLS接続を1回行います。SNIと証明書の名前検証には選定したホスト名を使います。明示的にルールを選択する場合は `rules.enabled` に `TLS-001` を追加してください。

実行別HTMLの「TLS証明書」で結果を確認します。期限切れ・ホスト名不一致・信頼チェーンの検証失敗は違反、有効期限まで30日以内は更新の確認候補、タイムアウトやハンドシェイク中断は欠測です。信頼の基準は実行環境のCAストアです。検証失敗時にはOpenSSLが最初に返した理由を記録します。

### 有効にするルールの扱い

`TAKEOVER-001` は同じ実行のCNAMEとトップページの応答を照合します。Zendeskは追加設定なしで識別します。同一実行のCNAMEが `zendesk.com` またはその配下なら、自社ホストの本文抜粋に閉鎖を示す文言があるかを大文字・小文字を区別せず照合します。通常ページならサービス識別のみ、固有文言があればHTTPステータスに関係なく確認候補です。参照元は[固定版の公式定義](https://github.com/projectdiscovery/nuclei-templates/blob/3c29bfc0cbceae06014a38c2baa2936b981f0038/http/takeovers/zendesk-takeover.yaml)です。追加通信は不要です。

独自条件では、利用サービスが設定不在時に返すことを管理者が確認した条件を、設定ファイルのトップレベルに追加します。
以下は架空のサービスの例です。ルールを明示選択している場合は `rules.enabled` にも追加します。

```toml
[[takeover_profiles]]
suffix = "hosting.example"
status = 404
title = "Hosting configuration"
message = "No site configured for this hostname"
```

参照先のDNSラベル境界、ステータス、タイトル完全一致、本文抜粋の部分一致を要求します。
サービス固有条件を設定しなくても、登録ドメインのいずれにも属さないCNAMEとHTTP 404がそろえば弱い候補として表示します。404だけならWeb観測に記録します。初回も確認候補とし、同じURL・参照先・条件の
有効な過去判定があれば、通常応答からの変化と観測日数を表示します。欠測日は数えません。
権利取得の可否は判定しません。参照先NXDOMAINの履歴は別途 DNS-001 を確認してください。

日次の判定対象は `config/local.toml` で指定できます。省略時は全ルール、空配列は観測のみです。

```toml
[rules]
enabled = ["DNS-001", "WEB-001"]
```

実行別HTMLから対象の実行IDを選び、以下の `RUN_ID` を置換してください。
保存済み証拠だけで、その回に初検出されたホストをDNSルールで再判定する例です。結果は標準出力のJSONです。

```sh
uv run --no-sync python -m open_edge reassess --output data/live --run-id RUN_ID --new-only --rule DNS-001
```

同じホストの現在のDNSを取り直す場合は次を使います。元の実行IDを繰り返し指定でき、毎回新しい実行IDに保存します。

```sh
uv run --no-sync python -m open_edge run --config config/local.toml --output data/live --new-from RUN_ID --rule DNS-001
```

新規対象は、指定回にsubfinderで発見し、それ以前の履歴に同じ起点・名前の発見記録がないホストです。
手動の `--rule` は繰り返し指定でき、その回の設定を上書きします。日次観測は設定ポート通りに実行します。
対象指定の再観測ではDNSだけならTCP/Webを省き、Web判定では前提のDNS・TCPも実行します。
除外したルールの所見は保持します。再判定結果が空の場合は証拠の有無を確認してください。

| ルール | 表示内容 | 利用者が設定できる範囲 |
|---|---|---|
| `PORT-001` | TCP 到達結果。22番の到達から SSH 認証方式は断定しない | `tcp_ports` |
| `WEB-001` | ページの初観測・内容変更 | `web_ports`。空配列で Web 観測を停止 |
| `DNS-001` | CNAME と参照先の証拠に基づく残存候補 | 起点は `domains` |
| `EXPOSURE-001` | 初めて観測した名前・到達ポート・ページ | 各観測結果へ自動適用 |

観測を停止しても過去の所見は自動解消しません。`TEST-001` は合成入力専用です。判定の契約は [運用要件](requirements.md) にあります。

## 3. 固定と初回実行

まず設定したバイナリの版・SHA256・パスを記録します。ツール更新は手動で行い、新しいロックを検証して切り替えます。毎回ロックを作り直す必要はありません。

```sh
uv run --no-sync python -m open_edge tools-lock --config config/local.toml --output config/tools.lock.json
```

ドメイン・ポート・負荷設定を確認したら、次のコマンドで実観測を開始します。CLIの入口は `python -m open_edge run`、ログを残す定期実行用入口は冒頭の `scripts/run_batch.sh` です。

```sh
uv run --no-sync python -m open_edge run --config config/local.toml --output data/live
```

終了時に実行 ID、終了コード、実行別 HTML の場所が出力されます。初回はベースラインになります。2回目以降も同じ出力先を使って履歴を引き継ぎます。通常は `--date` を指定せず、実際の観測日を使ってください。

## 4. 経過と結果を見る

| 見たいもの | 確認先 |
|---|---|
| 実行中のエラー・終了結果 | 手動なら起動した端末、cron なら `data/cron.log` |
| プロセスが動いているか | `pgrep -af 'python.*-m open_edge run'`。出力先も照合する |
| ドメイン別の一覧 | `data/live/reports/index.html` をブラウザで開く |
| 日別の一覧 | `data/live/reports/days/index.html` |
| ある日の各実行 | `data/live/reports/days/YYYY-MM-DD.html` |
| 観測・判定と証拠 | `data/live/reports/runs/<実行ID>.html` |
| 管理者の受信箱 | `data/live/inbox/`。日次通知は `daily-YYYY-MM-DD.html` |
| 詳細な履歴 | `data/live/history.sqlite3`。[SQLite スキーマ](database-schema.md) を読んでから参照 |

進捗率や工程開始を逐次表示する画面・ログは未実装です。ログが無出力でも停止とは限りません。DB には列挙・DNS、TCP、Web の完了境界で保存されます。HTML は完了・回復時に生成するため、前回の結果を今回の経過と取り違えないよう観測時刻を確認してください。

通知は端末内の HTML ファイルで、メール・チャット送信ではありません。12時間運用では日次通知を最新結果で更新しますが、その日の各実行は日別索引に残ります。朝夕の片方だけが未実行かを自動表示する機能はありません。

| `run` の終了コード | 意味 | 確認すること |
|---|---|---|
| 0 | 正常完了 | 日次通知のリンクと観測時刻 |
| 1 | 部分欠測 | 工程結果・上限超過・未観測範囲 |
| 2 | 入力・実行・保存・表示の失敗 | ログの理由 |
| 3 | 同じ出力先で先行実行中 | 先行プロセスとその結果 |

## 5. cron に登録する

手動実行ができてから、同じ利用者の crontab に登録します。次のコマンドで uv の場所、ホストの時刻、既存登録を確認してください。

```sh
command -v uv
date '+%Z %z'
crontab -l
crontab -e
```

以下は **cron の実行環境が JST** の例です。UTC のホストなら09:17 JSTは00:17 UTC、21:17 JSTは12:17 UTCに読み替えます。`report_timezone` や実行コマンド内の `TZ` だけでは cron の発火時刻は変わりません。

日次の場合：

```cron
17 9 * * * cd /srv/open-edge && UV_CACHE_DIR=/srv/open-edge/.cache/uv /usr/local/bin/uv run --no-sync python -m open_edge run --config config/local.toml --output data/live >> /srv/open-edge/data/cron.log 2>&1
```

12時間ごとの場合は、上の行を次の1行に置き換えます。両方を登録しないでください。

```cron
17 9,21 * * * cd /srv/open-edge && UV_CACHE_DIR=/srv/open-edge/.cache/uv /usr/local/bin/uv run --no-sync python -m open_edge run --config config/local.toml --output data/live >> /srv/open-edge/data/cron.log 2>&1
```

対話シェルの初期化ファイルを前提にせず、uv とツールが設定したパスから動くようにします。`data/` とキャッシュへの書き込み権限も事前に確認してください。登録後は予定時刻にログと新しい実行が増えたことを確認します。

```sh
tail -n 100 data/cron.log
```

ログは追記され続けるので、保持期間とローテーションを運用側で設定します。通常の cron は端末停止中の予定を埋め合わせません。未実行に気付いたら手動で現在の観測を行い、過去日付の結果として埋めないでください。次回時刻まで処理が終わらない場合は、対象数と負荷上限を見直します。

## 6. 保存済みデータを調べるシナリオ

以下は新たな外部観測を行わない調査です。DB 参照前に [SQLite スキーマ](database-schema.md) を読み、sqlite3 CLI を用意します。値の意味と旧形式の制約も同資料に従います。

### 共通準備

リポジトリルートから読み取り専用で開き、実行一覧から調べたい実行 ID を選びます。日付だけで選ぶと同日の再実行を混同するので、ID を指定してください。

```sh
sqlite3 -readonly data/live/history.sqlite3
```

sqlite3 の対話画面で以下を実行します。時刻は DB 保存時の UTC です。

```sql
.headers on
.mode column
SELECT id, day, started, ended, status
FROM runs ORDER BY started DESC LIMIT 10;
.parameter init
.parameter set :run_id '調べたい実行ID'
.parameter set :root '自社の起点ドメイン'
```

`調べたい実行ID` と `自社の起点ドメイン` は実際の値に置き換えます。以降の SQL はこの対話画面で実行し、終了時は `.quit` を入力します。0件だった場合は、ID・起点の指定と該当工程の成否を先に確認してください。

### S1 今回列挙したホストと累積一覧を知る

**目的:** 今回 subfinder が返した候補と、過去を含む登録済みホストを区別する。

```sql
SELECT host, observed_at,
       json_extract(data, '$.evidence.sources') AS providers
FROM observations
WHERE run_id=:run_id AND root=:root AND kind='discovery'
  AND json_extract(data, '$.source')='subfinder'
ORDER BY host;

SELECT host FROM hosts WHERE root=:root ORDER BY host;
```

**読み方:** 前者は今回の列挙結果、後者は累積一覧。列挙された名前だけでは DNS 解決・TCP 到達・現在の存在を保証しません。

**Agent への依頼例:** 「保存済みデータだけで、実行 ID ○○ の起点ドメイン配下の列挙件数と取得元を教えて。累積件数とは分けて。」

### S2 どのホストまで観測したかを確認する

**目的:** 候補のうち DNS・TCP・Web の対象に選ばれた名前と、省略・未記録を区別する。

```sql
SELECT json_extract(data, '$.evidence.selected') AS selected,
       count(*) AS hosts
FROM observations
WHERE run_id=:run_id AND root=:root AND kind='discovery'
GROUP BY json_extract(data, '$.evidence.selected');

SELECT d.host, json_extract(n.data, '$.evidence.public_ips') AS public_ips
FROM observations d
LEFT JOIN observations n
 ON n.run_id=d.run_id AND n.root=d.root AND n.host=d.host AND n.kind='dns'
WHERE d.run_id=:run_id AND d.root=:root AND d.kind='discovery'
 AND json_extract(d.data, '$.evidence.selected')=1
ORDER BY d.host;
```

**読み方:** `selected=1` は後続の観測対象、0は省略、NULLは旧履歴などで選定情報が未記録です。対象に選ばれていても DNS・TCP・Web の成功は保証しません。public_ips は接続対象の候補で、到達の証拠ではありません。

**Agent への依頼例:** 「最新実行の対象数・省略数・選定不明数を教えて。上限超過と DNS 欠測も区別して。」

### S3 到達したポートをホスト別に知る

**目的:** 観測で接続成功が確認されたホスト・ポートを取り出す。

```sql
SELECT host, target AS port, observed_at,
       json_extract(data, '$.evidence.checks') AS checks
FROM observations
WHERE run_id=:run_id AND root=:root AND kind='tcp'
 AND json_extract(data, '$.result')='open'
ORDER BY host, CAST(target AS INTEGER);
```

**読み方:** その時点の接続成功です。新しい履歴では成功だけを個別保存するため、行がないポートを閉鎖と判断できません。共有 IP への到達は個別サービスの所有・公開意図を確定せず、22番の到達も SSH の認証方式を示しません。

**Agent への依頼例:** 「実行 ID ○○ で到達したポートをホスト別に一覧にして。非掲載ポートを閉鎖とは扱わないで。」

### S4 Web の変更と残存 DNS の候補を確認する

**目的:** 管理者が確認すべきページの変化と残存 CNAME 候補を探す。

```sql
SELECT json_extract(data, '$.rule') AS rule,
       json_extract(data, '$.host') AS host,
       json_extract(data, '$.target') AS target,
       json_extract(data, '$.detail') AS detail,
       json_extract(data, '$.evidence') AS evidence_ids,
       json_extract(data, '$.data') AS details
FROM evaluations
WHERE run_id=:run_id AND json_extract(data, '$.root')=:root
 AND (
   (json_extract(data, '$.rule')='WEB-001'
    AND json_extract(data, '$.data.changed')=1
    AND json_extract(data, '$.verdict')!='unknown')
   OR
   (json_extract(data, '$.rule')='DNS-001'
    AND json_extract(data, '$.verdict')='review')
 )
ORDER BY rule, host, target;
```

**読み方:** Web の初観測も変更として含まれます。証拠 ID を実行別 HTML で確認し、過去の証拠と比較してください。DNS 候補は乗っ取り可能性の確定ではありません。0件でも、その工程が欠測していないか確認します。

**Agent への依頼例:** 「Web の初観測と変更、残存 DNS 候補を保存済み証拠付きで説明して。違反とは断定しないで。」

### S5 部分失敗と進捗を切り分ける

**目的:** 保存が完了した工程と、失敗・省略の理由を確認する。

```sql
SELECT name, status, json_extract(data, '$.reason') AS reason,
       json_extract(data, '$.host_port_counts') AS tcp_counts
FROM sources WHERE run_id=:run_id ORDER BY id;

SELECT kind, count(*) AS observations
FROM observations WHERE run_id=:run_id GROUP BY kind;
```

**読み方:** 工程記録と観測件数は実行全体の値です。起点が複数なら全起点分を含みます。実行中はまだ保存されていない工程もあるため、行がないことだけで失敗と判断しません。ツールが終了コード0でも対象の応答が揃わず部分欠測になる場合があります。

**Agent への依頼例:** 「最新実行で保存済みなのはどの工程までか、失敗と上限による省略を分けて確認して。再実行や DB 変更はしないで。」

### S6 当時の判定を再検証する

**目的:** 保存された観測・過去状態・評価日から、当時の判定を再現できるか確認する。`<実行ID>` は実際の値に置き換えます。

```sh
uv run --no-sync python -m open_edge replay --output data/live --run-id <実行ID>
```

**読み方:** 同じルール版で `matches_saved: true` と終了コード0なら一致、不一致なら1、入力のない旧履歴やルール版相違等は2です。読み取り専用で、ネットワーク・LLM・通知・DB 更新は実行しません。

**Agent への依頼例:** 「実行 ID ○○ を replay で検証して。不一致なら保存済み入力とルール版を調べ、理由を説明して。」

### 将来 skill にする際の単位

S1〜S6 はそれぞれ独立した候補です。繰り返し利用して有効性を確認したものから、目的、必要入力（出力先・実行 ID・起点）、読み取り専用の制約、出力形式、0件・旧形式・欠測時の扱い、合成データでの検証例をセットで切り出します。現時点では skill の作成・インストールは行っていません。

## 7. 失敗したときの最小手順

| 状況 | 対応 |
|---|---|
| 起動記録がない | crontab、cron の稼働状況、時刻、絶対パス、権限を確認。修正後に初回と同じ run コマンドを実行 |
| 観測が部分失敗・中断 | ログと S5 で原因確認。解消後に同じ run コマンドで全体を再観測。新しい ID になり元の履歴は残る |
| 上限超過による欠測 | max_hosts と対象数を確認。同じ設定での再試行だけでは解消しない |
| HTML・未配送通知の失敗 | 下記 report で保存済み結果を再出力 |
| 重複起動 | 先行処理の終了を待つ。.lock を削除して解除しない |
| DB エラー・容量不足 | crontab の該当行を一時的に無効化し、実行中プロセスも確認。DB と付随ファイルを保全して調査 |

HTML と未配送通知は、既存 DB を確認してから復旧します。

```sh
test -f data/live/history.sqlite3 && uv run --no-sync python -m open_edge report --output data/live --through "$(TZ=Asia/Tokyo date +%F)"
```

report はネットワークや LLM を呼ばず、HTML を再生成して未配送通知を処理します。DB の回復・出力・配送状態は更新します。配送済み通知を手で削除した場合は通常再生成されないため、受信箱もバックアップ対象にしてください。

現行 CLI に途中工程だけの再開や自動リトライはありません。DB の復元が必要ならスキーマ資料を確認し、変更前に整合したバックアップを取得します。空 DB での初期化は復旧の代用になりません。

## 8. 対話する開発・運用 Agent の使い方

Agent には設定確認、S1〜S6 の調査、結果の説明、改善作業を依頼できます。「この PJ の保存済みデータだけ」「読み取り専用」「外部アクセスなし」と指定すると、現在の公開情報を取り直す依頼との違いが明確になります。

設定確認の例は「config/local.toml で対象ドメイン、観測ポート、有効なルール ID を確認して」。再判定の例は「実行 ID ○○ で初検出されたホストについて、保存済み証拠だけで DNS-001 を再判定して」です。

Agent が DB を扱う前にはスキーマ資料を読みます。新しい観測・設定変更・DB 変更を依頼するときは対象と目的を指定してください。パスワード試行と脆弱性の悪用は行いません。共有するログ・設定からはユーザー名・個人の絶対パス・認証情報を除いてください。

## 関連資料

- [README](../README.md)：導入、サンプルデータを使ったデモ、ツール更新。
- [運用要件](requirements.md)：観測対象、判定、通知、禁止事項。
- [SQLite スキーマ](database-schema.md)：保存済み証拠を調べるときの入口。
- [実装計画](implementation.md)：実装済み範囲と検証状況。

### 配布前のイメージ検査

メンテナーは **Publish container image** の実行画面で `trivy-image-report` を取得できます。`trivy-report.json` はOSパッケージとアプリケーション依存関係の全検出一覧、`trivy-summary.txt` は修正版のあるCriticalと同梱ツール4本の解析状況です。`not analyzed` は依存パッケージ一覧を確認できなかったことを示します。

修正版のあるCriticalが見つかった場合は、該当するベースイメージまたは同梱ツールを更新して再実行します。検査自体の失敗でも配布は停止します。レポート生成前に失敗した場合は、検査ステップのログでDB取得やイメージ読み取りのエラーを確認してください。

### cronバッチのSlack失敗通知

ホストで `sh scripts/run_batch.sh config/local.toml data/live` を使う場合、cronの実行環境に `OPEN_EDGE_SLACK_WEBHOOK_URL` を設定すると通知が有効になります。Slack Incoming WebhookのURLは秘密情報として管理し、リポジトリには保存しないでください。直接の `docker compose run` やCLI実行はこのバッチを通りません。

終了コード1・4は部分失敗として、特定できた欠測工程を通知します。設定エラーなどDB作成前の異常終了も実行失敗として通知します。正常終了と二重起動によるスキップ（3）は通知対象外です。一時エラーは最大3回試行し、通知の成否にかかわらずバッチ本来の終了コードを返します。同じログの通知成功は隣の `.slack` ファイルに記録します。送信後に応答が失われた場合は再送で重複する可能性があります。cron自体が起動しなかった日は外部監視で確認してください。
