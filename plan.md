# RUN別の静的Viewer 実装チェックリスト

対象は[Viewer仕様書](docs/proposals/static-viewer.md)の初版。後続課題は仕様書で管理する。

## 1. ドメインからRUNを選び、列挙候補を見る

- [x] [保存形式](docs/database-schema.md)を確認し、合成観測と一時SQLiteで、同日に2回実行したレポートを生成するテストを用意する。
- [x] トップにドメイン一覧を表示し、ドメイン別ページからRUNを開けるようにする。日別索引にも開始時刻・状態・RUN IDを表示する。
- [x] RUN別ページの先頭に列挙表を作る。起点・ホスト順に1組1行で並べ、取得元と選定状態を表示する。
- [x] 同日の別RUNが混ざらず、上限停止の候補と旧履歴の選定不明が残ることをテストする。部分失敗時も一覧から工程結果を開けるようにする。

## 2. ルール別の判定から証拠を開く

- [x] 当時の有効ルールから目次と表を生成する。有効ルールが特定できない旧RUNでは、保存済み判定のルールIDを使う。
- [x] 保存済みのホスト・対象・判定・理由を表示し、現在および過去の証拠番号を該当RUNの観測アンカーにリンクする。
- [x] 複数ルール、判定記録なし、欠測の表示と、証拠リンク先のファイル・アンカーをテストする。

## 3. 列ごとに絞り込む

- [x] 列名付きの検索欄を設ける。選定・判定は選択式、他の列は前後空白と大文字小文字を無視した部分一致とする。
- [x] 固定JavaScriptで表ごとに条件をAND適用し、表示件数と全件数を更新する。検索一致なしと元データなしを区別し、クリアで全行に戻す。
- [x] 観測文字列をエスケープし、RUNページのCSPで固定スクリプトのハッシュだけを許可する。JavaScript無効時も表とリンクを使えるようにする。

## 4. 完了を確認する

- [x] 実ブラウザでローカルHTMLを開く自動テストを追加する。2列の同時検索、0件表示、解除、証拠への移動、タグを含む文字列の表示を確認する。
- [x] 既存・追加テストを全件実行し、すべて成功することを確認する。
- [x] 変更したPython・JavaScriptのLintエラーが0件であることを確認し、テストとLintの再実行コマンドを記録する。

## 検証コマンド

リポジトリのルートで実行する。ブラウザテスト用のPythonには Selenium 4、端末にはChromiumと対応するChromeDriverが必要。

```sh
uv run --offline python -m unittest discover -s tests
/usr/bin/python3 -m unittest discover -s tests/browser
ruff check open_edge/report.py open_edge/viewer.py tests/browser/test_viewer.py
eslint --no-eslintrc -c tests/browser/eslint.json open_edge/viewer.js
```

検証環境ではシステムPythonにSeleniumを導入済み。LintはRuff 0.12.2とESLint 6.4.0で確認。
