# 0005. SBOM と CBOM を CI で作る

- 状態: 採用
- 日付: 2027-01-01

## 背景

公開するツールとして、組み込んでいる依存と暗号を利用者が確かめられるようにする。

## 決定

- SBOM は cargo-cyclonedx で CycloneDX 1.6 の JSON を作り、CI の成果物に残す
- CBOM は `scripts/cbom.py` に暗号の使い方を手で書いて作る。暗号のクレートの版が `VERIFIED` と違えば CI を止める。
  表は、同じ依存 (ureq・rustls・aws-lc-rs) を使う cacheops のものを写した
- 依存の脆弱性は cargo-audit、コミットの秘密は gitleaks で見る

## 検討した他の案

- CBOM を道具で自動で作る: 依存の中の暗号の使い方 (スイートや鍵交換) は Cargo のメタデータから分からない

## 結果

- 暗号のクレートを更新する PR は、表を確かめ直すまで CI が通らない
