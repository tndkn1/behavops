# 変更を提案するには

脆弱性は [非公開の報告手順](SECURITY.md) に従ってください。不具合には、OS、behavops の版、期待した動作と実際の動作を添えてください。
実環境のログ、ホスト名、IP アドレス、通知は添付せず、架空の値で再現してください。

main から作業ブランチを作り、変更の目的と確認方法を PR に書いてください。不具合は、まず失敗するテストを足します。
規則には、当たる例と当たらない例 (`tests/rules.rs`) が要ります。設計の判断は [ADR](docs/adr/README.md) に残します。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
