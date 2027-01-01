# behavops

Linux ホストのログとプロセスの起動を見張り、Slack に知らせる Rust の単一バイナリ。

- 試験: `cargo test` (外へ接続しない。Slack は 127.0.0.1 の偽のサーバー)。`cargo clippy --all-targets` の警告は 0、整形は `cargo fmt`
- 規則を足す・変えるときは `src/detect.rs` の `RULES`、`tests/rules.rs` の当たる例と当たらない例、README の表を同じコミットで直す
  (例のない規則と、README にない規則は試験で落ちる)
- 外から来た文字列 (引数・ログ・パス) は `util::redact` と `util::clean` を通してから、ログ・DB・通知に出す
- journal の `SYSLOG_IDENTIFIER` は誰でも名乗れる。送り手は `_` で始まる項目で確かめる (ADR 0004)
- 本番・試験の印は `notify::render` と `util::Logger` だけで付ける (ADR 0006)
- 設定は `deny_unknown_fields`。項目を足したら `config/behavops.example.yaml` に既定値で書く (試験で確かめている)
- 暗号のクレートを上げたら、`scripts/cbom.py` の表と `VERIFIED` を、その版のソースで確かめて直す (ADR 0005)
- 実環境のログ・ホスト名・IP アドレス・ユーザー名をコミットしない。例には 192.0.2.0/24 と alice を使う
- 設計上の判断は `docs/adr/` に同じコミットで残す。書き方は `docs/adr/README.md`
