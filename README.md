# behavops

Linux ホストの **ログ** と **プロセスの起動** を見張り、怪しい動きと、普段と違う動きを Slack に知らせる常駐ツール。
Rust の単一バイナリで、root ではなく、読み取りの権限だけを持つ専用のユーザーで動く。

- **規則による検出**: Web サーバーがシェルを起動した、`/tmp` のプログラムが動いた、失敗が続いた接続元から SSH に入られた、
  監視が止められた、など。入れた日から働く
- **普段との違い**: 初めの 7 日で「ユーザー・親プロセス・実行ファイル」の組と SSH の接続元を覚え、その後は初めて見るものを知らせる
- **短いコマンドも見逃しにくい**: `/proc` の定期的な走査ではなく、カーネルの監査イベント (Linux audit) を受け取る
- **うるさくしない**: 同じ検出は 1 時間に 1 回、重大度の低いものは 1 時間ごとに 1 通にまとめ、1 時間の通数にも上限がある
- **なくしにくい**: 検出は journal にも書く。Slack に送れないときは溜めておき (200 通まで)、後で送り直す。
  1 時間以内に繰り返した同じ検出は、次に知らせるときに回数だけを載せる

見つけて知らせるだけで、プロセスを止めたり通信を遮断したりはしない。個人が作った非公式のツールで、Slack とは関係がない。

## 必要なもの

- systemd と journald のある Linux (x86_64 / arm64)。Ubuntu / Debian と RHEL 系を想定
  - 常駐まで確かめたのは Ubuntu 26.04 (x86_64) だけ。Rocky Linux 8・9・10 は、CI でのビルドと記録の読み直しだけを確かめている
- audit のユーザー空間のツール (`apt install auditd` / `dnf install audit`)
- Slack の [Incoming Webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
- ビルドするなら Rust 1.94.1 以上と C のコンパイラ

## インストール

```sh
cargo build --release --locked
sudo ./install.sh
sudoedit /etc/behavops/secrets.env      # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
sudo sh -c 'set -a; . /etc/behavops/secrets.env; behavops check && behavops test-notify'
sudo systemctl enable --now behavops
```

`install.sh` は、全てのプロセスの起動を記録する監査ルール (`/etc/audit/rules.d/50-behavops.rules`) を足す。
**auditd が動いていると `/var/log/audit/audit.log` の量が増える**。起動の多いホストでは、`/etc/audit/auditd.conf` の
`max_log_file` と `num_logs` で、残る期間が足りるかを確かめる。

| パス | 内容 |
|---|---|
| `/usr/local/bin/behavops` | 本体 |
| `/etc/behavops/config.yaml` | 設定 ([例](config/behavops.example.yaml)。例は既定値) |
| `/etc/behavops/secrets.env` | Slack の Webhook URL (0600) |
| `/etc/audit/rules.d/50-behavops.rules` | 監査ルール |
| `/var/lib/behavops/state.db` | 覚えた動き、送る前の通知、ログを読んだ位置 |

### 止める・外す

```sh
sudo systemctl disable --now behavops                 # 止める (通知もすぐに止まる)
sudo rm /etc/audit/rules.d/50-behavops.rules && sudo augenrules --load
sudo rm -r /etc/systemd/system/behavops.service /usr/local/bin/behavops /etc/behavops /var/lib/private/behavops /var/lib/behavops
sudo systemctl daemon-reload
```

## 使い方

```sh
behavops rules                           # 規則の一覧
sudo behavops run --dry-run              # 送らずに、送る内容を表示しながら見張る (状態も変えない)
sudo behavops replay /var/log/audit/audit.log        # 過去の記録を規則にかける。通知はしない
sudo journalctl -o json --since -7d > j.json && behavops replay j.json
sudo behavops baseline                   # 覚えた普段の動き
sudo systemctl stop behavops && sudo behavops baseline --reset   # 学習をやり直す
```

通知とログの 1 件ずつに `[本番]` か `[試験]` (dry-run・test-notify など) が付く。

## 規則

| id | 重大度 | 内容 |
|---|---|---|
| `server-shell` | CRITICAL | サーバーのプロセスがシェルを起動した |
| `reverse-shell` | CRITICAL | 外から操作するシェル (リバースシェル) の形のコマンド |
| `memfd-exec` | HIGH | ファイルのない (メモリ上の) プログラムの実行 |
| `defense-tamper` | HIGH | 監視・防御の仕組みを止める操作 |
| `setuid-chmod` | HIGH | setuid を付ける操作 |
| `crypto-miner` | HIGH | 暗号資産の採掘の形のコマンド |
| `tmp-exec` | MEDIUM | 一時ディレクトリにあるプログラムの実行 |
| `download-pipe` | MEDIUM | ダウンロードしたものをそのままシェルで実行 |
| `shadow-read` | MEDIUM | パスワードのハッシュのファイルを読む操作 |
| `module-load` | MEDIUM | insmod によるカーネルモジュールの読み込み |
| `first-seen-process` | LOW | 普段は見ないプロセスの起動 |
| `ssh-login-after-failures` | HIGH | 失敗が続いた接続元からの SSH ログイン成功 |
| `ssh-root-login` | MEDIUM | root での SSH ログイン |
| `ssh-new-source` | MEDIUM | 初めての接続元からの SSH ログイン |
| `ssh-bruteforce` | LOW | SSH ログインの失敗が続いている |
| `sudo-not-allowed` | HIGH | sudo を許されていないユーザーの sudo |
| `auth-failures` | MEDIUM | sudo / su の認証の失敗が続いている |
| `privileged-group` | HIGH | 特権のあるグループへのユーザーの追加 |
| `user-added` | MEDIUM | ユーザーの作成 |
| `password-changed` | MEDIUM | パスワードの変更 |
| `crontab-changed` | LOW | crontab の変更 |
| `kernel-taint` | MEDIUM | 署名のない、またはツリー外のカーネルモジュールの初めての読み込み |

- `tmp-exec` は、サービス用のユーザー (uid 1〜999) なら HIGH になる
- `first-seen-process`・`ssh-new-source`・`kernel-taint` は、学習の期間が終わってから働く
- `server-shell` で見る親は nginx・Apache・PHP-FPM・PostgreSQL・MySQL・Redis など。Java や Node.js のサーバーは開発の道具と
  見分けられないので入れていない。`detection.extra_server_parents` に足す

正しい動きが検出されるときは、`exceptions` に条件と理由を書く。

```yaml
exceptions:
  - rule: server-shell
    parent: postgres
    args: "sh -c /usr/local/bin/archive-wal *"
    reason: WAL のアーカイブ
```

## 見つけられないもの

侵入検知の 1 つの層であり、これだけで安全になるものではない。

- **root を取られた後**: root は behavops も監査ルールも止められる。止める操作は `defense-tamper` として送ろうとするが、間に合う保証はない。
  大事なホストでは、ログを別のホストにも送る
- **新しいプロセスを起動しない動き**: 動いているプロセスの中だけで行われる攻撃、ファイルの書き換え、通信の中身
- **学習中の侵入**: 学習の期間にあった動きは普段のものとして覚える。終わったら `behavops baseline` で確かめる
- **規則に合わせた言い換え**: 引数を見る規則は、書き方を変えれば避けられる
- 1 時間以内に、同じユーザー・親プロセス・場所から続けて起きた `tmp-exec` は、別のプログラムでも 1 件にまとまることがある。
  逆に、`mktemp` のランダムな名前の場所で動くテストやビルドは、まとまらずに何度も知らせることがある (`exceptions` で除ける)
- 起動が多すぎて監査イベントを取りこぼしたとき。このときは取りこぼしたことを知らせる

## 外へ送る内容とデータの扱い

送信先は、設定した Slack の Webhook だけ。通知には、ホスト名・ユーザー名・接続元の IP アドレス・実行ファイルと作業ディレクトリのパス・
コマンドの引数・ログの行が含まれる。

- パスワードやトークンらしいものは、ログ・DB・通知に書く前に伏せる。**形で見分けているので完全ではない**。
  引数を一切載せないなら `notify.show_args: false` (ログの行に含まれるコマンドは残る)
- 状態 DB には、ユーザー名・プロセス名・パス・接続元を 90 日 (`learning.forget_after`) 残す。引数が入るのは送る前の通知だけ
- **自分が管理するホストだけで使う**。ほかの人が使うホストでは、コマンドや接続元を記録することと目的を、先に利用者に知らせる。
  職場で使うなら、個人情報保護委員会の
  [従業者のモニタリングの留意点](https://www.ppc.go.jp/all_faq_index/faq1-q5-7/) を確かめる
- 作者には何も送られない。利用状況の収集もしない

## 開発

[CONTRIBUTING.md](CONTRIBUTING.md)、設計の判断は [docs/adr](docs/adr/README.md)、脆弱性の報告は [SECURITY.md](SECURITY.md)。

## ライセンス

[Apache-2.0](LICENSE)
