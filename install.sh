#!/bin/sh
# behavops をこのホストに入れる (再実行で更新。設定は残す)。サービスは始めない。
#   sudo ./install.sh                  # target/release/behavops を使う。なければ cargo でビルドする
#   sudo ./install.sh path/to/behavops # ビルド済みのバイナリを使う
set -eu
cd "$(dirname "$0")"

[ "$(id -u)" = 0 ] || { echo "root で実行する (sudo ./install.sh)" >&2; exit 1; }
for c in systemctl journalctl; do
  command -v "$c" >/dev/null 2>&1 || { echo "$c がない (systemd が要る)" >&2; exit 1; }
done
for c in auditctl augenrules; do
  command -v "$c" >/dev/null 2>&1 || {
    echo "$c がない。先に入れる: apt install auditd / dnf install audit" >&2
    exit 1
  }
done

bin=${1:-target/release/behavops}
if [ ! -x "$bin" ]; then
  [ $# -eq 0 ] || { echo "実行できない: $bin" >&2; exit 1; }
  # root でビルドしない。リポジトリの持ち主でビルドする
  owner=$(stat -c %U .)
  [ "$owner" != root ] || { echo "先に一般ユーザーで cargo build --release --locked を実行する" >&2; exit 1; }
  echo "cargo build --release ($owner) ..."
  sudo -u "$owner" -H sh -lc 'cargo build --release --locked'
fi

install -m 0755 -o root -g root "$bin" /usr/local/bin/behavops
install -d -m 0755 /etc/behavops
# 設定に秘密は入らない。専用のユーザーが読めるように 0644 にする
[ -e /etc/behavops/config.yaml ] || install -m 0644 config/behavops.example.yaml /etc/behavops/config.yaml
if [ ! -e /etc/behavops/secrets.env ]; then
  (umask 077 && printf '# Slack Incoming Webhook の URL\nSLACK_WEBHOOK_URL=\n' > /etc/behavops/secrets.env)
fi
chmod 0600 /etc/behavops/secrets.env

install -m 0640 audit/50-behavops.rules /etc/audit/rules.d/50-behavops.rules
if auditctl -s | grep -q '^enabled 2'; then
  echo "注意: 監査ルールが固定 (-e 2) されている。次に再起動するまで新しい規則は効かない" >&2
else
  augenrules --load >/dev/null || echo "注意: 監査ルールの読み込みで失敗があった。auditctl -l で確かめる" >&2
fi
if auditctl -l | grep -Eq -- '^-a (never,task|task,never)'; then
  echo "注意: 「-a never,task」の規則があり、プロセスの起動が記録されない。/etc/audit/rules.d から外す" >&2
fi

install -m 0644 systemd/behavops.service /etc/systemd/system/behavops.service
systemctl daemon-reload

/usr/local/bin/behavops --version
cat <<'MSG'

次の手順:
  sudoedit /etc/behavops/secrets.env                 # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
  sudo sh -c 'set -a; . /etc/behavops/secrets.env; behavops check && behavops test-notify'
  sudo systemctl enable --now behavops
  journalctl -u behavops -f
更新したときは: sudo systemctl restart behavops
MSG
