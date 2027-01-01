//! 検出: 組み込みの規則と、普段の動きとの違い (ADR 0002)

use crate::audit::Exec;
use crate::config::{CompiledException, Config, dur};
use crate::journal::LogEntry;
use crate::util::{basename, clean, glob, redact};
use anyhow::Result;
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
}

const fn rule(id: &'static str, severity: Severity, title: &'static str) -> Rule {
    Rule { id, severity, title }
}

/// 全ての規則。README の表と同じ内容 (試験で確かめている)
pub const RULES: &[Rule] = &[
    rule("server-shell", Severity::Critical, "サーバーのプロセスがシェルを起動した"),
    rule("reverse-shell", Severity::Critical, "外から操作するシェル (リバースシェル) の形のコマンド"),
    rule("memfd-exec", Severity::High, "ファイルのない (メモリ上の) プログラムの実行"),
    rule("defense-tamper", Severity::High, "監視・防御の仕組みを止める操作"),
    rule("setuid-chmod", Severity::High, "setuid を付ける操作"),
    rule("crypto-miner", Severity::High, "暗号資産の採掘の形のコマンド"),
    rule("tmp-exec", Severity::Medium, "一時ディレクトリにあるプログラムの実行"),
    rule("download-pipe", Severity::Medium, "ダウンロードしたものをそのままシェルで実行"),
    rule("shadow-read", Severity::Medium, "パスワードのハッシュのファイルを読む操作"),
    rule("module-load", Severity::Medium, "insmod によるカーネルモジュールの読み込み"),
    rule("first-seen-process", Severity::Low, "普段は見ないプロセスの起動"),
    rule("ssh-login-after-failures", Severity::High, "失敗が続いた接続元からの SSH ログイン成功"),
    rule("ssh-root-login", Severity::Medium, "root での SSH ログイン"),
    rule("ssh-new-source", Severity::Medium, "初めての接続元からの SSH ログイン"),
    rule("ssh-bruteforce", Severity::Low, "SSH ログインの失敗が続いている"),
    rule("sudo-not-allowed", Severity::High, "sudo を許されていないユーザーの sudo"),
    rule("auth-failures", Severity::Medium, "sudo / su の認証の失敗が続いている"),
    rule("privileged-group", Severity::High, "特権のあるグループへのユーザーの追加"),
    rule("user-added", Severity::Medium, "ユーザーの作成"),
    rule("password-changed", Severity::Medium, "パスワードの変更"),
    rule("crontab-changed", Severity::Low, "crontab の変更"),
    rule("kernel-taint", Severity::Medium, "署名のない、またはツリー外のカーネルモジュールの初めての読み込み"),
];

fn rule_of(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).expect("RULES にある id")
}

/// 1 件の検出。表示する文字列は、伏せ字と制御文字の除去を済ませてある
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub ts: i64,
    pub fields: Vec<(&'static str, String)>,
    /// 同じ検出かどうかを決める鍵
    pub key: String,
    /// 前に知らせてから、まとめて抑えた回数
    pub suppressed: u32,
}

/// 普段の動きの一覧
#[derive(Debug, Default)]
pub struct Baseline {
    /// 鍵 → (初めて見た時刻, 最後に見た時刻)
    pub seen: HashMap<String, (i64, i64)>,
    pub dirty: Vec<String>,
    /// この時刻までは覚えるだけで、知らせない
    pub learn_until: i64,
}

/// 一覧の上限。超えたら新しいものを覚えず、毎回知らせる側に倒す
pub const MAX_BASELINE: usize = 50_000;
/// 最後に見た時刻を書き直す間隔
const TOUCH_EVERY: i64 = 3600;

impl Baseline {
    /// 覚えて、知らせるべき初めての動きなら true
    fn is_new(&mut self, key: &str, ts: i64) -> bool {
        if let Some((_, last)) = self.seen.get_mut(key) {
            if ts - *last >= TOUCH_EVERY {
                *last = ts;
                self.dirty.push(key.to_string());
            }
            return false;
        }
        if self.seen.len() < MAX_BASELINE {
            self.seen.insert(key.to_string(), (ts, ts));
            self.dirty.push(key.to_string());
        }
        ts >= self.learn_until
    }
}

/// uid → ユーザー名
#[derive(Default)]
struct Users {
    names: HashMap<u32, String>,
    loaded: i64,
}

impl Users {
    fn name(&mut self, uid: u32, now: i64) -> String {
        if !self.names.contains_key(&uid) && (now - self.loaded).abs() >= 60 {
            self.loaded = now;
            let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
            self.names = text
                .lines()
                .filter_map(|l| {
                    let mut f = l.split(':');
                    let name = f.next()?;
                    Some((f.nth(1)?.parse().ok()?, name.to_string()))
                })
                .collect();
        }
        self.names.get(&uid).cloned().unwrap_or_else(|| format!("uid={uid}"))
    }
}

const MAX_PROCS: usize = 50_000;
const MAX_COUNTERS: usize = 10_000;

/// 時間内の回数を、鍵 (接続元やユーザー) ごとに数える
#[derive(Default)]
struct Counter {
    hits: HashMap<String, VecDeque<i64>>,
}

impl Counter {
    fn add(&mut self, key: &str, ts: i64, window: i64) -> usize {
        if self.hits.len() >= MAX_COUNTERS && !self.hits.contains_key(key) {
            self.hits.retain(|_, q| q.back().is_some_and(|t| ts - t <= window));
            if self.hits.len() >= MAX_COUNTERS {
                self.hits.clear();
            }
        }
        let q = self.hits.entry(key.to_string()).or_default();
        if q.len() >= 1000 {
            q.pop_front();
        }
        q.push_back(ts);
        self.count(key, ts, window)
    }

    fn count(&mut self, key: &str, ts: i64, window: i64) -> usize {
        let Some(q) = self.hits.get_mut(key) else { return 0 };
        while q.front().is_some_and(|t| ts - t > window) {
            q.pop_front();
        }
        q.len()
    }
}

pub struct Detector {
    disabled: Vec<String>,
    exceptions: Vec<CompiledException>,
    server_parents: Vec<Regex>,
    window: i64,
    failures: usize,
    show_args: bool,
    /// 起動した後の動いているプロセスを /proc で調べる。記録を読み直すときは使わない
    live: bool,
    pub baseline: Baseline,
    users: Users,
    /// pid → (comm, exe)
    procs: HashMap<u32, (String, String)>,
    ssh_fail: Counter,
    auth_fail: Counter,
}

/// 外から接続を受けるサーバー。シェルを起動することは普通ない
const SERVER_PARENTS: &[&str] = &[
    "nginx",
    "apache2",
    "httpd",
    "lighttpd",
    "caddy",
    "php-fpm*",
    "php-cgi*",
    "postgres",
    "mysqld",
    "mariadbd",
    "redis-server",
    "valkey-server",
    "mongod",
    "memcached",
    "named",
    "vsftpd",
    "proftpd",
    "dovecot",
    "exim4",
];
const SHELLS: &[&str] = &["sh", "bash", "rbash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "tcsh", "csh", "busybox"];
const TMP_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];
const PRIVILEGED_GROUPS: &[&str] =
    &["root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow", "kmem"];
const GUARDS: &str = "auditd|rsyslog|syslog-ng|systemd-journald|behavops|wazuh-\\w+|falco\\S*|fail2ban|apparmor|ufw|firewalld|nftables|crowdsec|clamav-\\S+|sysmon|osqueryd";

macro_rules! re {
    ($name:ident, $p:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($p).expect("組み込みの正規表現"));
    };
}
re!(DEV_TCP, r"/dev/(?:tcp|udp)/\S+/\d+");
// 接続先と入出力をつなぐ形。`</dev/tcp/host/port` や `exec 3<>...; cat <&3` は死活の確認でよく使われるので当てない
re!(SHELL_IO, r"(?:>&|&>)\s*/dev/(?:tcp|udp)/|\b0[<>]&|\s-i\b|while read.*[<>]&");
re!(SOCKET_SHELL, r"(?s)socket.*(?:pty\.spawn|dup2|/bin/(?:ba|da|z)?sh|exec\b)");
re!(DOWNLOAD_PIPE, r"\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|da|z|k)?sh\b");
re!(GUARD_UNIT, &format!(r"^(?:{GUARDS})(?:\.(?:service|socket))?$"));
re!(NORMALIZE_HEX, r"[0-9a-f]{12,}");
re!(NORMALIZE_NUM, r"[0-9]+");
re!(SSH_ACCEPTED, r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: .*)?$");
re!(SSH_FAILED, r"^Failed \S+ for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$");
re!(SSH_INVALID, r"^Invalid user (.*) from (\S+) port \d+$");
re!(PAM_FAIL, r"^pam_\w+\((?:sudo|su)[\w-]*:auth\): authentication failure;.*?\bruser=(\S*)");
re!(SUDO_DENIED, r"^\s*(\S+) : (?:\(?command not allowed\)?|user NOT in sudoers|user NOT authorized on host)");
re!(NEW_USER, r"^new user: name=([^,]+), UID=(\d+)");
re!(ADD_GROUP, r"^add '([^']+)' to group '([^']+)'");
re!(GPASSWD_ADD, r"^user (\S+) added by \S+ to group (\S+)");
re!(PW_CHANGED, r"password changed for (\S+)");
re!(CRONTAB, r"^\((\S+)\) (?:REPLACE|DELETE|END EDIT) \((\S+)\)");

/// 版や一時的な名前の違いで別の動きに見えないよう、数字と長い 16 進をまとめる
fn normalize(s: &str) -> String {
    let t = NORMALIZE_HEX.replace_all(s, "#");
    NORMALIZE_NUM.replace_all(&t, "#").into_owned()
}

/// chmod のモードが setuid を付けるか (`4755`・`u+s`・`u+rwxs,go+rx`)。setgid だけなら対象外
fn sets_setuid(mode: &str) -> bool {
    if mode.len() >= 4 && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return mode.as_bytes()[mode.len() - 4] >= b'4';
    }
    mode.split(',').any(|c| {
        let Some(i) = c.find(['+', '=']) else { return false };
        let (who, perm) = (&c[..i], &c[i + 1..]);
        who.chars().all(|c| "ugoa".contains(c))
            && (who.is_empty() || who.contains(['u', 'a']))
            && perm.chars().all(|c| "rwxXstugo+-=".contains(c))
            && perm.contains('s')
    })
}

/// 重複とみなす範囲。一時ディレクトリでのテストやビルドは、ランダムな名前のものを次々に動かす。重大度が上がるもの
/// (サービス用のユーザー) でなければ、どの一時ディレクトリかまでで見る (ADR 0008)
fn dedupe_target(id: &str, severity: Severity, e: &Exec) -> String {
    if id != "tmp-exec" {
        return normalize(&e.exe);
    }
    let dir_of = |p: &str| TMP_DIRS.iter().find(|d| p.starts_with(**d)).copied();
    let hit =
        std::iter::once(e.exe.as_str()).chain(e.argv.iter().map(String::as_str)).find_map(|p| Some((p, dir_of(p)?)));
    match hit {
        Some((path, _)) if severity > rule_of(id).severity => normalize(path),
        Some((_, dir)) => dir.to_string(),
        None => normalize(&e.exe),
    }
}

/// IPv6 は /64 までで同じ接続元とみなす (端末が下位を変えるため)
fn source_net(ip: &str) -> String {
    match ip.parse::<std::net::Ipv6Addr>() {
        Ok(v6) if v6.to_ipv4_mapped().is_none() => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        _ => ip.to_string(),
    }
}

/// 例外の条件と照らす値 (伏せ字にする前のもの)
type Attrs<'a> = [(&'a str, &'a str)];

impl Detector {
    pub fn new(cfg: &Config, baseline: Baseline, live: bool) -> Result<Detector> {
        let extra = cfg.detection.extra_server_parents.iter().map(String::as_str);
        Ok(Detector {
            disabled: cfg.detection.disable.clone(),
            exceptions: cfg.compiled_exceptions()?,
            server_parents: SERVER_PARENTS.iter().copied().chain(extra).map(glob).collect::<Result<_>>()?,
            window: dur(&cfg.detection.auth_window).as_secs() as i64,
            failures: cfg.detection.auth_failures,
            show_args: cfg.notify.show_args,
            live,
            baseline,
            users: Users::default(),
            procs: HashMap::new(),
            ssh_fail: Counter::default(),
            auth_fail: Counter::default(),
        })
    }

    fn allowed(&self, rule: &str, attrs: &Attrs) -> bool {
        !self.disabled.iter().any(|d| d == rule)
            && !self.exceptions.iter().any(|e| {
                e.rule == rule && e.conds.iter().all(|(k, re)| attrs.iter().any(|(n, v)| n == k && re.is_match(v)))
            })
    }

    /// 親プロセスの (comm, exe)。exe は起動を見ていなければ空
    fn parent(&self, ppid: u32) -> (String, String) {
        let known = self.procs.get(&ppid);
        if self.live
            && let Ok(c) = std::fs::read_to_string(format!("/proc/{ppid}/comm"))
        {
            let c = c.trim_end().to_string();
            // pid が使い回されて別のプロセスになっていたら、覚えている exe は使わない
            let exe = known.filter(|(k, _)| *k == c).map(|(_, e)| e.clone()).unwrap_or_default();
            return (c, exe);
        }
        known.cloned().unwrap_or_else(|| ("?".into(), String::new()))
    }

    pub fn exec(&mut self, e: &Exec) -> Option<Finding> {
        let (pcomm, pexe) = self.parent(e.ppid);
        if self.procs.len() >= MAX_PROCS {
            self.procs.clear();
        }
        self.procs.insert(e.pid, (e.comm.clone(), e.exe.clone()));

        let user = self.users.name(e.uid, e.ts);
        let args = e.argv.join(" ");
        let attrs: &Attrs = &[("exe", &e.exe), ("parent", &pcomm), ("user", &user), ("args", &args)];

        let hits = self.exec_rules(e, &args, &pcomm, &pexe);
        let hit = hits.iter().find(|(id, _)| self.allowed(id, attrs)).copied();
        let (id, severity) = match hit {
            Some(h) => h,
            // 規則に当たる動きは、例外にしたものも含めて「普段の動き」として覚えない
            None if !hits.is_empty() => return None,
            None => {
                let key = format!("exec|{user}|{}|{}", normalize(&pcomm), normalize(&e.exe));
                let id = "first-seen-process";
                if !self.baseline.is_new(&key, e.ts) || !self.allowed(id, attrs) {
                    return None;
                }
                (id, rule_of(id).severity)
            }
        };
        let mut who = user.clone();
        if let Some(a) = e.auid.filter(|a| *a != e.uid) {
            who += &format!(" (ログインは {})", self.users.name(a, e.ts));
        }
        if e.euid != e.uid {
            who += &format!(" (実効 {})", self.users.name(e.euid, e.ts));
        }
        let parent = if pexe.is_empty() { pcomm.clone() } else { format!("{pcomm} ({pexe})") };
        let mut fields = vec![("実行", clean(&e.exe, 200))];
        if self.show_args {
            fields.push(("引数", clean(&redact(&args), 400)));
        }
        fields.push(("親", format!("{} pid={}", clean(&parent, 200), e.ppid)));
        fields.push(("ユーザー", clean(&who, 200)));
        fields.push(("場所", format!("{} pid={}", clean(&e.cwd, 200), e.pid)));
        Some(Finding {
            rule: id,
            severity,
            title: rule_of(id).title,
            ts: e.ts,
            fields,
            key: format!("{id}|{user}|{}|{}", normalize(&pcomm), dedupe_target(id, severity, e)),
            suppressed: 0,
        })
    }

    /// 当たった規則を、重大度の高い順に返す
    fn exec_rules(&self, e: &Exec, args: &str, pcomm: &str, pexe: &str) -> Vec<(&'static str, Severity)> {
        let base = basename(e.exe.trim_end_matches(" (deleted)"));
        let arg0 = e.argv.first().map(|a| basename(a)).unwrap_or_default();
        let is = |names: &[&str]| names.contains(&base) || names.contains(&arg0);
        let rest = e.argv.get(1..).unwrap_or_default();
        let has = |a: &str| rest.iter().any(|x| x == a);
        // `-ne` のようにまとめた短いオプションも見る
        let short = |c: char| {
            rest.iter().any(|a| {
                a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].chars().all(|x| x.is_ascii_alphabetic())
                    && a.contains(c)
            })
        };
        let shell = is(SHELLS);
        let interp = ["python", "perl", "ruby", "php", "node", "lua"].iter().any(|i| base.starts_with(i));
        let mut out = vec![];

        let from_server =
            self.server_parents.iter().any(|r| r.is_match(pcomm) || (!pexe.is_empty() && r.is_match(basename(pexe))));
        if shell && from_server {
            out.push("server-shell");
        }
        if (shell && DEV_TCP.is_match(args) && SHELL_IO.is_match(args))
            || (is(&["nc", "ncat", "netcat", "nc.traditional"])
                && (short('e') || has("--exec") || has("--sh-exec") || (is(&["ncat", "nc.traditional"]) && short('c'))))
            || (is(&["socat", "socat1"]) && {
                let l = args.to_ascii_lowercase();
                (l.contains("exec:") || l.contains("system:")) && (l.contains("tcp") || l.contains("openssl"))
            })
            || (interp && SOCKET_SHELL.is_match(args) && (short('c') || short('e') || short('r')))
        {
            out.push("reverse-shell");
        }
        // runc はコンテナを起動するたびに、自分の写しをメモリ上に作って動かす
        if e.exe.starts_with("/memfd:") && !e.exe.starts_with("/memfd:runc_cloned:") {
            out.push("memfd-exec");
        }
        if self.is_tamper(e, rest, &is, &has) {
            out.push("defense-tamper");
        }
        if is(&["chmod"]) && rest.iter().filter(|a| !a.starts_with("--")).any(|a| sets_setuid(a)) {
            out.push("setuid-chmod");
        }
        if args.contains("stratum+") && !is(&["grep", "rg"]) || is(&["xmrig", "minerd", "cpuminer"]) {
            out.push("crypto-miner");
        }
        let in_tmp = |p: &str| TMP_DIRS.iter().any(|d| p.starts_with(d));
        let script = (shell || interp).then(|| rest.iter().find(|a| !a.starts_with('-'))).flatten();
        if in_tmp(&e.exe) || script.is_some_and(|s| in_tmp(s)) {
            out.push("tmp-exec");
        }
        if shell && has("-c") && DOWNLOAD_PIPE.is_match(args) {
            out.push("download-pipe");
        }
        if is(&[
            "cat", "cp", "less", "more", "head", "tail", "grep", "base64", "xxd", "tar", "scp", "rsync", "dd",
            "strings",
        ]) && rest
            .iter()
            .any(|a| matches!(a.trim_start_matches("if="), "/etc/shadow" | "/etc/shadow-" | "/etc/gshadow"))
        {
            out.push("shadow-read");
        }
        if is(&["insmod"]) {
            out.push("module-load");
        }
        // サービス用のユーザーが一時ディレクトリのものを動かすのは、侵入の後によくある形
        let service_user = (1..1000).contains(&e.uid);
        let mut out: Vec<(&'static str, Severity)> = out
            .into_iter()
            .map(|id| (id, if id == "tmp-exec" && service_user { Severity::High } else { rule_of(id).severity }))
            .collect();
        out.sort_by_key(|(_, s)| std::cmp::Reverse(*s));
        out
    }

    fn is_tamper(&self, e: &Exec, rest: &[String], is: &dyn Fn(&[&str]) -> bool, has: &dyn Fn(&str) -> bool) -> bool {
        let guard = || rest.iter().any(|a| GUARD_UNIT.is_match(a));
        let stops = ["stop", "disable", "mask", "kill"].iter().any(|v| has(v));
        (is(&["systemctl", "service"]) && stops && guard())
            || (is(&["pkill", "killall"]) && guard())
            || (is(&["auditctl"]) && (has("-D") || rest.windows(2).any(|w| w[0] == "-e" && w[1] == "0") || has("-e0")))
            || (is(&["setenforce"]) && (has("0") || has("Permissive") || has("permissive")))
            || (is(&["ufw"]) && has("disable"))
            || (is(&["rm", "shred", "truncate", "unlink"])
                && e.uid == 0
                && rest.iter().any(|a| {
                    [
                        "/var/log/audit",
                        "/var/log/auth.log",
                        "/var/log/secure",
                        "/var/log/syslog",
                        "/var/log/messages",
                        "/var/log/wtmp",
                        "/var/log/btmp",
                        "/var/log/journal",
                    ]
                    .iter()
                    .any(|p| a.trim_end_matches('/') == *p || a.starts_with(&format!("{p}/")))
                }))
    }

    pub fn log(&mut self, l: &LogEntry) -> Option<Finding> {
        if !l.trusted {
            return None;
        }
        let m = l.message.as_str();
        match l.ident.as_str() {
            "sshd" | "sshd-session" | "sshd-auth" => self.ssh(l),
            "sudo" | "sudo-rs" | "su" => {
                if let Some(c) = SUDO_DENIED.captures(m) {
                    return self.log_finding("sudo-not-allowed", l, &c[1], "", &c[1]);
                }
                let c = PAM_FAIL.captures(m)?;
                let user = if c[1].is_empty() { "?" } else { &c[1] };
                let n = self.auth_fail.add(user, l.ts, self.window);
                (n >= self.failures).then(|| self.log_finding("auth-failures", l, user, "", user)).flatten()
            }
            "useradd" => {
                if let Some(c) = NEW_USER.captures(m) {
                    return self.log_finding("user-added", l, &c[1], "", m);
                }
                self.group_add(l)
            }
            "usermod" | "groupmod" | "gpasswd" => self.group_add(l),
            "passwd" | "chpasswd" => {
                let c = PW_CHANGED.captures(m)?;
                self.log_finding("password-changed", l, &c[1], "", &c[1])
            }
            "crontab" => {
                let c = CRONTAB.captures(m)?;
                self.log_finding("crontab-changed", l, &c[1], "", m)
            }
            // ドライバー (nvidia など) は起動のたびに同じものを出すので、初めて見るものだけを知らせる
            "kernel" if m.contains("module verification failed") || m.contains("loading out-of-tree module") => {
                let new = self.baseline.is_new(&format!("kmod|{}", normalize(&clean(m, 200))), l.ts);
                new.then(|| self.log_finding("kernel-taint", l, "", "", m)).flatten()
            }
            _ => None,
        }
    }

    fn group_add(&self, l: &LogEntry) -> Option<Finding> {
        let c = ADD_GROUP.captures(&l.message).or_else(|| GPASSWD_ADD.captures(&l.message))?;
        PRIVILEGED_GROUPS
            .contains(&&c[2])
            .then(|| self.log_finding("privileged-group", l, &c[1], "", &format!("{}|{}", &c[1], &c[2])))
            .flatten()
    }

    fn ssh(&mut self, l: &LogEntry) -> Option<Finding> {
        let m = l.message.as_str();
        // ユーザー名は接続してくる側が自由に決められる。` from 1.2.3.4 port 22` を含む名前に騙されないよう、
        // 行全体を見て、最後の from を接続元とする
        if let Some(c) = SSH_ACCEPTED.captures(m) {
            let (user, ip) = (&c[2], &c[3]);
            let n = self.ssh_fail.count(ip, l.ts, self.window);
            let new = self.baseline.is_new(&format!("ssh|{user}|{}", source_net(ip)), l.ts);
            let key = format!("{user}|{ip}");
            if n >= self.failures {
                let f = self.log_finding("ssh-login-after-failures", l, user, ip, &key);
                if f.is_some() {
                    return f;
                }
            }
            if user == "root" {
                let f = self.log_finding("ssh-root-login", l, user, ip, &key);
                if f.is_some() {
                    return f;
                }
            }
            return new.then(|| self.log_finding("ssh-new-source", l, user, ip, &key)).flatten();
        }
        let (user, ip) = if let Some(c) = SSH_INVALID.captures(m) {
            (c[1].to_string(), c[2].to_string())
        } else {
            let c = SSH_FAILED.captures(m)?;
            // 存在しないユーザーは Invalid user の行で数えている
            if c[1].starts_with("invalid user ") {
                return None;
            }
            (c[1].to_string(), c[2].to_string())
        };
        let n = self.ssh_fail.add(&ip, l.ts, self.window);
        (n >= self.failures).then(|| self.log_finding("ssh-bruteforce", l, &user, &ip, &ip)).flatten()
    }

    fn log_finding(&self, id: &'static str, l: &LogEntry, user: &str, ip: &str, key: &str) -> Option<Finding> {
        if !self.allowed(id, &[("user", user), ("ip", ip)]) {
            return None;
        }
        let r = rule_of(id);
        let mut fields = vec![("ログ", clean(&redact(&format!("{}: {}", l.ident, l.message)), 400))];
        if !user.is_empty() {
            fields.push(("ユーザー", clean(user, 100)));
        }
        if !ip.is_empty() {
            fields.push(("接続元", clean(ip, 100)));
        }
        Some(Finding {
            rule: id,
            severity: r.severity,
            title: r.title,
            ts: l.ts,
            fields,
            key: format!("{id}|{}", clean(key, 300)),
            suppressed: 0,
        })
    }
}

/// 同じ検出を、決めた時間のあいだ 1 回だけ通す
pub struct Dedupe {
    window: i64,
    last: HashMap<String, (i64, u32)>,
}

impl Dedupe {
    pub fn new(window: i64) -> Dedupe {
        Dedupe { window, last: HashMap::new() }
    }

    pub fn admit(&mut self, mut f: Finding) -> Option<Finding> {
        if self.last.len() >= MAX_COUNTERS {
            let w = self.window;
            self.last.retain(|_, (t, _)| f.ts - *t < w);
            if self.last.len() >= MAX_COUNTERS {
                self.last.clear();
            }
        }
        match self.last.get_mut(&f.key) {
            Some((t, n)) if f.ts - *t < self.window => {
                *n += 1;
                None
            }
            other => {
                f.suppressed = other.map_or(0, |(_, n)| *n);
                self.last.insert(f.key.clone(), (f.ts, 0));
                Some(f)
            }
        }
    }
}
