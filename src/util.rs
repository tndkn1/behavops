//! 小さな共通関数 (期間・時刻・glob・秘密の伏せ字・ログ)

use anyhow::{Result, anyhow, bail};
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;

/// 動いているのが本番か試験か。通知とログの 1 件ずつに、この印を機械的に付ける (ADR 0006)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Live,
    Test,
}

impl Mode {
    pub fn tag(self) -> &'static str {
        match self {
            Mode::Live => "[本番]",
            Mode::Test => "[試験]",
        }
    }
}

/// '30s' '90m' '6h' '7d' '2w' を期間にする。単位は必須
pub fn parse_duration(v: &str) -> Result<Duration> {
    let bad = || anyhow!("期間の書式が不正: {v:?} (例: 30s, 10m, 1h, 7d)");
    let s = v.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let n: u64 = s[..split].parse().map_err(|_| bad())?;
    let mul = match &s[split..] {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => bail!(bad()),
    };
    n.checked_mul(mul).filter(|s| *s <= 10 * 366 * 86400).map(Duration::from_secs).ok_or_else(bad)
}

pub fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

pub fn local_time(ts: i64) -> String {
    jiff::Timestamp::from_second(ts)
        .map(|t| t.to_zoned_datetime(jiff::tz::TimeZone::system()).strftime("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

/// `*` (「/」にも一致) と `?` だけの glob を正規表現にする。入力に対して線形の時間で終わる
pub fn glob(pat: &str) -> Result<Regex> {
    let body = regex::escape(pat).replace(r"\*", ".*").replace(r"\?", ".");
    Ok(Regex::new(&format!("(?s)^{body}$"))?)
}

pub fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// 制御文字 (改行・端末のエスケープ・双方向の上書き) を除き、長さを切る。外から来た文字列をログや通知に出す前に通す
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(
            |c| !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'),
        )
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max.saturating_sub(1)).collect::<String>() + "…";
    }
    out
}

static REDACT: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        // https://user:pass@host
        (r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", "$1***@"),
        (r"(?i)(hooks\.slack\.com/(?:services|workflows|triggers)/)\S+", "$1***"),
        (r"(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:(?:basic|bearer|token|digest)\s+)?[^\s'\x22]+", "$1***"),
        // --password=x / --token x / DB_PASSWORD=x / "api_key": "x"
        (
            r#"(?i)([a-z0-9_.-]*(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9_-]*['"]?\s*[=:]\s*)(?:'[^']*'|"[^"]*"|[^\s'"&;]+)"#,
            "$1***",
        ),
        (
            r#"(?i)(--?[a-z0-9_-]*(?:passw(?:or)?d|passphrase|secret|token|api-?key|access-?key|credential)[a-z0-9_-]*\s+)(?:'[^']*'|"[^"]*"|[^\s'"-][^\s'"]*)"#,
            "$1***",
        ),
        // mysql -psecret / sshpass -p secret / curl -u user:pass
        (r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|mariadb-admin)\b.*?\s-p)[^\s'\x22]+", "$1***"),
        (r"(\bsshpass\b.*?\s-p\s*)\S+", "$1***"),
        (r"(\bcurl\b.*?\s(?:-u|--user|--proxy-user)[\s=]*)[^\s:]+:\S+", "$1***"),
        // 形で分かるトークン
        (
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|xox[a-z]-[\w-]{10,}|sk-[\w-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)",
            "***",
        ),
    ]
    .into_iter()
    .map(|(p, r)| (Regex::new(p).expect("組み込みの正規表現"), r))
    .collect()
});

/// コマンドの引数やログの文から、秘密らしいものを伏せる。全てを見つけられる保証はない (README に書いている)
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    for (re, rep) in REDACT.iter() {
        if let std::borrow::Cow::Owned(o) = re.replace_all(&out, *rep) {
            out = o;
        }
    }
    out
}

// ------------------------------------------------------------------ ログ
struct Logger {
    mode: Mode,
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::max_level() && m.target().starts_with("behavops")
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        // 先頭の <N> は syslog の優先度。systemd が journal (syslog) に移すときに読む
        let (pri, name) = match r.level() {
            log::Level::Error => (3, "ERROR"),
            log::Level::Warn => (4, "WARNING"),
            log::Level::Info => (6, "INFO"),
            _ => (7, "DEBUG"),
        };
        let prefix = if std::env::var_os("JOURNAL_STREAM").is_some() { format!("<{pri}>") } else { String::new() };
        eprintln!("{prefix}{} {name} {}", self.mode.tag(), clean(&r.args().to_string(), 2000));
    }
    fn flush(&self) {}
}

pub fn setup_logging(mode: Mode, verbose: bool) {
    let _ = log::set_logger(Box::leak(Box::new(Logger { mode })));
    log::set_max_level(if verbose { log::LevelFilter::Debug } else { log::LevelFilter::Info });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d").unwrap().as_secs(), 7 * 86400);
        assert_eq!(parse_duration("0s").unwrap().as_secs(), 0);
        for bad in ["", "10", "d", "-1d", "1y", "1.5h", "99999999999999999999d", "9999999d"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn globs() {
        assert!(glob("/tmp/a*").unwrap().is_match("/tmp/abc/d"));
        assert!(!glob("/tmp/a*").unwrap().is_match("/x/tmp/abc"));
        assert!(!glob("a.c").unwrap().is_match("abc"), "「.」は文字どおり");
    }

    #[test]
    fn cleans_control_characters() {
        assert_eq!(clean("a\x1b[31m\nb\u{202e}c", 100), "a [31m bc");
        assert_eq!(clean("あいうえお", 3), "あい…");
        assert_eq!(clean("あいう", 3), "あいう");
    }

    #[test]
    fn redacts_secrets() {
        for s in [
            "mysql -u root -pHUNTER2 db",
            "mysqldump --password=HUNTER2 db",
            "tool --password HUNTER2 x",
            "tool --api-key HUNTER2",
            "env DB_PASSWORD=HUNTER2 run",
            "curl -u admin:HUNTER2 https://example.com",
            "curl --user admin:HUNTER2 https://example.com",
            "curl -H 'Authorization: Bearer HUNTER2' https://example.com",
            "git clone https://me:HUNTER2@example.com/r.git",
            "sshpass -p HUNTER2 ssh host",
            "sshpass -pHUNTER2 ssh host",
            "curl https://hooks.slack.com/services/T0/B0/HUNTER2",
            r#"curl -d '{"client_secret": "HUNTER2"}' x"#,
            "sh -c 'export TOKEN=\"HUNTER2 HUNTER2\"; x'",
        ] {
            let r = redact(s);
            assert!(!r.contains("HUNTER2"), "{s} -> {r}");
            assert!(r.contains("***"), "{s} -> {r}");
        }
        let gh = format!("echo ghp_{}", "a".repeat(36));
        assert_eq!(redact(&gh), "echo ***");
    }

    #[test]
    fn redact_keeps_ordinary_commands() {
        for s in ["mkdir -p /a/b", "ls -la /etc/passwd", "ssh -p 2222 host", "systemctl stop auditd"] {
            assert_eq!(redact(s), s);
        }
    }
}
