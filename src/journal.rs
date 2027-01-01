//! journald のログを `journalctl --output=json` で読む (ADR 0004)。
//!
//! 一般ユーザーも `logger -t sshd ...` で他のプログラムを名乗れるので、journald が付ける `_` で始まる項目
//! (送り手が変えられない) で送り手を確かめる。

use anyhow::{Context, Result};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdout, Command, Stdio};

/// 読むログの送り手
const IDENTIFIERS: &[&str] = &[
    "sshd",
    "sshd-session",
    "sshd-auth",
    "sudo",
    "sudo-rs",
    "su",
    "useradd",
    "usermod",
    "groupmod",
    "gpasswd",
    "passwd",
    "chpasswd",
    "crontab",
    "kernel",
];

/// root 以外の uid でもログを送る setuid のコマンド。実行ファイルの場所で確かめる
const SETUID_TOOLS: &[&str] = &["sudo", "sudo-rs", "su", "passwd", "gpasswd", "crontab"];

const FIELDS: &str = "MESSAGE,SYSLOG_IDENTIFIER,_UID,_COMM,_EXE,_TRANSPORT";
const MAX_LINE: u64 = 256 << 10;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogEntry {
    pub ts: i64,
    pub ident: String,
    pub message: String,
    pub cursor: String,
    /// 名乗っている送り手が本物と確かめられた
    pub trusted: bool,
}

/// 文字列、またはバイト列 (UTF-8 でないとき) の値。同じ項目が複数あるときは最初のもの
fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) if a.first().is_some_and(Value::is_number) => {
            let b: Option<Vec<u8>> = a.iter().map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
            b.map(|b| String::from_utf8_lossy(&b).into_owned())
        }
        Value::Array(a) => a.first().filter(|f| !f.is_array()).and_then(text),
        _ => None,
    }
}

pub fn parse(line: &str) -> Option<LogEntry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let get = |k: &str| v.get(k).and_then(text);
    let ident = get("SYSLOG_IDENTIFIER")?;
    let trusted = is_trusted(
        &ident,
        get("_TRANSPORT").as_deref(),
        get("_UID").as_deref(),
        get("_COMM").as_deref(),
        get("_EXE").as_deref(),
    );
    Some(LogEntry {
        ts: get("__REALTIME_TIMESTAMP")?.parse::<i64>().ok()? / 1_000_000,
        message: get("MESSAGE")?,
        cursor: get("__CURSOR").unwrap_or_default(),
        ident,
        trusted,
    })
}

fn is_trusted(ident: &str, transport: Option<&str>, uid: Option<&str>, comm: Option<&str>, exe: Option<&str>) -> bool {
    if ident == "kernel" {
        return transport == Some("kernel");
    }
    if uid == Some("0") {
        return true;
    }
    if !SETUID_TOOLS.contains(&ident) {
        return false;
    }
    match exe {
        Some(e) => {
            let base = crate::util::basename(e);
            (e.starts_with("/usr/") || e.starts_with("/bin/")) && SETUID_TOOLS.contains(&base)
        }
        // すぐに終わったプロセスは、journald が _EXE を調べる前に消えている。見逃すより、偽の知らせの方を受け入れる
        None => comm.is_none_or(|c| SETUID_TOOLS.contains(&c)),
    }
}

pub struct JournalReader {
    pub child: Child,
    out: BufReader<ChildStdout>,
}

/// どこから読むか
pub enum From<'a> {
    /// 今から先を追いかける
    Now,
    /// この位置の後を、今あるところまで読んで終わる
    Until(&'a str),
    /// この位置の後から先を追いかける。--follow は今回の起動のログしか読まないので、先に Until で追いつく
    After(&'a str),
}

impl JournalReader {
    pub fn spawn(program: &str, from: From) -> Result<JournalReader> {
        let mut c = Command::new(program);
        c.args(["--output=json", "--quiet"]).arg(format!("--output-fields={FIELDS}"));
        for i in IDENTIFIERS {
            c.arg(format!("--identifier={i}"));
        }
        match from {
            From::Now => c.args(["--follow", "--lines=0"]),
            From::Until(cur) => c.arg(format!("--after-cursor={cur}")),
            From::After(cur) => c.args(["--follow", "--no-tail"]).arg(format!("--after-cursor={cur}")),
        };
        let mut child = c
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .context("journalctl を起動できない (systemd の journal が要る)")?;
        let out = BufReader::new(child.stdout.take().expect("stdout は piped"));
        Ok(JournalReader { child, out })
    }

    /// 次の 1 行。None は journalctl が終わったこと
    pub fn next_line(&mut self) -> std::io::Result<Option<String>> {
        let mut buf = vec![];
        let n = (&mut self.out).take(MAX_LINE).read_until(b'\n', &mut buf)?;
        Ok((n > 0).then(|| String::from_utf8_lossy(&buf).into_owned()))
    }
}

/// 今のユーザーで journal を読めるか
pub fn check() -> Result<()> {
    let o = Command::new("journalctl")
        .args(["--lines=1", "--output=cat", "--quiet", "_UID=0"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .context("journalctl を起動できない")?;
    if !o.status.success() || o.stdout.is_empty() {
        anyhow::bail!("root のログを読めない (グループ systemd-journal か root の権限が要る)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ident: &str, uid: &str, exe: &str) -> LogEntry {
        parse(&format!(
            r#"{{"__REALTIME_TIMESTAMP":"1700000000123456","__CURSOR":"s=1","SYSLOG_IDENTIFIER":"{ident}","_UID":"{uid}","_TRANSPORT":"syslog","_COMM":"x","_EXE":"{exe}","MESSAGE":"m"}}"#
        ))
        .unwrap()
    }

    #[test]
    fn forged_senders_are_not_trusted() {
        assert!(entry("sshd-session", "0", "/usr/lib/openssh/sshd-session").trusted);
        assert!(!entry("sshd", "1000", "/usr/bin/logger").trusted, "logger -t sshd");
        assert!(!entry("sudo", "1000", "/usr/bin/logger").trusted, "logger -t sudo");
        assert!(!entry("kernel", "0", "/usr/bin/logger").trusted, "logger -t kernel");
        assert!(!entry("sudo", "1000", "/home/a/sudo").trusted);
        assert!(entry("sudo", "1000", "/usr/lib/cargo/bin/sudo").trusted);
        assert!(entry("su", "1000", "/usr/bin/su").trusted);
    }

    #[test]
    fn message_as_bytes_or_missing() {
        let e = parse(r#"{"__REALTIME_TIMESTAMP":"1700000000000000","SYSLOG_IDENTIFIER":"sshd","_UID":["0","0"],"MESSAGE":[104,105,255]}"#)
            .unwrap();
        assert_eq!((e.ts, e.message.as_str(), e.trusted), (1700000000, "hi\u{fffd}", true));
        assert!(parse(r#"{"__REALTIME_TIMESTAMP":"1","SYSLOG_IDENTIFIER":"sshd","MESSAGE":null}"#).is_none());
        assert!(parse("not json").is_none());
        assert!(parse(r#"{"MESSAGE":[[1]]}"#).is_none());
    }
}
