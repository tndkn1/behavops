//! Linux audit からプロセスの起動 (execve / execveat) を受け取る。
//!
//! カーネルの監査イベントの読み取り専用のマルチキャスト (AUDIT_NLGRP_READLOG) を購読する。要る権限は CAP_AUDIT_READ
//! だけで、auditd の動きは変えない (ADR 0003)。1 回の起動は同じ番号の複数のレコード (SYSCALL・EXECVE・CWD・
//! PROCTITLE) に分かれて届くので、ここで 1 つにまとめる。

use anyhow::{Result, bail};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const SYSCALL: u16 = 1300;
const CWD: u16 = 1307;
const EXECVE: u16 = 1309;
const EOE: u16 = 1320;
const PROCTITLE: u16 = 1327;

const NLMSG_HDRLEN: usize = 16;
const AUDIT_NLGRP_READLOG: u32 = 1;

const MAX_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 4096;
/// 組み立て途中のイベントの上限
const MAX_PARTIAL: usize = 1024;

/// 1 回のプロセスの起動 (成功したものだけ)
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Exec {
    pub ts: i64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    /// ログインしたときの uid。ログインを経ていなければ None
    pub auid: Option<u32>,
    pub comm: String,
    pub exe: String,
    pub argv: Vec<String>,
    pub cwd: String,
}

#[derive(Default)]
struct Partial {
    seq: u64,
    syscall: bool,
    success: bool,
    execve: bool,
    exec: Exec,
}

/// レコードを番号ごとにまとめて Exec にする
#[derive(Default)]
pub struct Assembler {
    parts: HashMap<(u64, u64), Partial>,
    seq: u64,
}

impl Assembler {
    /// netlink の 1 レコード。body は `audit(秒.ミリ秒:番号): key=value ...`
    pub fn push(&mut self, rtype: u16, body: &str) -> Option<Exec> {
        if !matches!(rtype, SYSCALL | CWD | EXECVE | EOE | PROCTITLE) {
            return None;
        }
        let (ms, serial, rest) = parse_stamp(body)?;
        let id = (ms, serial);
        if matches!(rtype, EOE | PROCTITLE) {
            return self.parts.remove(&id).and_then(finish);
        }
        if rtype == CWD && !self.parts.contains_key(&id) {
            return None;
        }
        if self.parts.len() >= MAX_PARTIAL && !self.parts.contains_key(&id) {
            // 終わりのレコードを取りこぼしたものが溜まったら、古い方から捨てる
            let mut seqs: Vec<u64> = self.parts.values().map(|p| p.seq).collect();
            seqs.sort_unstable();
            let mid = seqs[seqs.len() / 2];
            self.parts.retain(|_, p| p.seq > mid);
        }
        self.seq += 1;
        let seq = self.seq;
        let p = self.parts.entry(id).or_insert_with(|| Partial { seq, ..Default::default() });
        p.exec.ts = (ms / 1000) as i64;
        match rtype {
            SYSCALL => {
                p.syscall = true;
                for (k, v) in fields(rest) {
                    let num = || v.parse::<u32>().unwrap_or(u32::MAX);
                    match k {
                        "success" => p.success = v == "yes",
                        "pid" => p.exec.pid = num(),
                        "ppid" => p.exec.ppid = num(),
                        "uid" => p.exec.uid = num(),
                        "euid" => p.exec.euid = num(),
                        "auid" => p.exec.auid = Some(num()).filter(|n| *n != u32::MAX),
                        "comm" => p.exec.comm = decode(v),
                        "exe" => p.exec.exe = decode(v),
                        _ => {}
                    }
                }
            }
            EXECVE => {
                p.execve = true;
                execve_args(rest, &mut p.exec.argv);
            }
            _ => p.exec.cwd = fields(rest).find(|(k, _)| *k == "cwd").map(|(_, v)| decode(v)).unwrap_or_default(),
        }
        None
    }

    /// audit.log の 1 行 (`type=EXECVE msg=audit(...): ...`)
    pub fn push_log_line(&mut self, line: &str) -> Option<Exec> {
        let rest = &line[line.find("type=")? + 5..];
        let (name, rest) = rest.split_once(' ')?;
        let rtype = match name {
            "SYSCALL" => SYSCALL,
            "CWD" => CWD,
            "EXECVE" => EXECVE,
            "EOE" => EOE,
            "PROCTITLE" => PROCTITLE,
            _ => return None,
        };
        self.push(rtype, rest.strip_prefix("msg=")?)
    }
}

fn finish(p: Partial) -> Option<Exec> {
    (p.syscall && p.execve && p.success).then_some(p.exec)
}

/// `audit(1798729227.358:31397): ...` → (ミリ秒, 番号, 残り)
fn parse_stamp(s: &str) -> Option<(u64, u64, &str)> {
    let s = s.strip_prefix("audit(")?;
    let (stamp, rest) = s.split_once(')')?;
    let (time, serial) = stamp.split_once(':')?;
    let (sec, ms) = time.split_once('.')?;
    let ms = sec.parse::<u64>().ok()?.checked_mul(1000)?.checked_add(ms.parse().ok()?)?;
    // auditd の log_format=ENRICHED は、0x1d の後ろに名前に直した値を足す。元の値だけを使う
    let rest = rest.strip_prefix(':')?.split('\u{1d}').next()?;
    Some((ms, serial.parse().ok()?, rest))
}

/// `key=value key="value"` を順に取り出す。値は引用符が付いたまま返す (16 進の値と区別するため)
fn fields(s: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = s;
    std::iter::from_fn(move || {
        rest = rest.trim_start();
        let (k, after) = rest.split_once('=')?;
        let end = if let Some(q) = after.strip_prefix('"') {
            q.find('"').map_or(after.len(), |i| i + 2)
        } else {
            after.find(' ').unwrap_or(after.len())
        };
        let v = &after[..end];
        rest = &after[end..];
        Some((k, v))
    })
}

/// カーネルは、空白や引用符などを含む文字列を引用符なしの 16 進で書く
fn decode(v: &str) -> String {
    if let Some(q) = v.strip_prefix('"') {
        return q.strip_suffix('"').unwrap_or(q).to_string();
    }
    match unhex(v) {
        Some(b) => String::from_utf8_lossy(&b).into_owned(),
        None => v.to_string(),
    }
}

fn unhex(v: &str) -> Option<Vec<u8>> {
    let b = v.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2).map(|c| Some((hex(c[0])? << 4) | hex(c[1])?)).collect()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// `argc=3 a0="sh" a1=2D63 a2[0]=... a2[1]=...`。長い引数は a2[0], a2[1] と分かれ、レコードも複数になる
fn execve_args(s: &str, argv: &mut Vec<String>) {
    for (k, v) in fields(s) {
        let Some(k) = k.strip_prefix('a') else { continue };
        let idx = k.split('[').next().unwrap_or(k);
        let Ok(i) = idx.parse::<usize>() else { continue }; // argc・a1_len
        if i >= MAX_ARGS {
            continue;
        }
        if argv.len() <= i {
            argv.resize(i + 1, String::new());
        }
        let room = MAX_ARG_BYTES.saturating_sub(argv[i].len());
        argv[i].extend(decode(v).chars().take(room));
    }
}

/// 監査イベントのマルチキャストを購読するソケット
pub struct AuditSocket {
    fd: OwnedFd,
    buf: Vec<u8>,
}

pub enum Received {
    Exec(Exec),
    /// 受信が追いつかず、カーネルがイベントを捨てた
    Lost,
    Other,
}

impl AuditSocket {
    pub fn open() -> Result<AuditSocket> {
        // SAFETY: 引数は定数。戻り値を確かめてから OwnedFd に渡す
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_AUDIT) };
        if raw < 0 {
            bail!("audit のソケットを作れない: {}", io::Error::last_os_error());
        }
        // SAFETY: raw は今作った有効な fd で、他に持ち主はいない
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let size: libc::c_int = 8 << 20;
        // SAFETY: size は呼び出しのあいだ有効。失敗しても既定の大きさで動く
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const size).cast(),
                size_of_val(&size) as libc::socklen_t,
            );
        }
        // SAFETY: sockaddr_nl は全てのビットが 0 で有効な構造体
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = 1 << (AUDIT_NLGRP_READLOG - 1);
        // SAFETY: addr は正しい大きさで渡している
        let r = unsafe {
            libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), size_of::<libc::sockaddr_nl>() as libc::socklen_t)
        };
        if r < 0 {
            bail!("監査イベントを購読できない: {} (CAP_AUDIT_READ が要る)", io::Error::last_os_error());
        }
        Ok(AuditSocket { fd, buf: vec![0; 64 << 10] })
    }

    /// 次の 1 レコードを待つ
    pub fn recv(&mut self, asm: &mut Assembler) -> Result<Received> {
        // SAFETY: 全てのビットが 0 で有効な構造体
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: buf と from は有効で、大きさを正しく渡している
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                self.buf.as_mut_ptr().cast(),
                self.buf.len(),
                0,
                (&raw mut from).cast(),
                &raw mut len,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EINTR) => Ok(Received::Other),
                Some(libc::ENOBUFS) => Ok(Received::Lost),
                _ => bail!("監査イベントの受信に失敗: {e}"),
            };
        }
        // カーネル (nl_pid = 0) 以外から来たものは信用しない
        if from.nl_pid != 0 {
            return Ok(Received::Other);
        }
        Ok(match parse_datagram(&self.buf[..n as usize]) {
            Some((t, body)) => asm.push(t, &body).map_or(Received::Other, Received::Exec),
            None => Received::Other,
        })
    }
}

/// 1 データグラムに 1 レコード。nlmsg_len はヘッダーを含まない版のカーネルがあるので、受け取った長さを使う
fn parse_datagram(b: &[u8]) -> Option<(u16, String)> {
    let body = b.get(NLMSG_HDRLEN..)?;
    let t = u16::from_ne_bytes([b[4], b[5]]);
    Some((t, String::from_utf8_lossy(body).trim_end_matches(['\0', '\n']).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sc(serial: u32, extra: &str) -> String {
        format!(
            "audit(1700000000.123:{serial}): arch=c000003e syscall=59 success=yes exit=0 a0=7d a1=5d items=2 ppid=10 pid=11 auid=1000 uid=33 gid=33 euid=33 suid=33 tty=(none) ses=1 comm=\"sh\" exe=\"/usr/bin/dash\" subj=unconfined key=\"x\"{extra}"
        )
    }

    #[test]
    fn assembles_interleaved_events() {
        let mut a = Assembler::default();
        assert!(a.push(SYSCALL, &sc(1, "")).is_none());
        assert!(a.push(SYSCALL, &sc(2, "")).is_none());
        assert!(
            a.push(EXECVE, "audit(1700000000.123:1): argc=3 a0=\"sh\" a1=\"-c\" a2=6964203E202F746D702F78").is_none()
        );
        assert!(a.push(EXECVE, "audit(1700000000.123:2): argc=1 a0=\"other\"").is_none());
        a.push(CWD, "audit(1700000000.123:1): cwd=\"/var/www\"");
        let e = a.push(PROCTITLE, "audit(1700000000.123:1): proctitle=7368").unwrap();
        assert_eq!(e.argv, ["sh", "-c", "id > /tmp/x"]);
        assert_eq!((e.ts, e.pid, e.ppid, e.uid, e.auid), (1700000000, 11, 10, 33, Some(1000)));
        assert_eq!((e.comm.as_str(), e.exe.as_str(), e.cwd.as_str()), ("sh", "/usr/bin/dash", "/var/www"));
        assert!(a.push(EOE, "audit(1700000000.123:1): ").is_none(), "同じイベントを二度返さない");
        assert_eq!(a.push(EOE, "audit(1700000000.123:2): ").unwrap().argv, ["other"]);
    }

    #[test]
    fn ignores_failed_and_non_exec() {
        let mut a = Assembler::default();
        a.push(SYSCALL, &sc(1, "").replace("success=yes", "success=no"));
        a.push(EXECVE, "audit(1700000000.123:1): argc=1 a0=\"x\"");
        assert!(a.push(EOE, "audit(1700000000.123:1): ").is_none());
        a.push(SYSCALL, &sc(2, ""));
        assert!(a.push(PROCTITLE, "audit(1700000000.123:2): proctitle=00").is_none());
    }

    #[test]
    fn enriched_log_uses_raw_values() {
        let mut a = Assembler::default();
        a.push_log_line(&format!("type=SYSCALL msg={}", sc(5, "\u{1d}ARCH=x86_64 UID=\"root\" uid=0")));
        a.push_log_line("type=EXECVE msg=audit(1700000000.123:5): argc=1 a0=\"id\"");
        let e = a.push_log_line("type=PROCTITLE msg=audit(1700000000.123:5): proctitle=6964").unwrap();
        assert_eq!((e.uid, e.exe.as_str()), (33, "/usr/bin/dash"));
    }

    #[test]
    fn split_and_huge_arguments_are_bounded() {
        let mut v = vec![];
        execve_args("argc=2 a0=\"x\" a1_len=12 a1[0]=414243", &mut v);
        execve_args("a1[1]=444546 a99999999=\"z\" a64=\"z\"", &mut v);
        assert_eq!(v, ["x", "ABCDEF"]);
        let mut v = vec![];
        execve_args(&format!("a0=\"{}\"", "a".repeat(10_000)), &mut v);
        assert_eq!(v[0].len(), MAX_ARG_BYTES);
    }

    #[test]
    fn partial_events_do_not_grow_without_limit() {
        let mut a = Assembler::default();
        for i in 0..10_000 {
            a.push(SYSCALL, &sc(i, ""));
        }
        assert!(a.parts.len() <= MAX_PARTIAL);
        a.push(EXECVE, "audit(1700000000.123:9999): argc=1 a0=\"id\"");
        assert!(a.push(EOE, "audit(1700000000.123:9999): ").is_some(), "新しいものは残る");
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut a = Assembler::default();
        for s in [
            "",
            "audit(",
            "audit(1.2:3)",
            "audit(a.b:c): x",
            "audit(99999999999999999999.1:1): a",
            "audit(1.1:1): a=\"",
        ] {
            for t in [SYSCALL, EXECVE, CWD, EOE] {
                a.push(t, s);
            }
            a.push_log_line(s);
            a.push_log_line(&format!("type={s}"));
        }
        assert!(parse_datagram(&[0; 10]).is_none());
        assert_eq!(parse_datagram(&[0; 16]).unwrap().1, "");
    }
}
