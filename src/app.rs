//! 常駐の本体: 受信 → 検出 → 通知の順に流す

use crate::audit::{Assembler, AuditSocket, Exec, Received};
use crate::config::{Config, dur};
use crate::detect::{Dedupe, Detector, Finding};
use crate::journal::{self, From, JournalReader, LogEntry, parse};
use crate::notify::{Outcome, Report, check_url, render, send};
use crate::store::Store;
use crate::util::{Mode, local_time, now};
use anyhow::{Context, Result, bail};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

/// 続けて起きた検出を 1 通にまとめるために待つ時間 (秒)
const GATHER: i64 = 5;
const SAVE_EVERY: i64 = 30;
/// 自分が起動した journalctl の記録が、この時間のうちに audit から届くはず
const SELF_CHECK: i64 = 60;
const MAX_WAITING: usize = 2000;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

enum Event {
    Exec(Exec),
    Log(LogEntry),
    AuditLost,
    /// 前回の続きからログを読めなかった
    CursorLost,
    /// 続けられない失敗
    Dead(String),
}

pub fn webhook_url(cfg: &Config) -> Result<String> {
    let url = std::env::var(&cfg.notify.webhook_env).unwrap_or_default();
    if url.is_empty() {
        bail!("Slack の Webhook URL がない (環境変数 {})", cfg.notify.webhook_env);
    }
    check_url(&url)?;
    Ok(url)
}

/// 溜めてから送る通知の管理
pub struct Queue {
    host: String,
    mode: Mode,
    cfg: crate::config::Notify,
    urgent: Vec<Finding>,
    urgent_since: i64,
    digest: Vec<Finding>,
    digest_since: i64,
    notices: Vec<String>,
    /// この 1 時間に作った通知の時刻
    sent: VecDeque<i64>,
    dropped: usize,
}

impl Queue {
    pub fn new(cfg: &Config, mode: Mode) -> Queue {
        Queue {
            host: cfg.host(),
            mode,
            cfg: cfg.notify.clone(),
            urgent: vec![],
            urgent_since: 0,
            digest: vec![],
            digest_since: 0,
            notices: vec![],
            sent: VecDeque::new(),
            dropped: 0,
        }
    }

    pub fn add(&mut self, f: Finding, now: i64) {
        let urgent = f.severity >= self.cfg.immediate;
        let (list, since) = if urgent {
            (&mut self.urgent, &mut self.urgent_since)
        } else {
            (&mut self.digest, &mut self.digest_since)
        };
        if list.len() >= MAX_WAITING {
            self.dropped += 1;
            return;
        }
        if list.is_empty() {
            *since = now;
        }
        list.push(f);
    }

    pub fn notice(&mut self, s: String) {
        log::warn!("{s}");
        if self.notices.len() < 20 {
            self.notices.push(s);
        }
    }

    /// 送る時が来ていれば 1 通にする。`force` は終了するとき
    pub fn take(&mut self, now: i64, force: bool) -> Option<String> {
        while self.sent.front().is_some_and(|t| now - t >= 3600) {
            self.sent.pop_front();
        }
        let urgent = !self.urgent.is_empty() && now - self.urgent_since >= GATHER;
        let digest = !self.digest.is_empty() && now - self.digest_since >= dur(&self.cfg.digest_every).as_secs() as i64;
        let any = !(self.urgent.is_empty() && self.digest.is_empty() && self.notices.is_empty());
        let due = urgent || digest || !self.notices.is_empty();
        if !(force && any) && (!due || self.sent.len() >= self.cfg.max_messages_per_hour) {
            return None;
        }
        let mut items = std::mem::take(&mut self.urgent);
        if digest || force {
            items.append(&mut self.digest);
        }
        let mut notices = std::mem::take(&mut self.notices);
        if self.dropped > 0 {
            notices.push(format!(
                "検出が多すぎて、通知に載せられなかったものが {} 件ある (ログには残っている)",
                self.dropped
            ));
            self.dropped = 0;
        }
        self.sent.push_back(now);
        Some(render(self.mode, &self.host, &self.cfg, &Report { items, notices }).to_string())
    }
}

/// 送信は別のスレッドで行い、Slack の応答を待つ間も検出を止めない
struct Sender {
    jobs: SyncSender<String>,
    results: Receiver<Outcome>,
    inflight: Option<i64>,
    next_try: Instant,
    fails: u32,
    /// URL が拒まれた。設定を直して再起動するまで送らない
    rejected: bool,
}

impl Sender {
    fn start(url: String) -> Result<Sender> {
        let (jobs, rx) = sync_channel::<String>(1);
        let (tx, results) = sync_channel(1);
        std::thread::Builder::new().name("slack".into()).spawn(move || {
            for p in rx {
                if tx.send(send(&url, &p)).is_err() {
                    break;
                }
            }
        })?;
        Ok(Sender { jobs, results, inflight: None, next_try: Instant::now(), fails: 0, rejected: false })
    }

    fn step(&mut self, store: &Store) -> Result<()> {
        if let Some(id) = self.inflight {
            let Ok(o) = self.results.try_recv() else { return Ok(()) };
            self.inflight = None;
            match o {
                Outcome::Sent => {
                    store.delete_outbox(id)?;
                    self.fails = 0;
                    // Slack の制限 (1 秒に 1 通) に合わせる
                    self.next_try = Instant::now() + Duration::from_secs(1);
                }
                Outcome::Retry(e, after) => {
                    self.fails += 1;
                    let wait = after.unwrap_or(30u64 << self.fails.min(6)).clamp(1, 3600);
                    self.next_try = Instant::now() + Duration::from_secs(wait);
                    log::warn!("Slack に送れない。{wait} 秒後に送り直す: {e}");
                }
                Outcome::Rejected(e) => {
                    self.rejected = true;
                    log::error!("Slack に拒まれた。URL を直して再起動するまで送らない (通知は溜めておく): {e}");
                }
            }
        }
        if !self.rejected
            && Instant::now() >= self.next_try
            && let Some((id, p)) = store.next_outbox()?
            && self.jobs.try_send(p).is_ok()
        {
            self.inflight = Some(id);
        }
        Ok(())
    }
}

/// ログに残す 1 行。通知を抑えたものも、印を付けて残す
fn log_line(f: &Finding, suppressed: bool) -> String {
    let fields: Vec<String> = f.fields.iter().map(|(k, v)| format!("{k}={v:?}")).collect();
    let mark = if suppressed { " (重複のため通知しない)" } else { "" };
    format!("検出{mark} {} {} {} {}", f.severity.name(), f.rule, f.title, fields.join(" "))
}

fn spawn_audit(tx: SyncSender<Event>) -> Result<()> {
    let mut sock = AuditSocket::open()?;
    std::thread::Builder::new().name("audit".into()).spawn(move || {
        let mut asm = Assembler::default();
        loop {
            let ev = match sock.recv(&mut asm) {
                Ok(Received::Exec(e)) => Event::Exec(e),
                Ok(Received::Lost) => Event::AuditLost,
                Ok(Received::Other) => continue,
                Err(e) => Event::Dead(format!("{e:#}")),
            };
            let dead = matches!(ev, Event::Dead(_));
            if tx.send(ev).is_err() || dead {
                break;
            }
        }
    })?;
    Ok(())
}

/// journal を読んで送る。前回の位置があれば、止まっていた間 (再起動の前も含む) のログから始める
fn spawn_journal(tx: SyncSender<Event>, program: &'static str, mut cursor: Option<String>) -> Result<()> {
    std::thread::Builder::new().name("journal".into()).spawn(move || {
        if let Some(c) = cursor.clone() {
            match pump(&tx, program, From::Until(&c), &mut cursor) {
                Ok(true) => {}
                // journal が消されたなどで、覚えている位置が見つからない
                Ok(false) => {
                    cursor = None;
                    let _ = tx.send(Event::CursorLost);
                }
                Err(e) => {
                    let _ = tx.send(Event::Dead(format!("{e:#}")));
                    return;
                }
            }
        }
        let start = cursor.clone();
        let from = start.as_deref().map_or(From::Now, From::After);
        let why = match pump(&tx, program, from, &mut cursor) {
            Ok(_) => "journalctl が終わった".into(),
            Err(e) => format!("{e:#}"),
        };
        let _ = tx.send(Event::Dead(why));
    })?;
    Ok(())
}

/// journalctl が終わるまで読む。正常に終わったかを返す
fn pump(tx: &SyncSender<Event>, program: &str, from: From, cursor: &mut Option<String>) -> Result<bool> {
    let mut r = JournalReader::spawn(program, from)?;
    while let Some(l) = r.next_line()? {
        let Some(e) = parse(&l) else { continue };
        if !e.cursor.is_empty() {
            *cursor = Some(e.cursor.clone());
        }
        if tx.send(Event::Log(e)).is_err() {
            let _ = r.child.kill();
            break;
        }
    }
    Ok(r.child.wait()?.success())
}

/// 止める信号は journalctl にも届き、そちらが先に終わることがある。少し待って、止められたのかを見分ける
fn stopping() -> bool {
    for _ in 0..20 {
        if STOP.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

pub fn run(cfg: &Config, dry_run: bool) -> Result<()> {
    let mode = if dry_run { Mode::Test } else { Mode::Live };
    let path = Path::new(&cfg.data_dir).join("state.db");
    let mut sender = match (dry_run, cfg.notify.enabled) {
        (false, true) => Some(Sender::start(webhook_url(cfg)?)?),
        _ => None,
    };
    let mut store = if dry_run { Store::open_copy(&path)? } else { Store::open(&path)? };
    let learn = dur(&cfg.learning.period).as_secs() as i64;
    let forget = dur(&cfg.learning.forget_after).as_secs() as i64;
    let baseline = store.load_baseline(now(), learn, forget)?;
    let learn_until = baseline.learn_until;
    let mut det = Detector::new(cfg, baseline, true)?;
    let mut dedupe = Dedupe::new(dur(&cfg.notify.dedupe).as_secs() as i64);
    let mut queue = Queue::new(cfg, mode);

    // SAFETY: ハンドラは AtomicBool に書くだけ (非同期シグナル安全)
    unsafe {
        let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, h);
        libc::signal(libc::SIGINT, h);
    }

    let (tx, rx) = sync_channel::<Event>(8192);
    // audit を先に始める。後で起動する journalctl が届くかどうかで、監査ルールが効いているかを確かめる
    if cfg.sources.audit {
        spawn_audit(tx.clone())?;
    }
    let mut cursor = store.meta("journal_cursor")?;
    if cfg.sources.journal {
        // 権限がないと journalctl は自分のログだけを返す。何も見えていないのに動き続けないよう、先に確かめる
        journal::check()?;
        spawn_journal(tx.clone(), "journalctl", cursor.clone())?;
    } else if cfg.sources.audit {
        // 確かめるための起動 (何もしないコマンド)
        let _ = std::process::Command::new("true").status();
    }

    let started = now();
    let learning = started < learn_until;
    log::info!(
        "監視を始めた (audit={} journal={} 普段の動き={} 組{})",
        cfg.sources.audit,
        cfg.sources.journal,
        det.baseline.seen.len(),
        if learning { format!("、{} まで学習", local_time(learn_until)) } else { String::new() }
    );
    if store.meta("welcomed")?.is_none() {
        store.set_meta("welcomed", "1")?;
        queue.notice(format!(
            "監視を始めた。{} までは普段の動きを覚える (規則による検出は今から働く)",
            local_time(learn_until)
        ));
    }

    let me = std::process::id();
    let (mut self_seen, mut self_checked) = (false, !cfg.sources.audit);
    let (mut last_save, mut last_forget, mut last_lost) = (started, started, 0);
    let mut lost = 0u64;
    let mut dead = None;

    while !STOP.load(Ordering::Relaxed) {
        let ev = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let t = now();
        let found = match ev {
            Some(Event::Exec(e)) => {
                if e.ppid == me {
                    self_seen = true;
                    None
                } else {
                    det.exec(&e)
                }
            }
            Some(Event::Log(l)) => {
                let f = det.log(&l);
                if !l.cursor.is_empty() {
                    cursor = Some(l.cursor);
                }
                f
            }
            Some(Event::AuditLost) => {
                lost += 1;
                None
            }
            Some(Event::CursorLost) => {
                cursor = None;
                queue.notice(
                    "前回の続きからログを読めなかったので、今から読む。止まっていた間のログは見ていない".into(),
                );
                None
            }
            Some(Event::Dead(_)) if stopping() => break,
            Some(Event::Dead(e)) => {
                dead = Some(e);
                break;
            }
            None => None,
        };
        if let Some(f) = found {
            let (seen, admitted) = (log_line(&f, true), dedupe.admit(f));
            match admitted {
                Some(f) => {
                    log::warn!("{}", log_line(&f, false));
                    queue.add(f, t);
                }
                None => log::info!("{seen}"),
            }
        }

        if !self_checked && (self_seen || t - started >= SELF_CHECK) {
            self_checked = true;
            if self_seen {
                log::info!("audit からプロセスの起動が届いていることを確かめた");
            } else {
                queue.notice(
                    "プロセスの起動が audit から届いていない。監査ルール (/etc/audit/rules.d/50-behavops.rules) を確かめる: auditctl -l"
                        .into(),
                );
            }
        }
        if lost > 0 && t - last_lost >= 3600 {
            last_lost = t;
            queue.notice(format!("起動が多く、監査イベントを取りこぼした ({lost} 回)。この間の起動は見ていない"));
            lost = 0;
        }
        if t >= learn_until && store.meta("learning_done")?.is_none() {
            store.set_meta("learning_done", "1")?;
            queue.notice(format!(
                "学習が終わった ({} 組)。これからは初めて見る動きも知らせる。覚えた内容は `behavops baseline` で確かめられる",
                det.baseline.seen.len()
            ));
        }
        if t - last_save >= SAVE_EVERY {
            last_save = t;
            save(&mut store, &mut det, cursor.as_deref())?;
        }
        if t - last_forget >= 86400 {
            last_forget = t;
            save(&mut store, &mut det, cursor.as_deref())?;
            det.baseline = store.load_baseline(t, learn, forget)?;
        }
        if let Some(p) = queue.take(t, false) {
            emit(&store, sender.is_some(), dry_run, &p)?;
        }
        if let Some(s) = &mut sender {
            s.step(&store)?;
        }
    }

    // 止められるときも、見つけたものは残す
    save(&mut store, &mut det, cursor.as_deref())?;
    if let Some(e) = &dead {
        queue.notice(format!("監視が止まった: {e}"));
    }
    if let Some(p) = queue.take(now(), true) {
        emit(&store, sender.is_some(), dry_run, &p)?;
    }
    if let Some(s) = &mut sender {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end && !s.rejected && s.fails == 0 {
            s.step(&store)?;
            if s.inflight.is_none() && store.next_outbox()?.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    match dead {
        Some(e) => bail!("監視を続けられない: {e}"),
        None => {
            log::info!("監視を終えた");
            Ok(())
        }
    }
}

fn save(store: &mut Store, det: &mut Detector, cursor: Option<&str>) -> Result<()> {
    store.save_baseline(&mut det.baseline).context("普段の動きを保存できない")?;
    match cursor {
        Some(c) => store.set_meta("journal_cursor", c),
        None => store.del_meta("journal_cursor"),
    }
}

fn emit(store: &Store, sending: bool, dry_run: bool, payload: &str) -> Result<()> {
    if dry_run {
        println!("{payload}");
    } else if sending {
        let n = store.push_outbox(now(), payload)?;
        if n > 0 {
            log::error!("送れない通知が溜まり、古いものを {n} 通捨てた");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Severity;

    fn f(s: Severity) -> Finding {
        Finding {
            rule: "tmp-exec", severity: s, title: "題", ts: 0, fields: vec![], key: String::new(), suppressed: 0
        }
    }

    const FAKE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/fake-journalctl");

    fn journal_events(cursor: Option<&str>) -> Vec<String> {
        let (tx, rx) = sync_channel(100);
        spawn_journal(tx, FAKE, cursor.map(String::from)).unwrap();
        rx.iter()
            .map(|e| match e {
                Event::Log(l) => l.message,
                Event::CursorLost => "(続きがない)".into(),
                Event::Dead(_) => "(終わり)".into(),
                _ => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn journal_catches_up_across_reboots_before_following() {
        // --follow は今回の起動のログしか返さない。前の起動のログ (old) も、重複なく読む
        assert_eq!(journal_events(Some("c0")), ["old", "new", "(終わり)"]);
        assert_eq!(journal_events(Some("gone")), ["(続きがない)", "live", "(終わり)"]);
        assert_eq!(journal_events(None), ["live", "(終わり)"]);
    }

    #[test]
    fn urgent_goes_soon_and_low_waits_for_the_digest() {
        let mut q = Queue::new(&Config::default(), Mode::Live);
        q.add(f(Severity::High), 100);
        q.add(f(Severity::Low), 100);
        assert!(q.take(102, false).is_none(), "少し待ってまとめる");
        assert!(q.take(105, false).unwrap().contains("HIGH"));
        assert!(q.take(200, false).is_none());
        assert!(q.take(3700, false).unwrap().contains("LOW"));
    }

    #[test]
    fn suppressed_findings_are_still_logged() {
        let f = Finding { fields: vec![("実行", "/tmp/a".into())], ..f(Severity::Medium) };
        assert_eq!(log_line(&f, false), "検出 MEDIUM tmp-exec 題 実行=\"/tmp/a\"");
        assert_eq!(log_line(&f, true), "検出 (重複のため通知しない) MEDIUM tmp-exec 題 実行=\"/tmp/a\"");
    }

    #[test]
    fn rate_limit_delays_but_keeps_findings() {
        let mut c = Config::default();
        c.notify.max_messages_per_hour = 1;
        let mut q = Queue::new(&c, Mode::Live);
        q.add(f(Severity::High), 0);
        assert!(q.take(10, false).is_some());
        q.add(f(Severity::Critical), 20);
        assert!(q.take(100, false).is_none());
        assert!(q.take(3610, false).unwrap().contains("CRITICAL"));
        assert!(q.take(9999, false).is_none());
    }

    #[test]
    fn shutdown_flushes_everything() {
        let mut q = Queue::new(&Config::default(), Mode::Live);
        assert!(q.take(0, true).is_none());
        q.add(f(Severity::High), 0);
        q.add(f(Severity::Low), 0);
        let s = q.take(0, true).unwrap();
        assert!(s.contains("HIGH") && s.contains("LOW"));
    }
}
