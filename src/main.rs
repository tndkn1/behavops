use anyhow::{Context, Result};
use behavops::audit::{Assembler, AuditSocket};
use behavops::config::{Config, dur};
use behavops::detect::{Baseline, Detector, Finding, RULES, Severity};
use behavops::notify::{Outcome, Report, render, send};
use behavops::store::Store;
use behavops::util::{Mode, local_time, now, setup_logging};
use behavops::{app, journal};
use clap::{Parser, Subcommand};
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;
use std::process::ExitCode;

/// ホストのログとプロセスの起動を見張り、怪しい動きと普段と違う動きを Slack に知らせる
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(short, long, global = true, default_value = "/etc/behavops/config.yaml")]
    config: String,
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 見張り続ける (systemd から動かす)
    Run {
        /// Slack に送らず、送る内容を標準出力に書く。状態 DB も変えない
        #[arg(long)]
        dry_run: bool,
    },
    /// 設定と、ログと監査イベントを読めるかを確かめる
    Check,
    /// Slack に試験の通知を送る
    TestNotify {
        /// 送らずに内容を表示する
        #[arg(long)]
        dry_run: bool,
    },
    /// 保存された記録 (audit.log か `journalctl -o json` の出力) を規則にかけて表示する。通知はしない
    Replay {
        file: String,
        /// 初めて見るプロセスも 1 件ずつ表示する
        #[arg(long)]
        all: bool,
    },
    /// 規則の一覧
    Rules,
    /// 覚えた普段の動きの一覧
    Baseline {
        /// 忘れて、学習を初めからやり直す (先に behavops.service を止める)
        #[arg(long)]
        reset: bool,
    },
}

fn main() -> ExitCode {
    // 状態 DB などを、作ったときから他のユーザーに読ませない
    // SAFETY: スレッドを作る前に呼ぶ。失敗しない
    unsafe { libc::umask(0o077) };
    let cli = Cli::parse();
    let mode = if matches!(cli.cmd, Cmd::Run { dry_run: false }) { Mode::Live } else { Mode::Test };
    setup_logging(mode, cli.verbose);
    match run(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            log::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<bool> {
    if matches!(cli.cmd, Cmd::Rules) {
        for r in RULES {
            println!("{:<9} {:<25} {}", r.severity.name(), r.id, r.title);
        }
        return Ok(true);
    }
    let cfg = Config::load(&cli.config)?;
    match &cli.cmd {
        Cmd::Run { dry_run } => app::run(&cfg, *dry_run).map(|_| true),
        Cmd::Check => Ok(check(&cfg)),
        Cmd::TestNotify { dry_run } => test_notify(&cfg, *dry_run),
        Cmd::Replay { file, all } => replay(&cfg, file, *all).map(|_| true),
        Cmd::Baseline { reset } => baseline(&cfg, *reset).map(|_| true),
        Cmd::Rules => unreachable!("上で処理した"),
    }
}

fn check(cfg: &Config) -> bool {
    let mut ok = true;
    let mut show = |name: &str, r: Result<()>| match r {
        Ok(()) => println!("OK  {name}"),
        Err(e) => {
            ok = false;
            println!("NG  {name}: {e:#}");
        }
    };
    show("設定", Ok(()));
    if cfg.sources.journal {
        show("journal を読む", journal::check());
    }
    if cfg.sources.audit {
        show("監査イベントを受け取る", AuditSocket::open().map(|_| ()));
    }
    if cfg.notify.enabled {
        show("Slack の Webhook URL", app::webhook_url(cfg).map(|_| ()));
    }
    ok
}

fn test_notify(cfg: &Config, dry_run: bool) -> Result<bool> {
    let item = Finding {
        rule: "tmp-exec",
        severity: Severity::Low,
        title: "これは試験の通知",
        ts: now(),
        fields: vec![("実行", "/tmp/example".into())],
        key: String::new(),
        suppressed: 0,
    };
    let p = render(Mode::Test, &cfg.host(), &cfg.notify, &Report { items: vec![item], notices: vec![] }).to_string();
    if dry_run {
        println!("{p}");
        return Ok(true);
    }
    Ok(match send(&app::webhook_url(cfg)?, &p) {
        Outcome::Sent => {
            println!("送った");
            true
        }
        Outcome::Retry(e, _) | Outcome::Rejected(e) => {
            log::error!("送れなかった: {e}");
            false
        }
    })
}

fn replay(cfg: &Config, file: &str, all: bool) -> Result<()> {
    let f = std::fs::File::open(file).with_context(|| format!("開けない: {file}"))?;
    let mut det = Detector::new(cfg, Baseline::default(), false)?;
    let mut asm = Assembler::default();
    let (mut execs, mut logs) = (0u64, 0u64);
    // (規則) → (件数, 鍵ごとの件数)
    let mut counts: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    for line in std::io::BufReader::new(f).split(b'\n') {
        let line = line?;
        let line = String::from_utf8_lossy(&line);
        let found = if line.starts_with('{') {
            journal::parse(&line).and_then(|l| {
                logs += 1;
                det.log(&l)
            })
        } else {
            asm.push_log_line(&line).and_then(|e| {
                execs += 1;
                det.exec(&e)
            })
        };
        let Some(f) = found else { continue };
        let n = counts.entry(f.rule).or_default().entry(f.key.clone()).or_default();
        *n += 1;
        if *n == 1 && (all || f.rule != "first-seen-process") {
            let fields: Vec<String> = f.fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
            println!("{} {} {} {}", local_time(f.ts), f.severity.name(), f.rule, fields.join(" | "));
        }
    }
    println!("---\nプロセスの起動 {execs} 件、ログ {logs} 件を調べた");
    for (r, keys) in counts {
        println!("{r}: {} 件 ({} 種類)", keys.values().sum::<u64>(), keys.len());
    }
    Ok(())
}

fn baseline(cfg: &Config, reset: bool) -> Result<()> {
    let path = Path::new(&cfg.data_dir).join("state.db");
    anyhow::ensure!(path.exists(), "状態 DB がない: {}", path.display());
    if reset {
        Store::open(&path)?.reset_baseline()?;
        println!("普段の動きを忘れた。次に始めたときから {} 学習する", cfg.learning.period);
        return Ok(());
    }
    let b = Store::open_copy(&path)?.load_baseline(
        now(),
        dur(&cfg.learning.period).as_secs() as i64,
        dur(&cfg.learning.forget_after).as_secs() as i64,
    )?;
    let mut v: Vec<_> = b.seen.iter().collect();
    v.sort();
    println!("# 種類|ユーザー|親 (SSH は接続元)|実行ファイル\t初めて\t最後 (数字と長い 16 進は # にまとめている)");
    for (k, (first, last)) in v {
        println!("{}\t{}\t{}", behavops::util::clean(k, 500), local_time(*first), local_time(*last));
    }
    println!("# {} 組。学習は {} まで", b.seen.len(), local_time(b.learn_until));
    Ok(())
}
