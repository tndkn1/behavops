//! Slack Incoming Webhook への通知

use crate::config::Notify;
use crate::detect::{Finding, Severity};
use crate::util::{Mode, clean, local_time, redact};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::time::Duration;

const MAX_TEXT: usize = 2900; // section の text は 3000 文字まで
/// 1 通に詳しく載せる件数。残りは規則ごとの件数にする
pub const MAX_ITEMS: usize = 20;
const TIMEOUT: Duration = Duration::from_secs(20);

/// 1 通の中身
#[derive(Debug, Default)]
pub struct Report {
    pub items: Vec<Finding>,
    /// behavops 自身の知らせ (監視の開始・取りこぼしなど)
    pub notices: Vec<String>,
}

fn icon(s: Severity) -> &'static str {
    match s {
        Severity::Critical => ":red_circle:",
        Severity::High => ":large_orange_circle:",
        Severity::Medium => ":large_yellow_circle:",
        Severity::Low => ":white_circle:",
    }
}

/// Slack の記法として働く文字を無効にする。検出した文字列から、メンションやリンクを作らせない
fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn code(s: &str) -> String {
    format!("`{}`", esc(s).replace('`', "'"))
}

fn section(t: &str) -> Value {
    json!({"type": "section", "text": {"type": "mrkdwn", "text": t}})
}

fn item(f: &Finding) -> String {
    let mut s = format!("{} *{}* {}  {}", icon(f.severity), f.title, f.severity.name(), code(f.rule));
    s += &format!("\n{}", local_time(f.ts));
    if f.suppressed > 0 {
        s += &format!(" (前の知らせの後、同じものを {} 回抑えた)", f.suppressed);
    }
    for (k, v) in f.fields.iter().filter(|(_, v)| !v.is_empty()) {
        s += &format!("\n{k}: {}", code(v));
    }
    if s.chars().count() > MAX_TEXT { clean_keep_lines(&s) } else { s }
}

fn clean_keep_lines(s: &str) -> String {
    s.chars().take(MAX_TEXT - 1).collect::<String>() + "…"
}

/// 本番か試験かの印はここだけで付ける。呼び出し側が付け忘れることはない
pub fn render(mode: Mode, host: &str, cfg: &Notify, r: &Report) -> Value {
    let mut items: Vec<&Finding> = r.items.iter().collect();
    items.sort_by_key(|f| (std::cmp::Reverse(f.severity), f.ts));
    let host = clean(host, 80);
    let summary = match items.first() {
        Some(f) if items.len() == 1 => f.title.to_string(),
        Some(f) => format!("{} ほか 計 {} 件", f.title, items.len()),
        None => "お知らせ".into(),
    };
    let head = format!("{} behavops {host}", mode.tag());
    let mut blocks = vec![json!({"type": "header", "text": {"type": "plain_text", "text": head}})];
    if !cfg.mention.is_empty() && items.iter().any(|f| f.severity == Severity::Critical) {
        blocks.push(section(&cfg.mention));
    }
    blocks.extend(items.iter().take(MAX_ITEMS).map(|f| section(&item(f))));
    if items.len() > MAX_ITEMS {
        let mut counts = std::collections::BTreeMap::new();
        for f in &items[MAX_ITEMS..] {
            *counts.entry(f.title).or_insert(0) += 1;
        }
        let list: Vec<String> = counts.iter().map(|(t, n)| format!("• {t}: {n} 件")).collect();
        blocks.push(section(&format!("ほか {} 件 (ログに全件ある)\n{}", items.len() - MAX_ITEMS, list.join("\n"))));
    }
    for n in r.notices.iter().take(10) {
        blocks.push(section(&format!(":information_source: {}", esc(&clean(n, 1000)))));
    }
    json!({"text": format!("{head}: {}", esc(&summary)), "blocks": blocks})
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Sent,
    /// 時間をおいて送り直す。秒数は Slack の指定 (Retry-After)
    Retry(String, Option<u64>),
    /// 送り直しても通らない (URL の無効など)
    Rejected(String),
}

pub fn check_url(url: &str) -> Result<()> {
    // 試験用の偽のサーバーだけ http を許す
    if url.starts_with("https://") || url.starts_with("http://127.0.0.1:") {
        return Ok(());
    }
    bail!("Slack の Webhook URL が https:// で始まっていない")
}

/// 秘密 (URL) を含みうるエラー文から、それを外す
fn scrub(e: &str, url: &str) -> String {
    let path = url.split_once("://").map_or(url, |(_, r)| r);
    clean(&redact(&e.replace(url, "(URL)").replace(path, "(URL)")), 300)
}

pub fn send(url: &str, payload: &str) -> Outcome {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let resp = agent.post(url).header("Content-Type", "application/json").send(payload.as_bytes());
    let mut resp = match resp {
        Ok(r) => r,
        Err(e @ (ureq::Error::BadUri(_) | ureq::Error::Http(_))) => {
            return Outcome::Rejected(scrub(&e.to_string(), url));
        }
        Err(e) => return Outcome::Retry(scrub(&e.to_string(), url), None),
    };
    let status = resp.status().as_u16();
    let after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    let body = resp.body_mut().with_config().limit(4096).read_to_string().unwrap_or_default();
    let msg = scrub(&format!("Slack の応答 {status} {}", body.trim()), url);
    match status {
        200 => Outcome::Sent,
        429 | 500..=599 => Outcome::Retry(msg, after),
        _ => Outcome::Rejected(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(sev: Severity, v: &str) -> Finding {
        Finding {
            rule: "tmp-exec",
            severity: sev,
            title: "題",
            ts: 0,
            fields: vec![("引数", v.into())],
            key: String::new(),
            suppressed: 0,
        }
    }

    #[test]
    fn every_message_is_marked() {
        for (m, tag) in [(Mode::Live, "[本番]"), (Mode::Test, "[試験]")] {
            let v = render(m, "h", &Notify::default(), &Report::default());
            assert!(v["text"].as_str().unwrap().starts_with(tag));
            assert!(v["blocks"][0]["text"]["text"].as_str().unwrap().starts_with(tag));
        }
    }

    #[test]
    fn detected_text_cannot_mention_or_link() {
        let r = Report {
            items: vec![finding(Severity::Low, "`<!channel> <https://evil.example|click>`")],
            notices: vec!["<!here>".into()],
        };
        let s = render(Mode::Live, "h", &Notify::default(), &r).to_string();
        assert!(!s.contains("<!") && !s.contains("<http"), "{s}");
    }

    #[test]
    fn fits_in_slack_limits() {
        let n = Notify { mention: "<!here>".into(), ..Default::default() };
        let mut items = vec![finding(Severity::Low, &"&".repeat(5000)); 500];
        items.push(finding(Severity::Critical, "x"));
        let v = render(Mode::Live, &"h".repeat(500), &n, &Report { items, notices: vec!["n".repeat(5000); 50] });
        let b = v["blocks"].as_array().unwrap();
        assert!(b.len() <= 50);
        assert!(b[0]["text"]["text"].as_str().unwrap().chars().count() <= 150);
        assert!(b.iter().all(|b| b["text"]["text"].as_str().unwrap().chars().count() <= 3000));
        assert_eq!(b[1]["text"]["text"], "<!here>");
        assert!(b[2]["text"]["text"].as_str().unwrap().contains("CRITICAL"), "重いものが先");
    }

    #[test]
    fn errors_do_not_leak_the_url() {
        let secret = "SECRETPART";
        for url in [format!("http://127.0.0.1:1/services/{secret}"), format!("http://127.0.0.1:1/a b/{secret}")] {
            let o = format!("{:?}", send(&url, "{}"));
            assert!(!o.contains(secret), "{o}");
            assert!(!o.contains("Sent"));
        }
        let url = format!("https://hooks.slack.com/services/T/B/{secret}");
        assert!(!scrub(&format!("error for {url}"), &url).contains(secret));
        assert!(!scrub(&format!("hooks.slack.com/services/T/B/{secret}"), &url).contains(secret));
        assert!(check_url("http://hooks.slack.com/x").is_err());
        assert!(check_url(&url).is_ok());
    }
}
