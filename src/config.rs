//! 設定 (/etc/behavops/config.yaml)。未知のキーはエラーにする (綴りの誤りを防ぐ)

use crate::detect::{RULES, Severity};
use crate::util::{glob, parse_duration};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// 通知に出す名前 (既定: hostname)
    pub host_label: String,
    pub data_dir: String,
    pub sources: Sources,
    pub learning: Learning,
    pub detection: Detection,
    pub exceptions: Vec<Exception>,
    pub notify: Notify,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sources {
    /// Linux audit からプロセスの起動を受け取る
    pub audit: bool,
    /// journald からログを読む
    pub journal: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Learning {
    /// 初めて動かしてから、普段の動きを覚えるだけの期間
    pub period: String,
    /// この期間見なかった動きは忘れる
    pub forget_after: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Detection {
    /// 使わない規則の id
    pub disable: Vec<String>,
    /// server-shell で見る親プロセスに足す名前 (glob)
    pub extra_server_parents: Vec<String>,
    /// 認証の失敗を数える時間と回数
    pub auth_window: String,
    pub auth_failures: usize,
}

/// 検出しない動き。書いた条件が全て一致したときだけ除く
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Exception {
    pub rule: String,
    pub exe: Option<String>,
    pub parent: Option<String>,
    pub user: Option<String>,
    pub args: Option<String>,
    pub ip: Option<String>,
    /// なぜ除くか (必須)
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Notify {
    pub enabled: bool,
    pub webhook_env: String,
    /// これ以上はすぐに送る。下回るものは digest_every ごとにまとめる
    pub immediate: Severity,
    pub digest_every: String,
    /// 同じ検出を送り直さない時間
    pub dedupe: String,
    pub max_messages_per_hour: usize,
    /// CRITICAL のときに付けるメンション (例: "<!here>")。空なら付けない
    pub mention: String,
    /// 通知とログにコマンドの引数を載せる (秘密らしいものは伏せる)
    pub show_args: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host_label: String::new(),
            data_dir: "/var/lib/behavops".into(),
            sources: Sources::default(),
            learning: Learning::default(),
            detection: Detection::default(),
            exceptions: vec![],
            notify: Notify::default(),
        }
    }
}

impl Default for Sources {
    fn default() -> Self {
        Sources { audit: true, journal: true }
    }
}

impl Default for Learning {
    fn default() -> Self {
        Learning { period: "7d".into(), forget_after: "90d".into() }
    }
}

impl Default for Detection {
    fn default() -> Self {
        Detection { disable: vec![], extra_server_parents: vec![], auth_window: "10m".into(), auth_failures: 5 }
    }
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            enabled: true,
            webhook_env: "SLACK_WEBHOOK_URL".into(),
            immediate: Severity::Medium,
            digest_every: "1h".into(),
            dedupe: "1h".into(),
            max_messages_per_hour: 20,
            mention: String::new(),
            show_args: true,
        }
    }
}

/// 読み込み時に組み立てた例外の条件
#[derive(Debug, Clone)]
pub struct CompiledException {
    pub rule: String,
    /// (属性名, 条件)
    pub conds: Vec<(&'static str, Regex)>,
}

impl Exception {
    fn compile(&self) -> Result<CompiledException> {
        if !RULES.iter().any(|r| r.id == self.rule) {
            bail!("rule {:?} は不明 (`behavops rules` で一覧)", self.rule);
        }
        if self.reason.trim().is_empty() {
            bail!("reason (なぜ除くか) がない");
        }
        let mut conds = vec![];
        for (k, v) in
            [("exe", &self.exe), ("parent", &self.parent), ("user", &self.user), ("args", &self.args), ("ip", &self.ip)]
        {
            if let Some(p) = v {
                conds.push((k, glob(p).with_context(|| format!("{k}: {p:?}"))?));
            }
        }
        if conds.is_empty() {
            bail!("条件がない (規則ごと止めるなら detection.disable に書く)");
        }
        Ok(CompiledException { rule: self.rule.clone(), conds })
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("設定を読めない: {path}"))?;
        Self::parse(&text).with_context(|| format!("設定が不正: {path}"))
    }

    pub fn parse(text: &str) -> Result<Config> {
        let c: Config = serde_saphyr::from_str(text)?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<()> {
        for (k, v) in [
            ("learning.period", &self.learning.period),
            ("learning.forget_after", &self.learning.forget_after),
            ("detection.auth_window", &self.detection.auth_window),
            ("notify.digest_every", &self.notify.digest_every),
            ("notify.dedupe", &self.notify.dedupe),
        ] {
            parse_duration(v).context(k)?;
        }
        if !self.sources.audit && !self.sources.journal {
            bail!("sources が全て無効");
        }
        if self.detection.auth_failures == 0 || self.detection.auth_failures > 1000 {
            bail!("detection.auth_failures は 1〜1000");
        }
        if self.notify.max_messages_per_hour == 0 {
            bail!("notify.max_messages_per_hour は 1 以上 (通知を止めるなら notify.enabled: false)");
        }
        for d in &self.detection.disable {
            if !RULES.iter().any(|r| r.id == d) {
                bail!("detection.disable の {d:?} は不明 (`behavops rules` で一覧)");
            }
        }
        for p in &self.detection.extra_server_parents {
            glob(p).context("detection.extra_server_parents")?;
        }
        self.compiled_exceptions().map(|_| ())
    }

    pub fn compiled_exceptions(&self) -> Result<Vec<CompiledException>> {
        self.exceptions
            .iter()
            .enumerate()
            .map(|(i, e)| e.compile().with_context(|| format!("exceptions の {} 件目", i + 1)))
            .collect()
    }

    pub fn host(&self) -> String {
        if !self.host_label.is_empty() {
            return self.host_label.clone();
        }
        std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_default()
    }
}

/// 検証済みの設定の期間。validate が先に確かめているので、ここでは失敗しない
pub fn dur(v: &str) -> Duration {
    parse_duration(v).expect("Config::validate で確かめた期間")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_equals_defaults() {
        let c = Config::parse(include_str!("../config/behavops.example.yaml")).unwrap();
        assert_eq!(format!("{c:?}"), format!("{:?}", Config::default()), "例は既定値をそのまま書いたもの");
    }

    #[test]
    fn rejects_mistakes() {
        for bad in [
            "notfy: {}",
            "learning: {period: 7}",
            "learning: {period: 7x}",
            "sources: {audit: false, journal: false}",
            "detection: {disable: [no-such-rule]}",
            "detection: {auth_failures: 0}",
            "notify: {immediate: URGENT}",
            "notify: {max_messages_per_hour: 0}",
            "exceptions: [{rule: tmp-exec, reason: x}]",
            "exceptions: [{rule: tmp-exec, exe: /tmp/a}]",
            "exceptions: [{rule: nope, exe: /tmp/a, reason: x}]",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        Config::parse("exceptions: [{rule: tmp-exec, exe: /tmp/a, reason: x}]").unwrap();
    }
}
