//! 状態 DB (SQLite)。普段の動きの一覧・送る前の通知・journal を読んだ位置を持つ

use crate::detect::Baseline;
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::path::Path;

/// 送れない間に溜める通知の上限
pub const MAX_OUTBOX: i64 = 200;

pub struct Store {
    db: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS baseline (key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, payload TEXT NOT NULL) STRICT;
";

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Connection::open(path).with_context(|| format!("状態 DB を開けない: {}", path.display()))?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
    }

    /// dry-run 用。今の状態があれば写して使い、元の DB には書かない
    pub fn open_copy(path: &Path) -> Result<Store> {
        let mut db = Connection::open_in_memory()?;
        if path.exists() {
            let src = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .with_context(|| format!("状態 DB を読めない: {}", path.display()))?;
            rusqlite::backup::Backup::new(&src, &mut db)?.run_to_completion(1000, std::time::Duration::ZERO, None)?;
        }
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.db.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", [key, value])?;
        Ok(())
    }

    pub fn del_meta(&self, key: &str) -> Result<()> {
        self.db.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// 古いものを忘れてから、一覧を読む。学習の始まりは初めて動かした時刻
    pub fn load_baseline(&self, now: i64, learn: i64, forget: i64) -> Result<Baseline> {
        let started = match self.meta("learning_started")?.and_then(|s| s.parse::<i64>().ok()) {
            Some(t) => t,
            None => {
                self.set_meta("learning_started", &now.to_string())?;
                now
            }
        };
        self.db.execute("DELETE FROM baseline WHERE last_seen < ?1", [now - forget])?;
        let mut b = Baseline { learn_until: started + learn, ..Default::default() };
        let mut st = self.db.prepare("SELECT key, first_seen, last_seen FROM baseline")?;
        for r in st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))? {
            let (k, v) = r?;
            b.seen.insert(k, v);
        }
        Ok(b)
    }

    pub fn save_baseline(&mut self, b: &mut Baseline) -> Result<()> {
        if b.dirty.is_empty() {
            return Ok(());
        }
        let tx = self.db.transaction()?;
        for k in &b.dirty {
            if let Some((first, last)) = b.seen.get(k) {
                tx.execute(
                    "INSERT INTO baseline (key, first_seen, last_seen) VALUES (?1, ?2, ?3)
                     ON CONFLICT (key) DO UPDATE SET last_seen = excluded.last_seen",
                    params![k, first, last],
                )?;
            }
        }
        tx.commit()?;
        b.dirty.clear();
        Ok(())
    }

    /// 学習をやり直す
    pub fn reset_baseline(&mut self) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM baseline", [])?;
        tx.execute("DELETE FROM meta WHERE key IN ('learning_started', 'learning_done')", [])?;
        tx.commit()?;
        Ok(())
    }

    /// 送る通知を足す。上限を超えて捨てた古い通知の数を返す
    pub fn push_outbox(&self, now: i64, payload: &str) -> Result<usize> {
        self.db.execute("INSERT INTO outbox (created, payload) VALUES (?1, ?2)", params![now, payload])?;
        Ok(self.db.execute(
            "DELETE FROM outbox WHERE id NOT IN (SELECT id FROM outbox ORDER BY id DESC LIMIT ?1)",
            [MAX_OUTBOX],
        )?)
    }

    pub fn next_outbox(&self) -> Result<Option<(i64, String)>> {
        Ok(self
            .db
            .query_row("SELECT id, payload FROM outbox ORDER BY id LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?)
    }

    pub fn delete_outbox(&self, id: i64) -> Result<()> {
        self.db.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_survives_restart_and_forgets() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.db");
        let mut s = Store::open(&p).unwrap();
        let mut b = s.load_baseline(1000, 100, 500).unwrap();
        assert_eq!(b.learn_until, 1100);
        b.seen.insert("a".into(), (1000, 1000));
        b.seen.insert("b".into(), (1000, 1400));
        b.dirty = vec!["a".into(), "b".into()];
        s.save_baseline(&mut b).unwrap();
        drop(s);
        let mut s = Store::open(&p).unwrap();
        let b = s.load_baseline(1600, 100, 500).unwrap();
        assert_eq!(b.learn_until, 1100, "再起動で学習をやり直さない");
        assert!(!b.seen.contains_key("a") && b.seen.contains_key("b"));
        s.reset_baseline().unwrap();
        assert_eq!(s.load_baseline(2000, 100, 500).unwrap().learn_until, 2100);
    }

    #[test]
    fn outbox_is_ordered_and_bounded() {
        let s = Store::open_copy(Path::new("/nonexistent/state.db")).unwrap();
        for i in 0..MAX_OUTBOX {
            assert_eq!(s.push_outbox(0, &i.to_string()).unwrap(), 0);
        }
        assert_eq!(s.push_outbox(0, "last").unwrap(), 1);
        let (id, p) = s.next_outbox().unwrap().unwrap();
        assert_eq!(p, "1");
        s.delete_outbox(id).unwrap();
        assert_eq!(s.next_outbox().unwrap().unwrap().1, "2");
    }

    #[test]
    fn dry_run_copy_does_not_touch_the_original() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.db");
        Store::open(&p).unwrap().set_meta("k", "1").unwrap();
        let c = Store::open_copy(&p).unwrap();
        assert_eq!(c.meta("k").unwrap().as_deref(), Some("1"));
        c.set_meta("k", "2").unwrap();
        assert_eq!(Store::open(&p).unwrap().meta("k").unwrap().as_deref(), Some("1"));
    }
}
