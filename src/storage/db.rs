use crate::proxy::sse::TokenUsage;
use chrono::{Datelike, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct UsageRecord {
    pub period_key: String,
    pub key_id: String,
    pub client: String,
    pub model: String,
    pub usage: TokenUsage,
    pub status_code: u16,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRow {
    pub id: i64,
    pub ts_epoch: i64,
    pub level: String,
    pub key_id: String,
    pub message: String,
}

enum WriteCmd {
    Usage(UsageRecord),
    Alert {
        level: String,
        key_id: String,
        message: String,
    },
    ResetKey {
        key_id: String,
        period_key: String,
        ack: mpsc::Sender<()>,
    },
    Flush(mpsc::Sender<()>),
}

/// Compute the active monthly billing period string (`YYYY-MM`) respecting `reset_day` (UTC).
pub fn current_period_key(reset_day: u8) -> String {
    let now = Utc::now();
    let day = now.day() as u8;
    if day >= reset_day {
        format!("{:04}-{:02}", now.year(), now.month())
    } else if now.month() == 1 {
        format!("{:04}-12", now.year() - 1)
    } else {
        format!("{:04}-{:02}", now.year(), now.month() - 1)
    }
}

/// SQLite WAL ledger backed by 1 dedicated writer thread with a bounded queue.
/// Async handlers and Drop impls never block on SQLite I/O.
#[derive(Clone)]
pub struct Ledger {
    db_path: PathBuf,
    writer_tx: SyncSender<WriteCmd>,
}

impl Ledger {
    pub fn open(db_path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let conn = open_connection(db_path)?;
        init_schema(&conn)?;

        let (tx, rx) = mpsc::sync_channel::<WriteCmd>(256);
        thread::Builder::new()
            .name("switchgate-db-writer".into())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WriteCmd::Usage(rec) => {
                            let ts = Utc::now().timestamp();
                            let _ = conn.execute(
                                "INSERT INTO usage_events (
                                    ts_epoch, period_key, key_id, client, model,
                                    input_tokens, output_tokens, cache_write_tokens,
                                    cache_read_tokens, status_code, partial
                                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                                params![
                                    ts,
                                    rec.period_key,
                                    rec.key_id,
                                    rec.client,
                                    rec.model,
                                    rec.usage.input_tokens as i64,
                                    rec.usage.output_tokens as i64,
                                    rec.usage.cache_creation_input_tokens as i64,
                                    rec.usage.cache_read_input_tokens as i64,
                                    i64::from(rec.status_code),
                                    i64::from(rec.partial),
                                ],
                            );
                        }
                        WriteCmd::Alert {
                            level,
                            key_id,
                            message,
                        } => {
                            let ts = Utc::now().timestamp();
                            let _ = conn.execute(
                                "INSERT INTO alert_events (ts_epoch, level, key_id, message)
                                 VALUES (?1, ?2, ?3, ?4)",
                                params![ts, level, key_id, message],
                            );
                        }
                        WriteCmd::ResetKey {
                            key_id,
                            period_key,
                            ack,
                        } => {
                            let _ = conn.execute(
                                "DELETE FROM usage_events WHERE key_id = ?1 AND period_key = ?2",
                                params![key_id, period_key],
                            );
                            let _ = ack.send(());
                        }
                        WriteCmd::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            })?;

        Ok(Self {
            db_path: db_path.to_path_buf(),
            writer_tx: tx,
        })
    }

    pub fn record_usage(&self, rec: UsageRecord) {
        let _ = self.writer_tx.try_send(WriteCmd::Usage(rec));
    }

    pub fn record_alert(&self, level: &str, key_id: &str, message: &str) {
        let _ = self.writer_tx.try_send(WriteCmd::Alert {
            level: level.to_string(),
            key_id: key_id.to_string(),
            message: message.to_string(),
        });
    }

    pub fn reset_key_period(&self, key_id: &str, period_key: &str) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self
            .writer_tx
            .send(WriteCmd::ResetKey {
                key_id: key_id.to_string(),
                period_key: period_key.to_string(),
                ack: ack_tx,
            })
            .is_ok()
        {
            let _ = ack_rx.recv();
        }
    }

    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.writer_tx.send(WriteCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    pub fn monthly_totals(
        &self,
        period_key: &str,
    ) -> Result<HashMap<String, TokenUsage>, StorageError> {
        let conn = open_connection(&self.db_path)?;
        let mut stmt = conn.prepare(
            "SELECT key_id,
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(cache_write_tokens), 0),
                    COALESCE(SUM(cache_read_tokens), 0)
             FROM usage_events
             WHERE period_key = ?1
             GROUP BY key_id",
        )?;
        let rows = stmt.query_map(params![period_key], |row| {
            Ok((
                row.get::<_, String>(0)?,
                TokenUsage {
                    input_tokens: row.get::<_, i64>(1)?.max(0) as u64,
                    output_tokens: row.get::<_, i64>(2)?.max(0) as u64,
                    cache_creation_input_tokens: row.get::<_, i64>(3)?.max(0) as u64,
                    cache_read_input_tokens: row.get::<_, i64>(4)?.max(0) as u64,
                },
            ))
        })?;

        let mut map = HashMap::new();
        for item in rows {
            let (k, u) = item?;
            map.insert(k, u);
        }
        Ok(map)
    }

    pub fn recent_alerts(&self, limit: usize) -> Result<Vec<AlertRow>, StorageError> {
        let conn = open_connection(&self.db_path)?;
        let mut stmt = conn.prepare(
            "SELECT id, ts_epoch, level, key_id, message
             FROM alert_events
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AlertRow {
                id: row.get(0)?,
                ts_epoch: row.get(1)?,
                level: row.get(2)?,
                key_id: row.get(3)?,
                message: row.get(4)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn open_connection(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -1024;
         PRAGMA busy_timeout = 3000;",
    )?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS usage_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_epoch INTEGER NOT NULL,
            period_key TEXT NOT NULL,
            key_id TEXT NOT NULL,
            client TEXT NOT NULL,
            model TEXT NOT NULL,
            input_tokens INTEGER NOT NULL,
            output_tokens INTEGER NOT NULL,
            cache_write_tokens INTEGER NOT NULL,
            cache_read_tokens INTEGER NOT NULL,
            status_code INTEGER NOT NULL,
            partial INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_usage_period_key
            ON usage_events (period_key, key_id);
        CREATE INDEX IF NOT EXISTS idx_usage_totals
            ON usage_events (period_key, key_id, input_tokens, output_tokens,
                             cache_write_tokens, cache_read_tokens);

        CREATE TABLE IF NOT EXISTS alert_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_epoch INTEGER NOT NULL,
            level TEXT NOT NULL,
            key_id TEXT NOT NULL,
            message TEXT NOT NULL
        );",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn records_and_aggregates_four_counters_and_resets() {
        let tmp = TempDir::new().unwrap();
        let ledger = Ledger::open(&tmp.path().join("usage.db")).unwrap();

        ledger.record_usage(UsageRecord {
            period_key: "2026-12".into(),
            key_id: "key1".into(),
            client: "claude-code".into(),
            model: "claude-haiku-5-5".into(),
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                cache_creation_input_tokens: 200,
                cache_read_input_tokens: 1000,
            },
            status_code: 200,
            partial: false,
        });
        ledger.record_usage(UsageRecord {
            period_key: "2026-12".into(),
            key_id: "key1".into(),
            client: "opencode".into(),
            model: "claude-haiku-5-5".into(),
            usage: TokenUsage {
                input_tokens: 20,
                output_tokens: 10,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 500,
            },
            status_code: 200,
            partial: true,
        });
        ledger.flush();

        let totals = ledger.monthly_totals("2026-12").unwrap();
        let k1 = totals.get("key1").unwrap();
        assert_eq!(k1.input_tokens, 120);
        assert_eq!(k1.output_tokens, 60);
        assert_eq!(k1.cache_creation_input_tokens, 200);
        assert_eq!(k1.cache_read_input_tokens, 1500);

        ledger.reset_key_period("key1", "2026-12");
        let after = ledger.monthly_totals("2026-12").unwrap();
        assert!(!after.contains_key("key1"));
    }
}
