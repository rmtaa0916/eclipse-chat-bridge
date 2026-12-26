//! Local, read-only bridge from an authenticated transport to the legacy FIFO.
//! This is not an authentication mechanism or a network endpoint. The calling
//! ingress must independently verify the signed request and derive the exact
//! route binding; never construct these inputs from unverified carrier data.
//! No enqueue, command execution, ACK, receipt signing, or queue mutation.
#![cfg(target_os = "linux")]
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};

const MAX_RESULT: usize = 4 * 1024 * 1024;
const ROUTE_PREFIX: &str = "bridge:remote:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Https,
    GithubV3,
}
impl Carrier {
    fn name(self) -> &'static str {
        match self {
            // V3 forwards the very same encrypted inner exchange; it is
            // an outer delivery carrier, not a second authorization lane.
            Self::Https | Self::GithubV3 => "encrypted_v2",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidBinding,
    UnsafeStorage,
    Storage,
    InvalidReceipt,
    Oversize,
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Debug, Serialize)]
pub struct Observation {
    pub id: String,
    pub status: String,
    pub result: Option<Value>,
    /// Hash of the exact retained UTF-8 result bytes; not a signature.
    pub result_sha256: Option<String>,
}
fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn request_id(s: &str) -> bool {
    (8..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn storage(path: &Path) -> Result<(u64, u64), Error> {
    let parent = path.parent().ok_or(Error::UnsafeStorage)?;
    if !path.is_absolute()
        || path.file_name().and_then(|v| v.to_str()) != Some("bridge_queue.db")
        || path.canonicalize().map_err(|_| Error::UnsafeStorage)? != path
    {
        return Err(Error::UnsafeStorage);
    }
    let uid = unsafe { libc::geteuid() };
    let dir = fs::symlink_metadata(parent).map_err(|_| Error::UnsafeStorage)?;
    let file = fs::symlink_metadata(path).map_err(|_| Error::UnsafeStorage)?;
    if !dir.is_dir() || dir.uid() != uid || dir.permissions().mode() & 0o777 != 0o700
        || !file.is_file() || file.uid() != uid || file.nlink() != 1
        || file.permissions().mode() & 0o022 != 0
    {
        return Err(Error::UnsafeStorage);
    }
    Ok((file.dev(), file.ino()))
}

/// Exact lookup of the shared encrypted inner protocol, scope-derived route, ID and fingerprint.
/// Unknown or mismatched bindings are indistinguishable and yield None.
pub fn observe(
    db: &Path, carrier: Carrier, route_digest: &str, id: &str, fingerprint: &str,
) -> Result<Option<Observation>, Error> {
    if !digest(route_digest) || !digest(fingerprint) || !request_id(id) {
        return Err(Error::InvalidBinding);
    }
    let before = storage(db)?;
    let c = Connection::open_with_flags(
        db, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    c.busy_timeout(Duration::from_millis(250))?;
    c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA mmap_size=0; BEGIN DEFERRED;")?;
    if storage(db)? != before {
        return Err(Error::UnsafeStorage);
    }
    let route = format!("{ROUTE_PREFIX}{route_digest}");
    let row: Option<(String, Option<i64>, Option<String>)> = c.query_row(
        "SELECT status, CASE WHEN status IN ('COMPLETED','FAILED','DECLINED')          THEN length(CAST(result AS BLOB)) ELSE NULL END,          CASE WHEN status IN ('COMPLETED','FAILED','DECLINED') AND          length(CAST(result AS BLOB)) <= ?5 THEN result ELSE NULL END          FROM queue WHERE id=?1 AND protocol=?2 AND doc_id=?3 AND sha256=?4",
        params![id, carrier.name(), route, fingerprint, MAX_RESULT as i64],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?;
    if storage(db)? != before {
        return Err(Error::UnsafeStorage);
    }
    let Some((status, size, raw)) = row else { return Ok(None) };
    if !matches!(status.as_str(), "QUEUED" | "RUNNING" | "WAITING_AUTH" | "INTERRUPTED" |
        "COMPLETED" | "FAILED" | "DECLINED") {
        return Err(Error::InvalidReceipt);
    }
    if size.is_some_and(|n| n < 0 || n > MAX_RESULT as i64) {
        return Err(Error::Oversize);
    }
    let (result, result_sha256) = if let Some(raw) = raw {
        let value: Value = serde_json::from_str(&raw).map_err(|_| Error::InvalidReceipt)?;
        if !value.is_object() { return Err(Error::InvalidReceipt); }
        let expected = match status.as_str() {
            "COMPLETED" => "completed",
            "FAILED" => "error",
            "DECLINED" => "declined",
            _ => return Err(Error::InvalidReceipt),
        };
        if value.get("status").and_then(Value::as_str) != Some(expected) {
            return Err(Error::InvalidReceipt);
        }
        let sha = format!("{:x}", Sha256::digest(raw.as_bytes()));
        (Some(value), Some(sha))
    } else {
        // A legacy terminal row without a retained result proves no receipt.
        (None, None)
    };
    Ok(Some(Observation { id: id.into(), status, result, result_sha256 }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct Fixture { dir: PathBuf, db: PathBuf }
    impl Fixture {
        fn new() -> Self {
            let mut dir = std::env::temp_dir();
            dir.push(format!("legacy-carrier-status-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let dir = dir.canonicalize().unwrap();
            let db = dir.join("bridge_queue.db");
            let c = Connection::open(&db).unwrap();
            c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY, protocol TEXT, doc_id TEXT, sha256 TEXT, status TEXT, result TEXT)").unwrap();
            drop(c);
            Self { dir, db }
        }
        fn row(&self, carrier: &str, status: &str, result: Option<&str>) {
            let c = Connection::open(&self.db).unwrap();
            c.execute("INSERT INTO queue VALUES(?1,?2,?3,?4,?5,?6)",
                params!["request_123", carrier, format!("bridge:remote:{}", "a".repeat(64)), "b".repeat(64), status, result]).unwrap();
        }
        fn read(&self, carrier: Carrier, route: &str, fp: &str) -> Result<Option<Observation>, Error> {
            observe(&self.db, carrier, route, "request_123", fp)
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); } }
    #[test]
    fn exact_receipt_and_wrong_route_never_leak() {
        let f = Fixture::new();
        let raw = r#"{"status":"completed","result":{"exit_code":0}}"#;
        f.row("encrypted_v2", "COMPLETED", Some(raw));
        let v = f.read(Carrier::Https, &"a".repeat(64), &"b".repeat(64)).unwrap().unwrap();
        assert_eq!(v.result_sha256, Some(format!("{:x}", Sha256::digest(raw.as_bytes()))));
        let same = f.read(Carrier::GithubV3, &"a".repeat(64), &"b".repeat(64)).unwrap().unwrap();
        assert_eq!(same.result_sha256, v.result_sha256);
        assert!(f.read(Carrier::Https, &"c".repeat(64), &"b".repeat(64)).unwrap().is_none());
        assert!(f.read(Carrier::Https, &"a".repeat(64), &"c".repeat(64)).unwrap().is_none());
    }
    #[test]
    fn unfinished_or_uncertain_never_exposes_result() {
        let f = Fixture::new();
        f.row("encrypted_v2", "INTERRUPTED", Some(r#"{"status":"completed"}"#));
        let v = f.read(Carrier::GithubV3, &"a".repeat(64), &"b".repeat(64)).unwrap().unwrap();
        assert_eq!(v.status, "INTERRUPTED");
        assert!(v.result.is_none() && v.result_sha256.is_none());
    }
    #[test]
    fn docs_row_cannot_be_fetched_by_carrier() {
        let f = Fixture::new();
        f.row("chatgpt", "COMPLETED", Some(r#"{"status":"completed"}"#));
        assert!(f.read(Carrier::Https, &"a".repeat(64), &"b".repeat(64)).unwrap().is_none());
    }
    #[test]
    fn malformed_binding_and_inconsistent_terminal_rejected() {
        let f = Fixture::new();
        f.row("encrypted_v2", "COMPLETED", Some(r#"{"status":"error"}"#));
        assert_eq!(f.read(Carrier::Https, "bad", &"b".repeat(64)).unwrap_err(), Error::InvalidBinding);
        assert_eq!(f.read(Carrier::Https, &"a".repeat(64), &"b".repeat(64)).unwrap_err(), Error::InvalidReceipt);
    }
}
