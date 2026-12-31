use rusqlite::{
    params, Connection, OptionalExtension,
    TransactionBehavior,
};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Accepted { slot: i64, generation: i64 },
    Duplicate,
    Conflict,
    Full,
}

pub struct SlotQueue {
    db: Connection,
}

impl SlotQueue {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;

        db.execute_batch("
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS slots(
                slot INTEGER PRIMARY KEY,
                generation INTEGER NOT NULL DEFAULT 0,
                request_id TEXT UNIQUE
            );

            CREATE TABLE IF NOT EXISTS requests(
                id TEXT PRIMARY KEY,
                fingerprint TEXT NOT NULL,
                slot INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(
                    state IN ('queued','running',
                              'complete','uncertain')
                ),
                receipt TEXT
            );

            INSERT OR IGNORE INTO slots(slot)
                VALUES(1),(2),(3),(4);
        ")?;

        Ok(Self { db })
    }

    pub fn admit(
        &mut self,
        id: &str,
        fingerprint: &str,
    ) -> rusqlite::Result<Admission> {
        if id.len() < 8 || id.len() > 128 ||
           !id.bytes().all(|b|
               b.is_ascii_alphanumeric() ||
               b == 45 || b == 95
           ) ||
           fingerprint.len() != 64 ||
           !fingerprint.bytes().all(|b|
               b.is_ascii_hexdigit()
           ) {
            return Err(rusqlite::Error::InvalidQuery);
        }

        let tx = self.db.transaction_with_behavior(
            TransactionBehavior::Immediate
        )?;

        let previous: Option<String> = tx.query_row(
            "SELECT fingerprint FROM requests WHERE id=?1",
            [id], |r| r.get(0)
        ).optional()?;

        if let Some(previous) = previous {
            return Ok(if previous == fingerprint {
                Admission::Duplicate
            } else {
                Admission::Conflict
            });
        }

        let free: Option<(i64,i64)> = tx.query_row(
            "SELECT slot,generation FROM slots
             WHERE request_id IS NULL
             ORDER BY slot LIMIT 1",
            [], |r| Ok((r.get(0)?,r.get(1)?))
        ).optional()?;

        let Some((slot, previous_generation)) = free else {
            return Ok(Admission::Full);
        };

        let generation = previous_generation
            .checked_add(1)
            .ok_or(rusqlite::Error::InvalidQuery)?;

        tx.execute(
            "UPDATE slots SET generation=?1,request_id=?2
             WHERE slot=?3 AND request_id IS NULL",
            params![generation,id,slot]
        )?;

        tx.execute(
            "INSERT INTO requests
             (id,fingerprint,slot,generation,state)
             VALUES(?1,?2,?3,?4,'queued')",
            params![id,fingerprint,slot,generation]
        )?;

        tx.commit()?;

        Ok(Admission::Accepted { slot, generation })
    }

    pub fn claim(
        &mut self,
        id: &str,
        generation: i64,
    ) -> rusqlite::Result<bool> {
        Ok(self.db.execute(
            "UPDATE requests SET state='running'
             WHERE id=?1 AND generation=?2
             AND state='queued'",
            params![id,generation]
        )? == 1)
    }

    pub fn complete(
        &mut self,
        id: &str,
        generation: i64,
        receipt: &str,
    ) -> rusqlite::Result<bool> {
        if receipt.is_empty() || receipt.len() > 65536 {
            return Err(rusqlite::Error::InvalidQuery);
        }

        Ok(self.db.execute(
            "UPDATE requests
             SET state='complete',receipt=?3
             WHERE id=?1 AND generation=?2
             AND state='running'",
            params![id,generation,receipt]
        )? == 1)
    }

    pub fn acknowledge(
        &mut self,
        id: &str,
        generation: i64,
        exact_receipt: &str,
    ) -> rusqlite::Result<bool> {
        let tx = self.db.transaction_with_behavior(
            TransactionBehavior::Immediate
        )?;

        let changed = tx.execute(
            "UPDATE slots SET request_id=NULL
             WHERE request_id=?1 AND generation=?2
             AND EXISTS(
                 SELECT 1 FROM requests
                 WHERE id=?1 AND generation=?2
                 AND state='complete' AND receipt=?3
             )",
            params![id,generation,exact_receipt]
        )?;

        tx.commit()?;
        Ok(changed == 1)
    }

    // Invoke only after exclusive ownership and
    // previous worker termination are verified.
    pub fn receipt(
        &self,
        id: &str,
    ) -> rusqlite::Result<Option<String>> {
        let result: Option<Option<String>> = self.db.query_row(
            "SELECT receipt FROM requests
             WHERE id=?1 AND state='complete'",
            [id], |r| r.get(0)
        ).optional()?;
        Ok(result.flatten())
    }

    pub fn recover_interrupted(
        &mut self,
    ) -> rusqlite::Result<usize> {
        self.db.execute(
            "UPDATE requests SET state='uncertain'
             WHERE state='running'", []
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue() -> SlotQueue {
        SlotQueue::open(Path::new(":memory:")).unwrap()
    }

    fn hash() -> String {
        "a".repeat(64)
    }

    #[test]
    fn four_slot_capacity() {
        let mut q = queue();

        for n in 0..4 {
            assert!(matches!(
                q.admit(&format!("request-{n}"),&hash()).unwrap(),
                Admission::Accepted { .. }
            ));
        }

        assert_eq!(
            q.admit("request-5",&hash()).unwrap(),
            Admission::Full
        );
    }

    #[test]
    fn duplicate_and_conflict() {
        let mut q = queue();

        q.admit("request-1",&hash()).unwrap();

        assert_eq!(
            q.admit("request-1",&hash()).unwrap(),
            Admission::Duplicate
        );

        assert_eq!(
            q.admit("request-1",&"b".repeat(64)).unwrap(),
            Admission::Conflict
        );
    }

    #[test]
    fn reuse_preserves_deduplication() {
        let mut q = queue();

        q.admit("request-1",&hash()).unwrap();
        assert!(q.claim("request-1",1).unwrap());
        assert!(q.complete("request-1",1,"receipt").unwrap());
        assert!(q.acknowledge("request-1",1,"receipt").unwrap());

        assert_eq!(
            q.admit("request-2",&hash()).unwrap(),
            Admission::Accepted { slot:1,generation:2 }
        );

        assert_eq!(
            q.admit("request-1",&hash()).unwrap(),
            Admission::Duplicate
        );
    }

    #[test]
    fn stale_generation_rejected() {
        let mut q = queue();

        q.admit("request-1",&hash()).unwrap();

        assert!(!q.claim("request-1",0).unwrap());
        assert!(q.claim("request-1",1).unwrap());
        assert!(!q.complete("request-1",0,"x").unwrap());
    }

    #[test]
    fn interrupted_execution_is_held() {
        let mut q = queue();

        q.admit("request-1",&hash()).unwrap();
        q.claim("request-1",1).unwrap();

        assert_eq!(q.recover_interrupted().unwrap(),1);
        assert!(!q.claim("request-1",1).unwrap());
        assert!(!q.complete("request-1",1,"x").unwrap());
        assert!(!q.acknowledge("request-1",1,"x").unwrap());
    }

    #[test]
    fn acknowledgement_requires_exact_receipt() {
        let mut q = queue();

        q.admit("request-1",&hash()).unwrap();
        q.claim("request-1",1).unwrap();
        q.complete("request-1",1,"verified").unwrap();

        assert!(!q.acknowledge("request-1",1,"wrong").unwrap());
        assert!(q.acknowledge("request-1",1,"verified").unwrap());
        assert!(!q.acknowledge("request-1",1,"verified").unwrap());
    }

    #[test]
    fn invalid_request_rejected() {
        let mut q = queue();
        assert!(q.admit("../bad",&hash()).is_err());
        assert!(q.admit("request-1","bad").is_err());
    }

    #[test]
    fn double_claim_rejected() {
        let mut q = queue();
        q.admit("request-1",&hash()).unwrap();
        assert!(q.claim("request-1",1).unwrap());
        assert!(!q.claim("request-1",1).unwrap());
    }
}
