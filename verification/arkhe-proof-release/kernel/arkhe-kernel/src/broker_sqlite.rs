//! Optional standalone durable broker journal. Does not replace PostgreSQL.
use crate::broker::{AsyncDispatchJournal, DispatchJournal, Reservation};
use arkhe_core::Digest32;
use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot, watch};

pub struct SqliteDispatchJournal {
    connection: Connection,
    owners: HashMap<(String, Digest32), String>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum TransactionalResult {
    Executed(Vec<u8>),
    Replay(Vec<u8>),
    Uncertain,
}

fn transact_authenticated_in_tx<F>(
    tx: &rusqlite::Transaction<'_>,
    caller: &str,
    operation: Digest32,
    binding: Digest32,
    nonce: Digest32,
    effect: F,
) -> Result<TransactionalResult, String>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<Vec<u8>, String>,
{
    let old: Option<(Vec<u8>, String, Option<Vec<u8>>)> = tx
        .prepare_cached(
            "SELECT binding,status,receipt FROM broker_dispatch WHERE caller=?1 AND operation=?2",
        )
        .map_err(|e| e.to_string())?
        .query_row(params![caller, &operation.0[..]], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some((old, status, receipt)) = old {
        if old != binding.0 {
            return Err("broker parameter/policy conflict".into());
        }
        let same: bool = tx
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM broker_authenticated_consumption WHERE caller=?1 AND nonce=?2 AND operation=?3)",
            )
            .map_err(|e| e.to_string())?
            .query_row(params![caller, &nonce.0[..], &operation.0[..]], |r| {
                r.get(0)
            })
            .map_err(|e| e.to_string())?;
        if !same {
            return Err("authenticated nonce binding missing".into());
        }
        return match (status.as_str(), receipt) {
            ("COMPLETED", Some(r)) => Ok(TransactionalResult::Replay(r)),
            ("UNCERTAIN", None) => Ok(TransactionalResult::Uncertain),
            _ => Err("invalid persisted broker state".into()),
        };
    }
    let owner = uuid::Uuid::new_v4().to_string();
    tx.prepare_cached(
        "INSERT INTO broker_dispatch(caller,operation,binding,owner,status) VALUES(?1,?2,?3,?4,'UNCERTAIN')",
    )
    .map_err(|e| e.to_string())?
    .execute(params![caller, &operation.0[..], &binding.0[..], owner])
    .map_err(|e| e.to_string())?;
    tx.prepare_cached(
        "INSERT INTO broker_authenticated_consumption(caller,nonce,operation) VALUES(?1,?2,?3)",
    )
    .map_err(|e| e.to_string())?
    .execute(params![caller, &nonce.0[..], &operation.0[..]])
    .map_err(|_| "authenticated nonce already consumed".to_owned())?;
    let receipt = effect(tx)?;
    let n = tx
        .prepare_cached(
            "UPDATE broker_dispatch SET status='COMPLETED',receipt=?4 WHERE caller=?1 AND operation=?2 AND binding=?3 AND status='UNCERTAIN'",
        )
        .map_err(|e| e.to_string())?
        .execute(params![caller, &operation.0[..], &binding.0[..], &receipt])
        .map_err(|e| e.to_string())?;
    if n != 1 {
        return Err("invalid transactional completion".into());
    }
    Ok(TransactionalResult::Executed(receipt))
}

fn reserve_in_tx(
    tx: &rusqlite::Transaction<'_>,
    caller: &str,
    operation: Digest32,
    binding: Digest32,
    closed: Option<Digest32>,
    nonce: Option<Digest32>,
) -> Result<(Reservation, Option<String>), String> {
    let old: Option<(Vec<u8>, String, Option<Vec<u8>>)> = tx
        .prepare_cached(
            "SELECT binding,status,receipt FROM broker_dispatch WHERE caller=?1 AND operation=?2",
        )
        .map_err(|e| e.to_string())?
        .query_row(params![caller, &operation.0[..]], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some((old, status, receipt)) = old {
        if old != binding.0 {
            return Err("broker parameter/policy conflict".into());
        }
        if let Some(closed) = closed {
            let same: bool = tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM broker_closed_consumption WHERE closed=?1 AND caller=?2 AND operation=?3)",
                )
                .map_err(|e| e.to_string())?
                .query_row(params![&closed.0[..], caller, &operation.0[..]], |r| {
                    r.get(0)
                })
                .map_err(|e| e.to_string())?;
            if !same {
                return Err("closed-mandate consumption binding missing".into());
            }
        }
        if let Some(nonce) = nonce {
            let same: bool = tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM broker_authenticated_consumption WHERE caller=?1 AND nonce=?2 AND operation=?3)",
                )
                .map_err(|e| e.to_string())?
                .query_row(params![caller, &nonce.0[..], &operation.0[..]], |r| {
                    r.get(0)
                })
                .map_err(|e| e.to_string())?;
            if !same {
                return Err("authenticated nonce binding missing".into());
            }
        }
        let result = match (status.as_str(), receipt) {
            ("COMPLETED", Some(receipt)) => Reservation::Replay(receipt),
            ("UNCERTAIN", None) => Reservation::Uncertain,
            _ => return Err("invalid persisted broker state".into()),
        };
        return Ok((result, None));
    }
    let owner = uuid::Uuid::new_v4().to_string();
    tx.prepare_cached(
        "INSERT INTO broker_dispatch(caller,operation,binding,owner,status) VALUES(?1,?2,?3,?4,'UNCERTAIN')",
    )
    .map_err(|e| e.to_string())?
    .execute(params![caller, &operation.0[..], &binding.0[..], &owner])
    .map_err(|e| e.to_string())?;
    if let Some(closed) = closed {
        tx.prepare_cached(
            "INSERT INTO broker_closed_consumption(closed,caller,operation) VALUES(?1,?2,?3)",
        )
        .map_err(|e| e.to_string())?
        .execute(params![&closed.0[..], caller, &operation.0[..]])
        .map_err(|_| "closed mandate already consumed".to_owned())?;
    }
    if let Some(nonce) = nonce {
        tx.prepare_cached(
            "INSERT INTO broker_authenticated_consumption(caller,nonce,operation) VALUES(?1,?2,?3)",
        )
        .map_err(|e| e.to_string())?
        .execute(params![caller, &nonce.0[..], &operation.0[..]])
        .map_err(|_| "authenticated nonce already consumed".to_owned())?;
    }
    Ok((Reservation::Acquired, Some(owner)))
}

fn complete_in_tx(
    tx: &rusqlite::Transaction<'_>,
    caller: &str,
    operation: Digest32,
    binding: Digest32,
    owner: &str,
    receipt: &[u8],
) -> Result<(), String> {
    let n = tx
        .prepare_cached(
            "UPDATE broker_dispatch SET status='COMPLETED',receipt=?5 WHERE caller=?1 AND operation=?2 AND binding=?3 AND owner=?4 AND status='UNCERTAIN'",
        )
        .map_err(|e| e.to_string())?
        .execute(params![
            caller,
            &operation.0[..],
            &binding.0[..],
            owner,
            receipt
        ])
        .map_err(|e| e.to_string())?;
    if n != 1 {
        return Err("invalid broker completion transition".into());
    }
    Ok(())
}

impl SqliteDispatchJournal {
    /// Atomic only for effects written through this same SQLite transaction.
    /// The trusted callback MUST NOT perform network/filesystem/provider effects.
    /// On callback error/panic the local effect, nonce and reservation roll back.
    pub fn transact_authenticated<F>(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
        effect: F,
    ) -> Result<TransactionalResult, String>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<Vec<u8>, String>,
    {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let res = transact_authenticated_in_tx(&tx, caller, operation, binding, nonce, effect)?;
        if matches!(res, TransactionalResult::Executed(_)) {
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(res)
    }
}
impl SqliteDispatchJournal {
    pub fn open(path: &Path) -> Result<Self, String> {
        if path == Path::new(":memory:") || path.as_os_str().is_empty() {
            return Err("durable broker requires a filesystem database".into());
        }
        let connection = Connection::open(path).map_err(|e| e.to_string())?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS broker_dispatch(
            caller TEXT NOT NULL, operation BLOB NOT NULL, binding BLOB NOT NULL,
            owner TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('UNCERTAIN','COMPLETED')),
            receipt BLOB, PRIMARY KEY(caller,operation),
            CHECK((status='COMPLETED')=(receipt IS NOT NULL)));
          CREATE TABLE IF NOT EXISTS broker_closed_consumption(
            closed BLOB PRIMARY KEY NOT NULL, caller TEXT NOT NULL, operation BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS broker_authenticated_consumption(
            caller TEXT NOT NULL, nonce BLOB NOT NULL, operation BLOB NOT NULL, PRIMARY KEY(caller,nonce));",
            )
            .map_err(|e| e.to_string())?;
        Ok(Self {
            connection,
            owners: HashMap::new(),
        })
    }
    fn reserve_inner(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let (result, acquired_owner) =
            reserve_in_tx(&tx, caller, operation, binding, closed, nonce)?;
        tx.commit().map_err(|e| e.to_string())?;
        if let Some(owner) = acquired_owner {
            self.owners.insert((caller.into(), operation), owner);
        }
        Ok(result)
    }
}
impl DispatchJournal for SqliteDispatchJournal {
    fn reserve_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, None, Some(nonce))
    }
    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, None, None)
    }
    fn reserve_payment(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, Some(closed), None)
    }
    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let slot = (caller.into(), operation);
        let owner = self
            .owners
            .get(&slot)
            .ok_or("journal handle does not own reservation")?
            .clone();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        complete_in_tx(&tx, caller, operation, binding, &owner, receipt)?;
        tx.commit().map_err(|e| e.to_string())?;
        self.owners.remove(&slot);
        Ok(())
    }
}

const DEFAULT_CHANNEL_CAPACITY: usize = 256;
const MAX_BATCH_SIZE: usize = 64;

type LocalEffectFn =
    Box<dyn FnOnce(&rusqlite::Transaction<'_>) -> Result<Vec<u8>, String> + Send + 'static>;

enum JournalCommand {
    Reserve {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        reply: oneshot::Sender<Result<Reservation, String>>,
    },
    ReserveAuthenticated {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
        reply: oneshot::Sender<Result<Reservation, String>>,
    },
    ReservePayment {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        reply: oneshot::Sender<Result<Reservation, String>>,
    },
    Complete {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        receipt: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    TransactAuthenticated {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
        effect: LocalEffectFn,
        reply: oneshot::Sender<Result<TransactionalResult, String>>,
    },
}

impl JournalCommand {
    fn send_err(self, err: String) {
        match self {
            Self::Reserve { reply, .. }
            | Self::ReserveAuthenticated { reply, .. }
            | Self::ReservePayment { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::Complete { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::TransactAuthenticated { reply, .. } => {
                let _ = reply.send(Err(err));
            }
        }
    }
}

enum OwnerChange {
    Insert(String),
    Remove,
}

enum PendingReply {
    Reserve(
        oneshot::Sender<Result<Reservation, String>>,
        Result<Reservation, String>,
    ),
    Complete(oneshot::Sender<Result<(), String>>, Result<(), String>),
    TransactAuthenticated(
        oneshot::Sender<Result<TransactionalResult, String>>,
        Result<TransactionalResult, String>,
    ),
}

impl PendingReply {
    fn send(self) {
        match self {
            Self::Reserve(tx, res) => {
                let _ = tx.send(res);
            }
            Self::Complete(tx, res) => {
                let _ = tx.send(res);
            }
            Self::TransactAuthenticated(tx, res) => {
                let _ = tx.send(res);
            }
        }
    }

    fn send_err(self, err: String) {
        match self {
            Self::Reserve(tx, _) => {
                let _ = tx.send(Err(err));
            }
            Self::Complete(tx, _) => {
                let _ = tx.send(Err(err));
            }
            Self::TransactAuthenticated(tx, _) => {
                let _ = tx.send(Err(err));
            }
        }
    }
}

fn lookup_owner<'a>(
    owners: &'a HashMap<(String, Digest32), String>,
    staged: &'a HashMap<(String, Digest32), OwnerChange>,
    slot: &(String, Digest32),
) -> Option<&'a str> {
    match staged.get(slot) {
        Some(OwnerChange::Insert(owner)) => Some(owner.as_str()),
        Some(OwnerChange::Remove) => None,
        None => owners.get(slot).map(String::as_str),
    }
}

fn finish_savepoint<T>(
    tx: &rusqlite::Transaction<'_>,
    res: Result<T, String>,
) -> Result<Result<T, String>, String> {
    if res.is_ok() {
        tx.execute_batch("RELEASE SAVEPOINT cmd_sp")
            .map_err(|e| e.to_string())?;
        Ok(res)
    } else {
        tx.execute_batch("ROLLBACK TO SAVEPOINT cmd_sp; RELEASE SAVEPOINT cmd_sp")
            .map_err(|e| e.to_string())?;
        Ok(res)
    }
}

impl SqliteDispatchJournal {
    fn execute_batch(&mut self, batch: &mut Vec<JournalCommand>) {
        let tx = match self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(e) => {
                let err = e.to_string();
                for cmd in batch.drain(..) {
                    cmd.send_err(err.clone());
                }
                return;
            }
        };

        let mut staged_owners: HashMap<(String, Digest32), OwnerChange> = HashMap::new();
        let mut pending_replies: Vec<PendingReply> = Vec::with_capacity(batch.len());
        let mut abort_err: Option<String> = None;

        let mut drain = batch.drain(..);
        for cmd in drain.by_ref() {
            match cmd {
                JournalCommand::Reserve {
                    caller,
                    operation,
                    binding,
                    reply,
                } => {
                    if let Err(e) = tx.execute_batch("SAVEPOINT cmd_sp") {
                        let err = e.to_string();
                        let _ = reply.send(Err(err.clone()));
                        abort_err = Some(err);
                        break;
                    }
                    let res = reserve_in_tx(&tx, &caller, operation, binding, None, None);
                    match finish_savepoint(&tx, res) {
                        Ok(Ok((reservation, acquired_owner))) => {
                            if let Some(owner) = acquired_owner {
                                staged_owners
                                    .insert((caller, operation), OwnerChange::Insert(owner));
                            }
                            pending_replies.push(PendingReply::Reserve(reply, Ok(reservation)));
                        }
                        Ok(Err(err)) => {
                            pending_replies.push(PendingReply::Reserve(reply, Err(err)));
                        }
                        Err(fatal) => {
                            let _ = reply.send(Err(fatal.clone()));
                            abort_err = Some(fatal);
                            break;
                        }
                    }
                }
                JournalCommand::ReserveAuthenticated {
                    caller,
                    operation,
                    binding,
                    nonce,
                    reply,
                } => {
                    if let Err(e) = tx.execute_batch("SAVEPOINT cmd_sp") {
                        let err = e.to_string();
                        let _ = reply.send(Err(err.clone()));
                        abort_err = Some(err);
                        break;
                    }
                    let res = reserve_in_tx(&tx, &caller, operation, binding, None, Some(nonce));
                    match finish_savepoint(&tx, res) {
                        Ok(Ok((reservation, acquired_owner))) => {
                            if let Some(owner) = acquired_owner {
                                staged_owners
                                    .insert((caller, operation), OwnerChange::Insert(owner));
                            }
                            pending_replies.push(PendingReply::Reserve(reply, Ok(reservation)));
                        }
                        Ok(Err(err)) => {
                            pending_replies.push(PendingReply::Reserve(reply, Err(err)));
                        }
                        Err(fatal) => {
                            let _ = reply.send(Err(fatal.clone()));
                            abort_err = Some(fatal);
                            break;
                        }
                    }
                }
                JournalCommand::ReservePayment {
                    caller,
                    operation,
                    binding,
                    closed_mandate,
                    reply,
                } => {
                    if let Err(e) = tx.execute_batch("SAVEPOINT cmd_sp") {
                        let err = e.to_string();
                        let _ = reply.send(Err(err.clone()));
                        abort_err = Some(err);
                        break;
                    }
                    let res =
                        reserve_in_tx(&tx, &caller, operation, binding, Some(closed_mandate), None);
                    match finish_savepoint(&tx, res) {
                        Ok(Ok((reservation, acquired_owner))) => {
                            if let Some(owner) = acquired_owner {
                                staged_owners
                                    .insert((caller, operation), OwnerChange::Insert(owner));
                            }
                            pending_replies.push(PendingReply::Reserve(reply, Ok(reservation)));
                        }
                        Ok(Err(err)) => {
                            pending_replies.push(PendingReply::Reserve(reply, Err(err)));
                        }
                        Err(fatal) => {
                            let _ = reply.send(Err(fatal.clone()));
                            abort_err = Some(fatal);
                            break;
                        }
                    }
                }
                JournalCommand::Complete {
                    caller,
                    operation,
                    binding,
                    receipt,
                    reply,
                } => {
                    let slot = (caller.clone(), operation);
                    let Some(owner) =
                        lookup_owner(&self.owners, &staged_owners, &slot).map(str::to_owned)
                    else {
                        pending_replies.push(PendingReply::Complete(
                            reply,
                            Err("journal handle does not own reservation".into()),
                        ));
                        continue;
                    };
                    if let Err(e) = tx.execute_batch("SAVEPOINT cmd_sp") {
                        let err = e.to_string();
                        let _ = reply.send(Err(err.clone()));
                        abort_err = Some(err);
                        break;
                    }
                    let res = complete_in_tx(&tx, &caller, operation, binding, &owner, &receipt);
                    match finish_savepoint(&tx, res) {
                        Ok(Ok(())) => {
                            staged_owners.insert(slot, OwnerChange::Remove);
                            pending_replies.push(PendingReply::Complete(reply, Ok(())));
                        }
                        Ok(Err(err)) => {
                            pending_replies.push(PendingReply::Complete(reply, Err(err)));
                        }
                        Err(fatal) => {
                            let _ = reply.send(Err(fatal.clone()));
                            abort_err = Some(fatal);
                            break;
                        }
                    }
                }
                JournalCommand::TransactAuthenticated {
                    caller,
                    operation,
                    binding,
                    nonce,
                    effect,
                    reply,
                } => {
                    if let Err(e) = tx.execute_batch("SAVEPOINT cmd_sp") {
                        let err = e.to_string();
                        let _ = reply.send(Err(err.clone()));
                        abort_err = Some(err);
                        break;
                    }
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        transact_authenticated_in_tx(
                            &tx, &caller, operation, binding, nonce, effect,
                        )
                    }))
                    .unwrap_or_else(|payload| {
                        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                            (*s).to_owned()
                        } else if let Some(s) = payload.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "unknown panic".to_owned()
                        };
                        Err(format!("local transaction callback panicked: {msg}"))
                    });
                    match finish_savepoint(&tx, res) {
                        Ok(res) => {
                            pending_replies.push(PendingReply::TransactAuthenticated(reply, res));
                        }
                        Err(fatal) => {
                            let _ = reply.send(Err(fatal.clone()));
                            abort_err = Some(fatal);
                            break;
                        }
                    }
                }
            }
        }

        if let Some(err) = abort_err {
            drop(tx);
            for pending in pending_replies {
                pending.send_err(err.clone());
            }
            for remaining in drain {
                remaining.send_err(err.clone());
            }
            return;
        }

        if let Err(e) = tx.commit() {
            let err = e.to_string();
            for pending in pending_replies {
                pending.send_err(err.clone());
            }
            return;
        }

        for (slot, change) in staged_owners {
            match change {
                OwnerChange::Insert(owner) => {
                    self.owners.insert(slot, owner);
                }
                OwnerChange::Remove => {
                    self.owners.remove(&slot);
                }
            }
        }

        for pending in pending_replies {
            pending.send();
        }
    }
}

struct ExitSignal(watch::Sender<bool>);

impl Drop for ExitSignal {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct WorkerState {
    tx: Option<mpsc::Sender<JournalCommand>>,
    exited: watch::Receiver<bool>,
}

impl Drop for WorkerState {
    fn drop(&mut self) {
        // Close the command channel without blocking so the worker thread
        // drains queued commands, drops its SQLite connection, and exits cleanly.
        drop(self.tx.take());
    }
}

/// Async handle to a dedicated OS worker thread owning a single
/// [`SqliteDispatchJournal`]. Cloning shares the same worker thread and SQLite
/// connection; dropping the final handle closes the command channel without
/// blocking so the worker thread drains and exits cleanly. Call
/// [`AsyncSqliteDispatchJournal::shutdown`] for deterministic async teardown.
#[derive(Clone)]
pub struct AsyncSqliteDispatchJournal {
    state: Arc<WorkerState>,
}

impl AsyncSqliteDispatchJournal {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_capacity(path, DEFAULT_CHANNEL_CAPACITY)
    }

    pub fn open_with_capacity(path: &Path, capacity: usize) -> Result<Self, String> {
        if capacity == 0 {
            return Err("sqlite journal channel capacity must be at least 1".into());
        }
        let path_owned = path.to_path_buf();
        let (tx, mut rx) = mpsc::channel::<JournalCommand>(capacity);
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let (exit_tx, exit_rx) = watch::channel(false);

        let handle = std::thread::Builder::new()
            .name("arkhe-sqlite-journal".into())
            .spawn(move || {
                // Declared first so it drops after `journal` closes the SQLite connection.
                let _exit_signal = ExitSignal(exit_tx);
                let mut journal = match SqliteDispatchJournal::open(&path_owned) {
                    Ok(journal) => {
                        let _ = init_tx.send(Ok(()));
                        journal
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };

                let mut batch = Vec::with_capacity(MAX_BATCH_SIZE);
                while let Some(first) = rx.blocking_recv() {
                    batch.clear();
                    batch.push(first);
                    while batch.len() < MAX_BATCH_SIZE {
                        match rx.try_recv() {
                            Ok(cmd) => batch.push(cmd),
                            Err(_) => break,
                        }
                    }
                    journal.execute_batch(&mut batch);
                }
            })
            .map_err(|e| format!("failed to spawn sqlite journal worker thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                state: Arc::new(WorkerState {
                    tx: Some(tx),
                    exited: exit_rx,
                }),
            }),
            Ok(Err(err)) => {
                drop(tx);
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                drop(tx);
                let _ = handle.join();
                Err("sqlite journal worker exited during initialization".into())
            }
        }
    }

    /// Drops this handle and awaits worker thread teardown once the final
    /// handle has been dropped and all queued commands have drained.
    pub async fn shutdown(self) {
        let mut exited = self.state.exited.clone();
        drop(self);
        let _ = exited.wait_for(|done| *done).await;
    }

    fn sender(&self) -> Result<&mpsc::Sender<JournalCommand>, String> {
        self.state
            .tx
            .as_ref()
            .ok_or_else(|| "sqlite journal worker closed".to_owned())
    }

    /// Atomic only for effects written through this same SQLite transaction.
    /// The trusted callback MUST NOT perform network/filesystem/provider effects.
    /// On callback error/panic the local effect, nonce and reservation roll back
    /// without poisoning the worker thread.
    pub async fn transact_authenticated<F>(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
        effect: F,
    ) -> Result<TransactionalResult, String>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<Vec<u8>, String> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender()?
            .send(JournalCommand::TransactAuthenticated {
                caller: caller.to_owned(),
                operation,
                binding,
                nonce,
                effect: Box::new(effect),
                reply: reply_tx,
            })
            .await
            .map_err(|_| "sqlite journal worker closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "sqlite journal worker dropped response".to_owned())?
    }
}

#[async_trait]
impl AsyncDispatchJournal for AsyncSqliteDispatchJournal {
    async fn reserve_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender()?
            .send(JournalCommand::ReserveAuthenticated {
                caller: caller.to_owned(),
                operation,
                binding,
                nonce,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "sqlite journal worker closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "sqlite journal worker dropped response".to_owned())?
    }

    async fn reserve_payment(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
    ) -> Result<Reservation, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender()?
            .send(JournalCommand::ReservePayment {
                caller: caller.to_owned(),
                operation,
                binding,
                closed_mandate,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "sqlite journal worker closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "sqlite journal worker dropped response".to_owned())?
    }

    async fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender()?
            .send(JournalCommand::Reserve {
                caller: caller.to_owned(),
                operation,
                binding,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "sqlite journal worker closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "sqlite journal worker dropped response".to_owned())?
    }

    async fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.sender()?
            .send(JournalCommand::Complete {
                caller: caller.to_owned(),
                operation,
                binding,
                receipt: receipt.to_vec(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| "sqlite journal worker closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "sqlite journal worker dropped response".to_owned())?
    }
}
