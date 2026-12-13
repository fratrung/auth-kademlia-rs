//! Key-value storage with TTL expiry, in memory or also on disk.
//!
//! `IStorage` is synchronous. Network paths use `writer` (ADR 0009). `ForgetfulStorage` keeps
//! its entries in a `DashMap`. Given a data directory it also keeps each one
//! in a file (`durable`): a new or changed record is on the device before the
//! write returns. A renewal of the same bytes only moves the expiry, in
//! memory; the next `flush_renewals` writes every expiry renewed since the
//! records' files were written, all in one file, and the record files stay
//! as they are. Once a DID record expires, its position and digest
//! are remembered for one more TTL (`marker`). Expiry is lazy:
//! reads check it, and `prune_expired` reclaims what expired.
//!
//! A store opens its directory one file at a time, within its budget. A
//! live DID record that does not fit stays in its file and is held by its
//! position and the SHA-256 of its bytes (`Slot::OnDisk`), so that a budget
//! lowered below what the directory holds never lets a lower position, nor
//! another record at its own, replace it.
//!
//! Persistent times are milliseconds since the Unix epoch, so that a record keeps the
//! rest of its TTL across a restart.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::clock::{self, Clock, LocalClock};

mod writer;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;

use crate::auth_handler::tree::tree_form;
use crate::durable::{DurableDir, Renewals, Stored, Written};
use crate::utils::{digest_bytes, ID_LEN};

/// Two weeks in seconds — the default record TTL used by AuthKademlia.
pub const DEFAULT_TTL: i64 = 14 * 24 * 60 * 60;

/// Default per-node storage budget: 512 MiB of keys and values.
pub const DEFAULT_MAX_STORAGE_BYTES: usize = 512 * 1024 * 1024;

/// How often the renewals of a persistent store reach the device: the
/// period of the republication that renews its records, one day. A power
/// cut loses at most that much of a record's TTL, never the record.
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// What a marker costs in the storage budget besides its key: its position,
/// its deadline and the SHA-256 of the record that expired there.
const MARKER_BYTES: usize = 8 + 8 + ID_LEN;

/// What a record held on disk costs in the storage budget besides its key:
/// its position, the SHA-256 of its bytes and its two times.
const ON_DISK_BYTES: usize = 8 + ID_LEN + 8 + 8;

/// How many records held on disk beyond the budget are read from their
/// files at once to answer other nodes. Beyond it a request is answered as
/// if the record were not held, so that a burst of reads costs at most this
/// many records of memory, up to 255 KiB each, and no queue.
pub const MAX_DISK_READS: usize = 8;

/// Result of an atomic storage write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageWriteStatus {
    Stored,
    AlreadyStored,
    Conflict,
    CapacityExceeded,
    /// Durability could not be confirmed. A rename may have succeeded.
    WriteFailed,
}

/// Result of `IStorage::replace_if`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceStatus {
    /// The stored value was the expected one, and is now the new one.
    Replaced,
    /// The key holds another value, an expired one, or none: nothing written.
    Changed,
    /// The new value does not fit in the storage budget: nothing written.
    CapacityExceeded,
    /// Durability could not be confirmed. A rename may have succeeded.
    WriteFailed,
}

/// Synchronous key-value store interface. With persistent storage, single-key
/// operations can block on disk for this key. Iterators see installed values.
/// The server uses the asynchronous methods in `storage::writer`.
///
/// All methods take `&self` — implementations must be internally synchronized
/// (e.g. via `DashMap` or `Mutex`) so they can be shared across async tasks.
///
/// While `ForgetfulStorage` remembers an expired DID, both `set` and
/// `insert_if_absent` return `Conflict` unless the incoming record has a
/// higher position or matches the remembered position and any saved digest.
pub trait IStorage: Send + Sync {
    /// Insert or replace a key-value pair.
    fn set(&self, key: Vec<u8>, value: Vec<u8>) -> StorageWriteStatus;

    /// Atomically insert `key → value` only if the key is absent.
    /// An identical live value is idempotent; a different value is a conflict.
    fn insert_if_absent(&self, key: Vec<u8>, value: Vec<u8>) -> StorageWriteStatus;

    /// Atomically replace `expected` with `new` under `key`, only if `key`
    /// still holds `expected` and it has not expired: a compare-and-swap, so
    /// that a replica replaces only the record it checked. The new value
    /// gets a fresh expiry.
    fn replace_if(&self, key: &[u8], expected: &[u8], new: Vec<u8>) -> ReplaceStatus;

    /// Retrieve a value, returning `default` if the key is absent.
    fn get_default(&self, key: &[u8], default: Option<Vec<u8>>) -> Option<Vec<u8>>;

    /// Retrieve a value, returning `None` if the key is absent.
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get_default(key, None)
    }

    /// Return all `(key, value)` pairs whose insertion time is older than
    /// `seconds_old` seconds.
    fn iter_older_than(&self, seconds_old: u64) -> Vec<(Vec<u8>, Vec<u8>)>;

    /// Return all non-expired `(key, value)` pairs.
    fn iter_all(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
}

/// The position of `value` if it is a DID record of `key`.
fn position_of(key: &[u8], value: &[u8]) -> Option<u64> {
    let key: &[u8; ID_LEN] = key.try_into().ok()?;
    tree_form(key, value).ok().map(|form| form.seq)
}

/// What the store remembers of a DID record it does not hold in memory:
/// its position and the SHA-256 of its bytes, either while it lives on
/// disk beyond the budget (`Slot::OnDisk`, `on_disk`) or once it has
/// expired (`Slot::Marker`). A marker written before markers kept the
/// SHA-256 has the position alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Remembered {
    pub seq: u64,
    pub digest: Option<[u8; ID_LEN]>,
    /// The record is live, held on disk: the replica serves it, lists it
    /// and answers `FindHash` for it. Otherwise it has expired, and the
    /// replica holds nothing it could show.
    pub on_disk: bool,
}

impl Remembered {
    /// Whether a record at `seq`, whose SHA-256 `hash` gives, may take this
    /// place: a higher position, or the same one with the same bytes as the
    /// record remembered. With the position alone, any record at it.
    /// Another record at that position is a conflict, as it is against a
    /// record held in memory, whether the record remembered is live on disk
    /// or has expired.
    pub fn accepts(self, seq: u64, hash: impl FnOnce() -> [u8; ID_LEN]) -> bool {
        seq > self.seq || (seq == self.seq && self.digest.is_none_or(|held| held == hash()))
    }

    /// Whether a record at `seq`, whose SHA-256 `hash` gives, is the live
    /// record held on disk: a replica already holds it. Never for an expired
    /// record, which the replica no longer holds and takes back.
    pub fn holds(self, seq: u64, hash: impl FnOnce() -> [u8; ID_LEN]) -> bool {
        self.on_disk && seq == self.seq && self.digest.is_some_and(|held| held == hash())
    }
}

/// Whether a read of a record held on disk waits for one of the
/// `MAX_DISK_READS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// Give up when they are all taken: a request from another node, then
    /// answered as if the record were not held.
    Now,
    /// Wait for one: this node's own reads, republications and sends.
    Wait,
}

/// What the store holds for a key.
#[derive(Debug, Clone)]
enum Slot {
    /// A record, written or last renewed at `renewed_at`. `written_at` is
    /// the time its file was written, the renewal that file holds; a later
    /// renewal reaches the disk in the file of renewals. `unconfirmed` when
    /// its file was renamed into place but the directory could not be
    /// flushed, so that a power cut may still lose it (`prepare`).
    Record {
        value: Vec<u8>,
        renewed_at: u64,
        written_at: u64,
        unconfirmed: bool,
    },
    /// The highest position accepted for the key, remembered until `until`
    /// after its record expired, and the SHA-256 of that record, which
    /// refuses another record at its position; `None` when loaded from a
    /// file written before markers kept it. Held by its position alone,
    /// another record signed at that position by a stolen key was stored
    /// once the network check found nothing higher.
    Marker {
        seq: u64,
        until: u64,
        digest: Option<[u8; ID_LEN]>,
    },
    /// A live DID record that did not fit in the budget when the store
    /// opened, left in its file: its position `seq`, the SHA-256 of its
    /// bytes, and its times as for `Record`. It is held by its position
    /// and that SHA-256: a lower position is stale, another record at its
    /// position a conflict. It is served, listed and sent as a record held
    /// in memory, read from its file each time (`read_held_on_disk`), and
    /// its position and SHA-256 answer `FindHash` and lists from memory.
    /// Its renewal stays in the file of renewals; once it expires it is a
    /// marker, with its SHA-256. Its own bytes, sent again, take it back
    /// into memory once they fit, and renew it on disk otherwise
    /// (`take_back`); a higher position replaces it. Left out of memory
    /// with nothing in its place, its key was empty, and a lower position
    /// overwrote its file; held by its position alone, a smaller record at
    /// its position overwrote it.
    OnDisk {
        seq: u64,
        digest: [u8; ID_LEN],
        renewed_at: u64,
        written_at: u64,
    },
}

/// What `open` did with the entries its budget could not hold.
#[derive(Default)]
struct Loading {
    /// The keys of the records loaded whole, the last loaded the first to
    /// give its room to a position.
    whole: Vec<Vec<u8>>,
    /// Records held by their positions and SHA-256, their bytes left on
    /// disk.
    on_disk: usize,
    /// Records of no position, left on disk unread.
    left: usize,
}

/// What a slot becomes at a given time.
enum Settled {
    Live,
    Marker {
        seq: u64,
        until: u64,
        digest: [u8; ID_LEN],
    },
    Gone,
}

enum Condition<'a> {
    Any,
    Absent,
    Matches(&'a [u8]),
}

impl ReplaceStatus {
    fn from_write(status: StorageWriteStatus) -> Self {
        match status {
            StorageWriteStatus::Stored | StorageWriteStatus::AlreadyStored => Self::Replaced,
            StorageWriteStatus::Conflict => Self::Changed,
            StorageWriteStatus::CapacityExceeded => Self::CapacityExceeded,
            StorageWriteStatus::WriteFailed => Self::WriteFailed,
        }
    }
}

enum Prepared {
    Finished(StorageWriteStatus),
    Persist(Write),
}

struct Write {
    key: Vec<u8>,
    value: Vec<u8>,
    at: u64,
    renewal: bool,
    extra: usize,
    freed: usize,
}

/// A concurrent store backed by `DashMap` with lazy TTL expiry, optionally
/// mirrored in a data directory.
///
/// A `ttl` of `-1` disables expiry entirely (entries are kept forever).
pub struct ForgetfulStorage {
    data: DashMap<Vec<u8>, Slot>,
    ttl: i64,
    current_storage_bytes: AtomicUsize,
    max_storage_bytes: usize,
    clock: Clock,
    durable: Option<DurableDir>,
    writer: Option<writer::Writer>,
    flush_interval: Duration,
    /// A record was renewed since the last `flush_renewals`.
    renewed: AtomicBool,
    /// Held by a `flush_renewals` from before it clears `renewed` until its
    /// file is written.
    flushing: Mutex<()>,
    /// One permit per record held on disk being read from its file
    /// (`MAX_DISK_READS`).
    disk_reads: tokio::sync::Semaphore,
}

impl ForgetfulStorage {
    /// Create a new store with the given TTL.
    ///
    /// Pass `ttl = -1` to disable expiry.
    pub fn new(ttl: i64) -> Self {
        Self::with_max_storage_bytes(ttl, DEFAULT_MAX_STORAGE_BYTES)
    }

    /// Create a store with a per-node byte budget.
    ///
    /// The budget accounts for key and value bytes. Active entries are never
    /// evicted to make room: writes that would exceed the limit are rejected.
    pub fn with_max_storage_bytes(ttl: i64, max_storage_bytes: usize) -> Self {
        Self::in_memory(ttl, max_storage_bytes, clock::relative())
    }

    pub(crate) fn in_memory(ttl: i64, max_storage_bytes: usize, clock: Clock) -> Self {
        Self {
            data: DashMap::new(),
            ttl,
            current_storage_bytes: AtomicUsize::new(0),
            max_storage_bytes,
            clock,
            durable: None,
            writer: None,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            renewed: AtomicBool::new(false),
            flushing: Mutex::new(()),
            disk_reads: tokio::sync::Semaphore::new(MAX_DISK_READS),
        }
    }

    /// A store that also keeps every entry in a file under `dir`, created if
    /// missing, and starts with what it finds there: live records, and the
    /// markers of expired ones. An entry whose record and marker have both
    /// expired is removed. The files are read one at a time, within the
    /// budget: a live DID record beyond it stays in its file, held by its
    /// position and SHA-256 and served from its file, until a restart with
    /// a budget that holds it, or its own bytes again once they fit; a
    /// record of no position
    /// beyond it is left in its file. When the budget cannot hold even the
    /// positions, the store does not open (`InvalidInput`): raise the
    /// budget. Requires synchronized UTC before touching the directory.
    /// Use [Self::persistent_with_clock] for a platform-verified RTC.
    pub fn persistent(
        dir: impl Into<PathBuf>,
        ttl: i64,
        max_storage_bytes: usize,
    ) -> io::Result<Self> {
        Self::persistent_with_clock(dir, ttl, max_storage_bytes, LocalClock::synchronized()?)
    }

    /// Open using a clock already validated by the platform.
    pub fn persistent_with_clock(
        dir: impl Into<PathBuf>,
        ttl: i64,
        max_storage_bytes: usize,
        clock: LocalClock,
    ) -> io::Result<Self> {
        Self::open(dir.into(), ttl, max_storage_bytes, clock.0)
    }

    pub(crate) fn open(
        dir: PathBuf,
        ttl: i64,
        max_storage_bytes: usize,
        clock: Clock,
    ) -> io::Result<Self> {
        let durable = DurableDir::open(dir)?;
        let mut store = Self::in_memory(ttl, max_storage_bytes, clock);
        let now = store.now();
        let mut loading = Loading::default();
        durable
            .load_each(|key, stored| store.load_entry(&durable, &mut loading, key, stored, now))?;
        if loading.on_disk > 0 {
            log::warn!(
                "storage: {} records beyond the budget of {max_storage_bytes} bytes, left in \
                 their files and read from them when served, {MAX_DISK_READS} at once for other \
                 nodes: raise the budget to hold them in memory",
                loading.on_disk
            );
        }
        if loading.left > 0 {
            log::warn!(
                "storage: {} records of no position beyond the budget, left on disk",
                loading.left
            );
        }
        store.writer = Some(writer::Writer::start()?);
        store.durable = Some(durable);
        Ok(store)
    }

    /// Take `stored`, what the file of `key` holds, into a store that is
    /// opening, within the budget. A live DID record that does not fit is
    /// held as its position (`Slot::OnDisk`), and so is a record loaded
    /// whole earlier, the last first, when a position needs its room; a
    /// record of no position that does not fit is left on disk. An error
    /// when even the positions do not fit.
    fn load_entry(
        &self,
        durable: &DurableDir,
        loading: &mut Loading,
        key: Vec<u8>,
        stored: Stored,
        now: u64,
    ) -> io::Result<()> {
        let mut slot = match stored {
            Stored::Record {
                value,
                expires,
                renewed,
            } => {
                let written_at = self.renewed_at_of(expires, now);
                Slot::Record {
                    value,
                    renewed_at: renewed.map_or(written_at, |later| self.renewed_at_of(later, now)),
                    written_at,
                    unconfirmed: false,
                }
            }
            Stored::Marker { seq, until, digest } => Slot::Marker { seq, until, digest },
        };
        match self.settle(&key, &slot, now) {
            Settled::Live => {}
            Settled::Marker { seq, until, digest } => {
                slot = Slot::Marker {
                    seq,
                    until,
                    digest: Some(digest),
                };
                report(&key, durable.write_marker(&key, seq, until, &digest));
            }
            Settled::Gone => {
                report(&key, durable.remove(&key));
                return Ok(());
            }
        }
        if self.reserve_bytes(charge(&key, &slot)) {
            if matches!(slot, Slot::Record { .. }) {
                loading.whole.push(key.clone());
            }
            self.data.insert(key, slot);
            return Ok(());
        }
        if let Slot::Record { .. } = slot {
            match self.held_on_disk(&key, &slot) {
                Some(on_disk) => {
                    slot = on_disk;
                    loading.on_disk += 1;
                }
                None => {
                    loading.left += 1;
                    return Ok(());
                }
            }
        }
        while !self.reserve_bytes(charge(&key, &slot)) {
            let Some(whole) = loading.whole.pop() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "a storage budget of {} bytes cannot hold the positions of the records \
                         in the data directory: raise it",
                        self.max_storage_bytes
                    ),
                ));
            };
            match self.data.remove(&whole) {
                Some((whole, loaded)) => {
                    self.release_bytes(charge(&whole, &loaded));
                    match self.held_on_disk(&whole, &loaded) {
                        Some(on_disk) if self.reserve_bytes(charge(&whole, &on_disk)) => {
                            self.data.insert(whole, on_disk);
                            loading.on_disk += 1;
                        }
                        _ => loading.left += 1,
                    }
                }
                None => continue,
            }
        }
        self.data.insert(key, slot);
        Ok(())
    }

    /// `slot`, a record of `key`, as the position it holds with its bytes
    /// left on disk; `None` for a record of no position.
    fn held_on_disk(&self, key: &[u8], slot: &Slot) -> Option<Slot> {
        let Slot::Record {
            value,
            renewed_at,
            written_at,
            ..
        } = slot
        else {
            return None;
        };
        Some(Slot::OnDisk {
            seq: position_of(key, value)?,
            digest: digest_bytes(value),
            renewed_at: *renewed_at,
            written_at: *written_at,
        })
    }

    /// The interval at which `flush_renewals` should run.
    pub fn with_flush_interval(mut self, interval: Duration) -> Self {
        self.flush_interval = interval;
        self
    }

    pub fn flush_interval(&self) -> Duration {
        self.flush_interval
    }

    /// Whether entries are kept on disk too.
    pub fn is_persistent(&self) -> bool {
        self.durable.is_some()
    }

    /// Bytes currently charged to the storage budget, including expired
    /// entries that have not yet been pruned.
    pub fn current_storage_bytes(&self) -> usize {
        self.current_storage_bytes.load(Ordering::Acquire)
    }

    pub fn max_storage_bytes(&self) -> usize {
        self.max_storage_bytes
    }

    /// Whether the store holds no entry at all, not even an expired record
    /// that has not yet been pruned or a marker.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// How many live records this store holds, without copying any: the
    /// length of `iter_all`, which copies every record.
    pub fn live_count(&self) -> usize {
        let now = self.now();
        self.data
            .iter()
            .filter(|entry| self.live_value(entry.value(), now).is_some())
            .count()
    }

    pub(crate) fn contains_live(&self, key: &[u8]) -> bool {
        self.data
            .get(key)
            .is_some_and(|slot| self.live_value(&slot, self.now()).is_some())
    }

    /// The keys of the live records, without copying the records.
    pub fn live_keys(&self) -> Vec<Vec<u8>> {
        let now = self.now();
        self.data
            .iter()
            .filter(|entry| self.live_value(entry.value(), now).is_some())
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Only fixed-size DHT keys are sent to peers. An age of zero selects
    /// every live record for welcome, including those just renewed. Records
    /// held on disk beyond the budget are sent too, read from their files
    /// when their turn comes (`current_due`).
    pub(crate) fn replication_keys(&self, age_secs: u64) -> Vec<[u8; ID_LEN]> {
        let now = self.now();
        self.data
            .iter()
            .filter(|entry| self.slot_is_due(entry.value(), now, age_secs))
            .filter_map(|entry| entry.key().as_slice().try_into().ok())
            .collect()
    }

    /// Whether `slot` holds a live record, in memory or on disk, renewed at
    /// least `age_secs` ago.
    fn slot_is_due(&self, slot: &Slot, now: u64, age_secs: u64) -> bool {
        match slot {
            Slot::OnDisk { renewed_at, .. } => {
                now < self.expires(*renewed_at)
                    && now.saturating_sub(*renewed_at) >= age_secs.saturating_mul(1000)
            }
            _ => self.due_value(slot, now, age_secs).is_some(),
        }
    }

    fn due_value<'a>(&self, slot: &'a Slot, now: u64, age_secs: u64) -> Option<&'a Vec<u8>> {
        let Slot::Record { renewed_at, .. } = slot else {
            return None;
        };
        if now.saturating_sub(*renewed_at) < age_secs.saturating_mul(1000) {
            return None;
        }
        self.live_value(slot, now)
    }

    /// Skip a lookup if this key changed while earlier keys were being sent.
    pub(crate) fn is_due(&self, key: &[u8], age_secs: u64) -> bool {
        self.data
            .get(key)
            .is_some_and(|slot| self.slot_is_due(&slot, self.now(), age_secs))
    }

    /// Check age and expiry and copy the current bytes under the same lock.
    pub(crate) fn get_if_due(&self, key: &[u8], age_secs: u64) -> Option<Vec<u8>> {
        let slot = self.data.get(key)?;
        self.due_value(&slot, self.now(), age_secs).cloned()
    }

    /// The highest position accepted for `key` whose record has expired,
    /// while it is remembered: one more TTL after the record's expiry. Also
    /// the position of a live record held on disk, beyond the budget, which
    /// `get` does not return. `None` while the record is live in memory, as
    /// `get` returns it.
    pub fn marker(&self, key: &[u8]) -> Option<u64> {
        if let Some(writer) = &self.writer {
            writer.blocking_wait(key);
        }
        let slot = self.data.get(key)?;
        self.remembered(key, &slot, self.now()).map(|r| r.seq)
    }

    /// The live record of `key`, or else the position remembered for it,
    /// read under one lock.
    pub fn record_or_marker(&self, key: &[u8]) -> (Option<Vec<u8>>, Option<u64>) {
        if let Some(writer) = &self.writer {
            writer.blocking_wait(key);
        }
        let (value, remembered) = self.snapshot(key);
        (value, remembered.map(|r| r.seq))
    }

    /// The last installed value, also used for advisory checks without waiting.
    pub(crate) fn snapshot(&self, key: &[u8]) -> (Option<Vec<u8>>, Option<Remembered>) {
        let now = self.now();
        let Some(slot) = self.data.get(key) else {
            return (None, None);
        };
        match self.live_value(&slot, now) {
            Some(value) => (Some(value.clone()), None),
            None => (None, self.remembered(key, &slot, now)),
        }
    }

    fn remembered(&self, key: &[u8], slot: &Slot, now: u64) -> Option<Remembered> {
        match (self.settle(key, slot, now), slot) {
            (Settled::Marker { seq, digest, .. }, _) => Some(Remembered {
                seq,
                digest: Some(digest),
                on_disk: false,
            }),
            (Settled::Live, Slot::Marker { seq, digest, .. }) => Some(Remembered {
                seq: *seq,
                digest: *digest,
                on_disk: false,
            }),
            (Settled::Live, Slot::OnDisk { seq, digest, .. }) => Some(Remembered {
                seq: *seq,
                digest: Some(*digest),
                on_disk: true,
            }),
            _ => None,
        }
    }

    /// If a record was renewed since the last flush, write the expiry of
    /// every record renewed since its file was written, with the SHA-256 of
    /// the record it renews, to the file of renewals: one write, whatever
    /// the number of records, and none when nothing was renewed. The record
    /// files are not written, and a renewal applies only to the record it
    /// renewed, never to one that replaced it. Returns how many renewals
    /// were written.
    pub fn flush_renewals(&self) -> usize {
        let Some(durable) = &self.durable else {
            return 0;
        };
        // One flush at a time, in the order they clear `renewed`: the
        // periodic flush may still be writing, on the blocking pool, when
        // `stop` writes the last one, and two writes of the one file
        // through one temporary file could leave the older renewals in
        // place, or remove each other's temporary file. A renewal does not
        // wait for it.
        let _flushing = self.flushing.lock().unwrap_or_else(PoisonError::into_inner);
        // Cleared first: a renewal made while the file is written is
        // written by the next flush.
        if !self.renewed.swap(false, Ordering::AcqRel) {
            return 0;
        }
        let written = self.renewals().and_then(|renewals| {
            let count = renewals.count();
            durable.write_renewals(renewals).map(|()| count)
        });
        match written {
            Ok(count) => count,
            Err(error) => {
                log::error!("storage: the file of renewals: {error}");
                self.renewed.store(true, Ordering::Release);
                0
            }
        }
    }

    /// The renewals of the records renewed since their files were written,
    /// built straight into the bytes of the file of renewals. A record held
    /// on disk keeps the renewal it was loaded with: the file is written
    /// whole each time, and a record left out of it lost its renewal.
    fn renewals(&self) -> io::Result<Renewals> {
        let mut renewals = Renewals::with_capacity(self.data.len());
        for entry in self.data.iter() {
            match entry.value() {
                Slot::Record {
                    value,
                    renewed_at,
                    written_at,
                    ..
                } if renewed_at > written_at => {
                    renewals.push(entry.key(), &digest_bytes(value), self.expires(*renewed_at))?;
                }
                Slot::OnDisk {
                    digest,
                    renewed_at,
                    written_at,
                    ..
                } if renewed_at > written_at => {
                    renewals.push(entry.key(), digest, self.expires(*renewed_at))?;
                }
                _ => {}
            }
        }
        Ok(renewals)
    }

    /// Turn the DID records that expired into the markers of their positions,
    /// and drop the other expired records and the expired markers. Returns
    /// how many entries changed.
    pub fn prune_expired(&self) -> usize {
        if self.ttl == -1 {
            return 0;
        }
        let now = self.now();
        let expired: Vec<Vec<u8>> = self
            .data
            .iter()
            .filter(|entry| !matches!(self.settle(entry.key(), entry.value(), now), Settled::Live))
            .map(|entry| entry.key().clone())
            .collect();
        let mut changed = 0;
        for key in expired {
            // A persistent writer cannot take this key between the second
            // expiry check and the file operation. Other keys stay readable.
            let _lease = self.writer.as_ref().map(|w| w.blocking_lease(&key));
            let Entry::Occupied(mut entry) = self.data.entry(key.clone()) else {
                continue;
            };
            let old = charge(&key, entry.get());
            let next = match self.settle(&key, entry.get(), self.now()) {
                Settled::Live => continue,
                Settled::Marker { seq, until, digest } => Some((seq, until, digest)),
                Settled::Gone => None,
            };
            let next_slot = |(seq, until, digest)| Slot::Marker {
                seq,
                until,
                digest: Some(digest),
            };
            let freed =
                old.saturating_sub(next.map_or(0, |marker| charge(&key, &next_slot(marker))));
            if let Some(durable) = &self.durable {
                drop(entry);
                if let Some((seq, until, digest)) = next {
                    report(&key, durable.write_marker(&key, seq, until, &digest));
                    self.data.insert(key, next_slot((seq, until, digest)));
                } else {
                    report(&key, durable.remove(&key));
                    self.data.remove(&key);
                }
            } else if let Some(marker) = next {
                *entry.get_mut() = next_slot(marker);
            } else {
                entry.remove();
            }
            self.release_bytes(freed);
            changed += 1;
        }
        changed
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn ttl_ms(&self) -> Option<u64> {
        u64::try_from(self.ttl)
            .ok()
            .map(|ttl| ttl.saturating_mul(1000))
    }

    fn expires(&self, renewed_at: u64) -> u64 {
        self.ttl_ms()
            .map_or(u64::MAX, |ttl| renewed_at.saturating_add(ttl))
    }

    /// The renewal that gives a record the expiry `expires`.
    fn renewed_at_of(&self, expires: u64, now: u64) -> u64 {
        self.ttl_ms().map_or(now, |ttl| expires.saturating_sub(ttl))
    }

    /// The live record of `slot`, if any.
    fn live_value<'a>(&self, slot: &'a Slot, now: u64) -> Option<&'a Vec<u8>> {
        match slot {
            Slot::Record {
                value, renewed_at, ..
            } if now < self.expires(*renewed_at) => Some(value),
            _ => None,
        }
    }

    /// Every read of a file of a record held on disk, held until dropped.
    #[cfg(test)]
    pub(crate) fn take_disk_reads(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.disk_reads
            .try_acquire_many(MAX_DISK_READS as u32)
            .expect("no read of a file is running")
    }

    /// Whether `slot` is a live record held on disk whose bytes are `value`.
    fn held_on_disk_is(&self, slot: &Slot, value: &[u8], now: u64) -> bool {
        matches!(slot, Slot::OnDisk { digest, renewed_at, .. }
            if now < self.expires(*renewed_at) && *digest == digest_bytes(value))
    }

    fn settle(&self, key: &[u8], slot: &Slot, now: u64) -> Settled {
        match slot {
            Slot::Record {
                value, renewed_at, ..
            } => {
                let expires = self.expires(*renewed_at);
                if now < expires {
                    return Settled::Live;
                }
                let until = self.expires(expires);
                match position_of(key, value) {
                    Some(seq) if now < until => Settled::Marker {
                        seq,
                        until,
                        digest: digest_bytes(value),
                    },
                    _ => Settled::Gone,
                }
            }
            Slot::OnDisk {
                seq,
                digest,
                renewed_at,
                ..
            } => {
                let expires = self.expires(*renewed_at);
                let until = self.expires(expires);
                if now < expires {
                    Settled::Live
                } else if now < until {
                    Settled::Marker {
                        seq: *seq,
                        until,
                        digest: *digest,
                    }
                } else {
                    Settled::Gone
                }
            }
            Slot::Marker { until, .. } if now < *until => Settled::Live,
            Slot::Marker { .. } => Settled::Gone,
        }
    }

    /// Write the record `value`, renewed at `now`, as the file of `key`.
    fn persist_record(&self, key: &[u8], value: &[u8], now: u64) -> Persisted {
        let Some(durable) = &self.durable else {
            return Persisted::Durably;
        };
        #[cfg(test)]
        if let Some(writer) = &self.writer {
            writer.run_hook();
        }
        match durable.write_record(key, value, self.expires(now)) {
            Ok(Written::Durably) => Persisted::Durably,
            Ok(Written::NotFlushed(error)) => {
                log::error!(
                    "storage: the file of {} is in place, its directory not flushed: {error}",
                    hex::encode(key)
                );
                Persisted::NotFlushed
            }
            Err(error) => {
                log::error!("storage: the file of {}: {error}", hex::encode(key));
                Persisted::Failed
            }
        }
    }

    /// A persistent writer already owns this key. Check the CAS under the
    /// entry lock, reserve growth, then release the shard before any I/O.
    /// Memory-only writes and ordinary renewals finish under this lock.
    fn prepare(&self, key: Vec<u8>, value: Vec<u8>, condition: Condition<'_>) -> Prepared {
        use StorageWriteStatus::*;
        let mut entry = self.data.entry(key);
        let now = self.now();
        let mut at = now;
        let mut renewal = false;
        let old = match &mut entry {
            Entry::Vacant(_) => {
                if matches!(condition, Condition::Matches(_)) {
                    return Prepared::Finished(Conflict);
                }
                0
            }
            Entry::Occupied(occupied) => {
                let held = self.live_value(occupied.get(), now);
                match condition {
                    // A live record held on disk matches by its SHA-256: the
                    // caller read its bytes from the file.
                    Condition::Matches(expected)
                        if held.map(Vec::as_slice) != Some(expected)
                            && !self.held_on_disk_is(occupied.get(), expected, now) =>
                    {
                        return Prepared::Finished(Conflict)
                    }
                    Condition::Absent if held.is_some_and(|v| v != &value) => {
                        return Prepared::Finished(Conflict)
                    }
                    _ => {}
                }
                if held == Some(&value) {
                    if let Slot::Record {
                        renewed_at,
                        unconfirmed: true,
                        ..
                    } = occupied.get()
                    {
                        // A failed directory flush needs another full write.
                        at = now.max(*renewed_at);
                        renewal = true;
                    } else {
                        self.renew(occupied.get_mut(), now);
                        return Prepared::Finished(AlreadyStored);
                    }
                }
                let key = occupied.key();
                let cost = charge(key, occupied.get());
                // A marker may have appeared since the caller checked. Read
                // it under the entry lock, including expiry before pruning.
                if let Some(remembered) = self.remembered(key, occupied.get(), now) {
                    let digest = digest_bytes(&value);
                    if remembered.digest == Some(digest) {
                        // Only live bytes can be renewed. Restoring expired
                        // bytes takes the normal write path with a fresh TTL.
                        if remembered.on_disk {
                            return Prepared::Finished(self.take_back(
                                cost,
                                key.len() + value.len(),
                                occupied.get_mut(),
                                value,
                                now,
                            ));
                        }
                    } else if position_of(key, &value)
                        .is_none_or(|seq| !remembered.accepts(seq, || digest))
                    {
                        return Prepared::Finished(Conflict);
                    }
                }
                cost
            }
        };
        let new = entry.key().len() + value.len();
        let extra = new.saturating_sub(old);
        if extra != 0 && !self.reserve_bytes(extra) {
            return Prepared::Finished(CapacityExceeded);
        }
        let freed = old.saturating_sub(new);
        if self.durable.is_none() {
            entry.insert(Slot::Record {
                value,
                renewed_at: at,
                written_at: at,
                unconfirmed: false,
            });
            self.release_bytes(freed);
            return Prepared::Finished(Stored);
        }
        Prepared::Persist(Write {
            key: entry.key().clone(),
            value,
            at,
            renewal,
            extra,
            freed,
        })
    }

    /// The key stays reserved across the write and the short RAM update.
    /// After rename even a failed directory flush changes what a restart
    /// would see. Keep those bytes unconfirmed until a full rewrite.
    fn commit(&self, plan: Write) -> StorageWriteStatus {
        let Write {
            key,
            value,
            at,
            renewal,
            extra,
            freed,
        } = plan;
        let persisted = self.persist_record(&key, &value, at);
        if persisted == Persisted::Failed {
            self.release_bytes(extra);
            return StorageWriteStatus::WriteFailed;
        }
        self.data.insert(
            key,
            Slot::Record {
                value,
                renewed_at: at,
                written_at: at,
                unconfirmed: persisted == Persisted::NotFlushed,
            },
        );
        self.release_bytes(freed);
        if renewal && persisted == Persisted::Durably {
            StorageWriteStatus::AlreadyStored
        } else {
            persisted.status()
        }
    }

    fn write(&self, key: Vec<u8>, value: Vec<u8>, condition: Condition<'_>) -> StorageWriteStatus {
        let _lease = self.writer.as_ref().map(|w| w.blocking_lease(&key));
        match self.prepare(key, value, condition) {
            Prepared::Persist(plan) => self.commit(plan),
            Prepared::Finished(status) => status,
        }
    }

    /// The bytes of the live record of `key` held on disk beyond the budget
    /// (`Slot::OnDisk`), read from its file, once they hash to the SHA-256
    /// held in memory: `None` when the key holds no such record, or its file
    /// no longer holds that record. The record stays on disk: a replica
    /// reads it to serve it, to send it, or to tell what another record at
    /// its position is, and keeps the bytes only while it needs them. It
    /// reads the device, so it runs on the blocking pool
    /// (`read_held_on_disk_async`).
    pub(crate) fn read_held_on_disk(&self, key: &[u8]) -> Option<Vec<u8>> {
        let durable = self.durable.as_ref()?;
        // The shard is released before the file is read.
        let digest = match self.data.get(key).as_deref() {
            Some(Slot::OnDisk {
                digest, renewed_at, ..
            }) if self.now() < self.expires(*renewed_at) => *digest,
            _ => return None,
        };
        durable
            .read_record(key)
            .filter(|value| digest_bytes(value) == digest)
    }

    /// Take back into memory the record `slot` holds on disk, for `key`,
    /// given its bytes `value` again, if they fit in the budget: its file
    /// already holds them, so nothing is written, and it is renewed at
    /// `now` as a record held in memory is (`renew`). Without room it stays
    /// on disk, renewed all the same: it is served from its file. Either
    /// way `AlreadyStored`, as the same bytes are. Left unrenewed, a record
    /// its holders kept republishing expired on a replica without room.
    fn take_back(
        &self,
        old: usize,
        new: usize,
        slot: &mut Slot,
        value: Vec<u8>,
        now: u64,
    ) -> StorageWriteStatus {
        let Slot::OnDisk {
            renewed_at,
            written_at,
            ..
        } = *slot
        else {
            return StorageWriteStatus::Conflict;
        };
        if new > old && !self.reserve_bytes(new - old) {
            self.renew(slot, now);
            return StorageWriteStatus::AlreadyStored;
        }
        self.release_bytes(old.saturating_sub(new));
        *slot = Slot::Record {
            value,
            renewed_at,
            written_at,
            unconfirmed: false,
        };
        self.renew(slot, now);
        StorageWriteStatus::AlreadyStored
    }

    fn reserve_bytes(&self, additional: usize) -> bool {
        if additional == 0 {
            return true;
        }

        self.current_storage_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(additional)
                    .filter(|next| *next <= self.max_storage_bytes)
            })
            .is_ok()
    }

    fn release_bytes(&self, released: usize) {
        if released == 0 {
            return;
        }
        let previous = self
            .current_storage_bytes
            .fetch_sub(released, Ordering::AcqRel);
        debug_assert!(previous >= released, "storage byte accounting underflow");
    }

    /// A renewal of `slot`, a live record, at `now`: a later expiry, in
    /// memory until the next flush, and never an earlier one. With the clock
    /// behind the record's renewal, as on a board without a battery-backed
    /// clock restarted before it has the network's time, the renewal changes
    /// nothing: taking `now` cut the expiry short, and once the clock was
    /// right the record and the marker of its position were gone long
    /// before their time.
    fn renew(&self, slot: &mut Slot, now: u64) {
        if let Slot::Record { renewed_at, .. } | Slot::OnDisk { renewed_at, .. } = slot {
            if now > *renewed_at {
                *renewed_at = now;
                self.renewed.store(true, Ordering::Release);
            }
        }
    }
}

/// Whether the record of a write is in its file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Persisted {
    /// Flushed, its directory too, or this store keeps no files.
    Durably,
    /// In its file, which a restart loads, but the directory was not
    /// flushed: memory takes it, as a restart would, and the write is not
    /// confirmed (`WriteFailed`), since a power cut may lose it.
    NotFlushed,
    /// Not written: nothing changed.
    Failed,
}

impl Persisted {
    /// What a write that reached its file reports.
    fn status(self) -> StorageWriteStatus {
        match self {
            Self::Durably => StorageWriteStatus::Stored,
            Self::NotFlushed | Self::Failed => StorageWriteStatus::WriteFailed,
        }
    }
}

fn report(key: &[u8], result: io::Result<()>) -> bool {
    result
        .inspect_err(|error| log::error!("storage: the file of {}: {error}", hex::encode(key)))
        .is_ok()
}

/// What an entry costs in the storage budget.
fn charge(key: &[u8], slot: &Slot) -> usize {
    key.len()
        + match slot {
            Slot::Record { value, .. } => value.len(),
            Slot::Marker { .. } => MARKER_BYTES,
            Slot::OnDisk { .. } => ON_DISK_BYTES,
        }
}

impl IStorage for ForgetfulStorage {
    fn set(&self, key: Vec<u8>, value: Vec<u8>) -> StorageWriteStatus {
        self.write(key, value, Condition::Any)
    }

    fn insert_if_absent(&self, key: Vec<u8>, value: Vec<u8>) -> StorageWriteStatus {
        self.write(key, value, Condition::Absent)
    }

    fn replace_if(&self, key: &[u8], expected: &[u8], new: Vec<u8>) -> ReplaceStatus {
        ReplaceStatus::from_write(self.write(key.to_vec(), new, Condition::Matches(expected)))
    }

    fn get_default(&self, key: &[u8], default: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if let Some(writer) = &self.writer {
            writer.blocking_wait(key);
        }
        let now = self.now();
        self.data
            .get(key)
            .and_then(|slot| self.live_value(&slot, now).cloned())
            .or(default)
    }

    fn iter_older_than(&self, seconds_old: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        let now = self.now();
        self.data
            .iter()
            .filter_map(|entry| {
                self.due_value(entry.value(), now, seconds_old)
                    .map(|value| (entry.key().clone(), value.clone()))
            })
            .collect()
    }

    fn iter_all(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let now = self.now();
        self.data
            .iter()
            .filter_map(|entry| {
                self.live_value(entry.value(), now)
                    .map(|value| (entry.key().clone(), value.clone()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    #[test]
    fn set_and_get() {
        let s = ForgetfulStorage::new(-1);
        s.set(b"key".to_vec(), b"value".to_vec());
        assert_eq!(s.get(b"key"), Some(b"value".to_vec()));
    }

    #[test]
    fn ttl_expiry() {
        let s = ForgetfulStorage::new(1); // 1-second TTL
        s.set(b"k".to_vec(), b"v".to_vec());
        sleep(Duration::from_millis(1100));
        assert_eq!(s.get(b"k"), None);
    }

    #[test]
    fn no_ttl_never_expires() {
        let s = ForgetfulStorage::new(-1);
        s.set(b"k".to_vec(), b"v".to_vec());
        sleep(Duration::from_millis(10));
        assert_eq!(s.get(b"k"), Some(b"v".to_vec()));
    }

    #[test]
    fn iter_older_than() {
        let s = ForgetfulStorage::new(-1);
        s.set(b"a".to_vec(), b"1".to_vec());
        sleep(Duration::from_millis(1100));
        s.set(b"b".to_vec(), b"2".to_vec());
        let old = s.iter_older_than(1);
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].0, b"a".to_vec());
    }

    #[test]
    fn insert_if_absent_new_key() {
        let s = ForgetfulStorage::new(-1);
        assert_eq!(
            s.insert_if_absent(b"k".to_vec(), b"v1".to_vec()),
            StorageWriteStatus::Stored
        );
        assert_eq!(s.get(b"k"), Some(b"v1".to_vec()));
    }

    #[test]
    fn insert_if_absent_existing_key() {
        let s = ForgetfulStorage::new(-1);
        s.set(b"k".to_vec(), b"v1".to_vec());
        assert_eq!(
            s.insert_if_absent(b"k".to_vec(), b"v2".to_vec()),
            StorageWriteStatus::Conflict
        );
        assert_eq!(s.get(b"k"), Some(b"v1".to_vec()));
    }

    #[test]
    fn insert_if_absent_replaces_expired() {
        let s = ForgetfulStorage::new(1);
        s.set(b"k".to_vec(), b"old".to_vec());
        sleep(Duration::from_millis(1100));
        assert_eq!(
            s.insert_if_absent(b"k".to_vec(), b"new".to_vec()),
            StorageWriteStatus::Stored
        );
        assert_eq!(s.get(b"k"), Some(b"new".to_vec()));
    }

    #[test]
    fn prune_expired_reclaims_memory() {
        let s = ForgetfulStorage::new(1);
        s.set(b"expired".to_vec(), b"value".to_vec());
        sleep(Duration::from_millis(1100));

        assert_eq!(s.prune_expired(), 1);
        assert!(s.data.is_empty());
    }
    #[test]
    fn default_storage_budget_is_512_mib() {
        let storage = ForgetfulStorage::new(-1);
        assert_eq!(storage.max_storage_bytes(), 512 * 1024 * 1024);
        assert_eq!(storage.max_storage_bytes(), DEFAULT_MAX_STORAGE_BYTES);
    }

    #[test]
    fn capacity_is_atomic_and_exact() {
        let storage = ForgetfulStorage::with_max_storage_bytes(-1, 8);
        assert_eq!(
            storage.insert_if_absent(b"key".to_vec(), b"value".to_vec()),
            StorageWriteStatus::Stored
        );
        assert_eq!(storage.current_storage_bytes(), 8);
        assert_eq!(
            storage.insert_if_absent(b"x".to_vec(), Vec::new()),
            StorageWriteStatus::CapacityExceeded
        );
        assert_eq!(storage.current_storage_bytes(), 8);
        assert_eq!(storage.get(b"x"), None);
    }

    #[test]
    fn identical_insert_is_idempotent_but_different_value_conflicts() {
        let storage = ForgetfulStorage::with_max_storage_bytes(-1, 16);
        assert_eq!(
            storage.insert_if_absent(b"k".to_vec(), b"value".to_vec()),
            StorageWriteStatus::Stored
        );
        assert_eq!(
            storage.insert_if_absent(b"k".to_vec(), b"value".to_vec()),
            StorageWriteStatus::AlreadyStored
        );
        assert_eq!(storage.current_storage_bytes(), 6);
        assert_eq!(
            storage.insert_if_absent(b"k".to_vec(), b"other".to_vec()),
            StorageWriteStatus::Conflict
        );
        assert_eq!(storage.get(b"k"), Some(b"value".to_vec()));
        assert_eq!(storage.current_storage_bytes(), 6);
    }

    #[test]
    fn rejected_growth_preserves_the_existing_value_and_accounting() {
        let storage = ForgetfulStorage::with_max_storage_bytes(-1, 6);
        assert_eq!(
            storage.set(b"k".to_vec(), b"value".to_vec()),
            StorageWriteStatus::Stored
        );
        assert_eq!(
            storage.set(b"k".to_vec(), b"larger".to_vec()),
            StorageWriteStatus::CapacityExceeded
        );
        assert_eq!(storage.get(b"k"), Some(b"value".to_vec()));
        assert_eq!(storage.current_storage_bytes(), 6);
    }

    #[test]
    fn prune_expired_releases_capacity() {
        let storage = ForgetfulStorage::with_max_storage_bytes(0, 4);
        assert_eq!(
            storage.set(b"k".to_vec(), b"123".to_vec()),
            StorageWriteStatus::Stored
        );
        sleep(Duration::from_millis(1));
        assert_eq!(storage.prune_expired(), 1);
        assert_eq!(storage.current_storage_bytes(), 0);
    }

    #[test]
    fn concurrent_writes_never_oversubscribe_the_budget() {
        use std::sync::{Arc, Barrier};

        const RECORDS: usize = 32;
        const RECORD_BYTES: usize = 12;
        const CAPACITY_RECORDS: usize = 4;

        let storage = Arc::new(ForgetfulStorage::with_max_storage_bytes(
            -1,
            RECORD_BYTES * CAPACITY_RECORDS,
        ));
        let barrier = Arc::new(Barrier::new(RECORDS));
        let handles: Vec<_> = (0..RECORDS)
            .map(|index| {
                let storage = Arc::clone(&storage);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    storage.insert_if_absent((index as u32).to_be_bytes().to_vec(), vec![0; 8])
                })
            })
            .collect();

        let stored = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|status| *status == StorageWriteStatus::Stored)
            .count();
        assert_eq!(stored, CAPACITY_RECORDS);
        assert_eq!(
            storage.current_storage_bytes(),
            RECORD_BYTES * CAPACITY_RECORDS
        );
    }

    // ---- Persistence and markers ---------------------------------------------

    use std::sync::atomic::AtomicU64;

    use crate::auth_handler::test_tree::TreeOwner;
    use crate::durable::test_dir::{files_in, refuse_directory_flush, set_read_only, TestDir};

    const TTL: i64 = 100;
    const TTL_MS: u64 = 100_000;
    const T0: u64 = 1_700_000_000_000;

    /// A clock the test moves, starting at `T0`.
    fn clock() -> (Arc<AtomicU64>, Clock) {
        let time = Arc::new(AtomicU64::new(T0));
        let read = Arc::clone(&time);
        (time, Arc::new(move || read.load(Ordering::Relaxed)))
    }

    fn reopen(dir: &TestDir, clock: &Clock) -> ForgetfulStorage {
        ForgetfulStorage::open(
            dir.path().to_path_buf(),
            TTL,
            DEFAULT_MAX_STORAGE_BYTES,
            Arc::clone(clock),
        )
        .unwrap()
    }

    #[test]
    fn an_unready_clock_cannot_open_a_directory_or_discard_a_record_or_marker() {
        use crate::clock::{simulated, NEXT_SAMPLE};

        let dir = TestDir::new();
        let open = || ForgetfulStorage::persistent(dir.path(), TTL, DEFAULT_MAX_STORAGE_BYTES);
        let refused = || {
            NEXT_SAMPLE.set(Some(Err(io::ErrorKind::InvalidData.into())));
            assert!(matches!(open(), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        };
        refused();
        assert!(!dir.path().exists());

        let owner = TreeOwner::new(1);
        let record = owner.record(6, Some(b"5"));
        let at = |ms| {
            NEXT_SAMPLE.set(Some(Ok(simulated(ms).0)));
            open().unwrap()
        };
        assert_eq!(
            at(T0).set(owner.key.to_vec(), record.clone()),
            StorageWriteStatus::Stored
        );
        refused();
        assert_eq!(at(T0 + 1).get(&owner.key), Some(record));
        assert_eq!(
            at(T0 + TTL_MS).record_or_marker(&owner.key),
            (None, Some(6))
        );
        refused();
        assert_eq!(at(T0 + 2 * TTL_MS - 1).marker(&owner.key), Some(6));
        assert!(at(T0 + 2 * TTL_MS).is_empty());
    }

    #[test]
    fn an_open_replica_uses_elapsed_time_for_expiry_and_new_writes() {
        use crate::clock::{simulated, NEXT_SAMPLE};

        let dir = TestDir::new();
        let (reference, elapsed) = simulated(T0);
        let open = |clock| {
            ForgetfulStorage::persistent_with_clock(
                dir.path(),
                TTL,
                DEFAULT_MAX_STORAGE_BYTES,
                clock,
            )
            .unwrap()
        };
        let store = open(reference);
        let owner = TreeOwner::new(1);
        let record = owner.record(6, Some(b"5"));
        store.set(owner.key.to_vec(), record.clone());
        // A fresh time query would now be three lifetimes ahead.
        NEXT_SAMPLE.set(Some(Ok(simulated(T0 + 3 * TTL_MS).0)));
        assert_eq!(store.prune_expired(), 0);
        assert_eq!(store.get(&owner.key), Some(record));
        assert!(NEXT_SAMPLE.take().is_some());

        elapsed.store(1000, Ordering::Relaxed);
        NEXT_SAMPLE.set(Some(Ok(simulated(T0 - 3 * TTL_MS).0)));
        assert_eq!(
            store.set(b"new".to_vec(), vec![1]),
            StorageWriteStatus::Stored
        );
        assert!(NEXT_SAMPLE.take().is_some());
        elapsed.store(TTL_MS, Ordering::Relaxed);
        assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
        drop(store);
        let reopened = open(simulated(T0 + TTL_MS).0);
        assert_eq!(reopened.get(b"new"), Some(vec![1]));
        assert_eq!(reopened.marker(&owner.key), Some(6));
    }

    #[test]
    fn replication_selects_only_live_dht_keys_of_the_requested_age() {
        let (time, clock) = clock();
        let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
        let key = [7; ID_LEN];
        store.set(vec![3], b"short key".to_vec());
        store.set(key.to_vec(), b"old".to_vec());
        assert_eq!(store.replication_keys(0), vec![key]);
        assert!(store.replication_keys(1).is_empty());
        time.store(T0 + 1_000, Ordering::Relaxed);
        assert_eq!(store.replication_keys(1), vec![key]);
        assert!(store.is_due(&key, 1));
        store.set(key.to_vec(), b"new".to_vec());
        assert!(!store.is_due(&key, 1));
        assert_eq!(store.get_if_due(&key, 1), None);
        assert_eq!(store.get_if_due(&key, 0), Some(b"new".to_vec()));
        time.store(T0 + 1_000 + TTL_MS, Ordering::Relaxed);
        assert!(store.replication_keys(0).is_empty());
        assert_eq!(store.get_if_due(&key, 0), None);
    }

    /// 6 is acknowledged, then the power goes, with no shutdown and no flush:
    /// the restarted store serves the exact bytes of 6.
    #[test]
    fn a_record_acknowledged_before_a_power_cut_is_served_after_it() {
        let (_, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(b"k".to_vec(), b"five".to_vec());
        assert_eq!(
            store.replace_if(b"k", b"five", b"six".to_vec()),
            ReplaceStatus::Replaced
        );
        drop(store);
        assert_eq!(reopen(&dir, &clock).get(b"k"), Some(b"six".to_vec()));
    }

    /// A second store on a directory a live store holds is refused before
    /// it reads or removes anything: two maps of one directory both
    /// acknowledged a key, and only the last file written survived. Once
    /// the first is dropped, the directory opens again with its records.
    #[test]
    fn a_second_store_on_a_held_directory_is_refused() {
        let (_, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        assert_eq!(
            store.insert_if_absent(b"k".to_vec(), b"five".to_vec()),
            StorageWriteStatus::Stored
        );
        let second = ForgetfulStorage::open(
            dir.path().to_path_buf(),
            TTL,
            DEFAULT_MAX_STORAGE_BYTES,
            Arc::clone(&clock),
        );
        assert_eq!(
            second.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            store.insert_if_absent(b"other".to_vec(), b"value".to_vec()),
            StorageWriteStatus::Stored
        );
        drop(store);
        let reopened = reopen(&dir, &clock);
        assert_eq!(reopened.get(b"k"), Some(b"five".to_vec()));
        assert_eq!(reopened.get(b"other"), Some(b"value".to_vec()));
    }

    /// The files of 6 and of another key are renamed into place, then the
    /// directory cannot be flushed: neither write is confirmed, but memory
    /// holds what a restart finds, 6 and the other record.
    #[test]
    fn a_record_renamed_into_place_is_held_though_the_directory_was_not_flushed() {
        let (_, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(b"k".to_vec(), b"five".to_vec());
        if !refuse_directory_flush(dir.path(), true) {
            eprintln!("skipped: this process opens a directory it may not read");
            return;
        }
        let six = store.replace_if(b"k", b"five", b"six".to_vec());
        let other = store.insert_if_absent(b"other".to_vec(), b"value".to_vec());
        refuse_directory_flush(dir.path(), false);
        assert_eq!(six, ReplaceStatus::WriteFailed);
        assert_eq!(other, StorageWriteStatus::WriteFailed);
        assert_eq!(store.get(b"k"), Some(b"six".to_vec()));
        assert_eq!(store.get(b"other"), Some(b"value".to_vec()));
        assert_eq!(store.current_storage_bytes(), 1 + 3 + 5 + 5);
        drop(store);
        let reopened = reopen(&dir, &clock);
        assert_eq!(reopened.get(b"k"), Some(b"six".to_vec()));
        assert_eq!(reopened.get(b"other"), Some(b"value".to_vec()));
    }

    /// The file of 5 is renamed into place but the directory cannot be
    /// flushed, so a power cut may still lose it. The same bytes again are
    /// not confirmed until their file is written whole once more: a flush
    /// that succeeds after a failed one does not prove that the rename
    /// reached the device. Here the rename is lost, as a power cut would
    /// lose it, before the directory can be flushed again.
    #[test]
    fn the_same_record_after_an_unflushed_write_is_confirmed_once_written_again() {
        let (_, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        if !refuse_directory_flush(dir.path(), true) {
            eprintln!("skipped: this process opens a directory it may not read");
            return;
        }
        let first = store.set(b"k".to_vec(), b"five".to_vec());
        let again = [
            store.set(b"k".to_vec(), b"five".to_vec()),
            store.insert_if_absent(b"k".to_vec(), b"five".to_vec()),
        ];
        let replaced = store.replace_if(b"k", b"five", b"five".to_vec());
        refuse_directory_flush(dir.path(), false);
        assert_eq!(first, StorageWriteStatus::WriteFailed);
        assert_eq!(again, [StorageWriteStatus::WriteFailed; 2]);
        assert_eq!(replaced, ReplaceStatus::WriteFailed);
        assert_eq!(store.get(b"k"), Some(b"five".to_vec()));

        std::fs::remove_file(dir.path().join(format!("{}.rec", hex::encode(b"k")))).unwrap();
        assert_eq!(
            store.insert_if_absent(b"k".to_vec(), b"five".to_vec()),
            StorageWriteStatus::AlreadyStored
        );
        drop(store);
        assert_eq!(reopen(&dir, &clock).get(b"k"), Some(b"five".to_vec()));
    }

    /// The write of 6 fails while 5 is live: 6 is not confirmed, and the
    /// store holds, and recovers, the whole of 5.
    #[test]
    fn a_record_that_cannot_be_made_durable_is_not_stored() {
        let (_, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(b"k".to_vec(), b"five".to_vec());
        if !set_read_only(dir.path(), true) {
            eprintln!("skipped: this process writes to a read-only directory");
            return;
        }
        assert_eq!(
            store.replace_if(b"k", b"five", b"six".to_vec()),
            ReplaceStatus::WriteFailed
        );
        assert_eq!(
            store.insert_if_absent(b"other".to_vec(), b"value".to_vec()),
            StorageWriteStatus::WriteFailed
        );
        assert_eq!(store.get(b"k"), Some(b"five".to_vec()));
        assert_eq!(store.get(b"other"), None);
        assert_eq!(store.current_storage_bytes(), 1 + 4);
        set_read_only(dir.path(), false);
        drop(store);
        assert_eq!(reopen(&dir, &clock).get(b"k"), Some(b"five".to_vec()));
    }

    /// 6 is renewed from expiry E1 to E2. Lost before the flush, the renewal
    /// leaves E1; flushed, 6 lives until E2.
    #[test]
    fn a_renewal_reaches_the_disk_with_the_next_flush() {
        let (time, clock) = clock();
        let (e1, e2) = (T0 + TTL_MS, T0 + 10_000 + TTL_MS);
        for flushed in [false, true] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            let store = reopen(&dir, &clock);
            store.set(b"k".to_vec(), b"six".to_vec());
            time.store(T0 + 10_000, Ordering::Relaxed);
            assert_eq!(
                store.insert_if_absent(b"k".to_vec(), b"six".to_vec()),
                StorageWriteStatus::AlreadyStored
            );
            if flushed {
                assert_eq!(store.flush_renewals(), 1);
            }
            drop(store);
            let expires = if flushed { e2 } else { e1 };
            time.store(expires - 1, Ordering::Relaxed);
            assert_eq!(reopen(&dir, &clock).get(b"k"), Some(b"six".to_vec()));
            time.store(expires, Ordering::Relaxed);
            assert_eq!(reopen(&dir, &clock).get(b"k"), None);
        }
    }

    /// A renewal of 5 is pending when 6 is committed: the flush leaves 6 and
    /// its expiry as they are, and an idle flush writes nothing.
    #[test]
    fn a_flush_never_brings_back_the_record_it_renewed() {
        let (time, clock) = clock();
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(b"k".to_vec(), b"five".to_vec());
        time.store(T0 + 1_000, Ordering::Relaxed);
        store.set(b"k".to_vec(), b"five".to_vec());
        time.store(T0 + 2_000, Ordering::Relaxed);
        store.replace_if(b"k", b"five", b"six".to_vec());
        assert_eq!(store.flush_renewals(), 0);
        assert_eq!(store.flush_renewals(), 0);
        drop(store);
        time.store(T0 + 2_000 + TTL_MS - 1, Ordering::Relaxed);
        assert_eq!(reopen(&dir, &clock).get(b"k"), Some(b"six".to_vec()));
    }

    /// A flush writes the renewed expiries, all in the file of renewals, and
    /// no record file: those keep the bytes they were written with. A flush
    /// with no renewal since the last one writes nothing.
    #[test]
    fn a_flush_writes_the_renewed_expiries_and_not_the_records() {
        let (time, clock) = clock();
        let dir = TestDir::new();
        let files = || {
            let mut files: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    let bytes = std::fs::read(&path).unwrap();
                    (path, bytes)
                })
                .collect();
            files.sort();
            files
        };
        let store = reopen(&dir, &clock);
        store.set(b"a".to_vec(), b"six".to_vec());
        store.set(b"b".to_vec(), b"seven".to_vec());
        let records = files();
        time.store(T0 + 10_000, Ordering::Relaxed);
        store.set(b"a".to_vec(), b"six".to_vec());
        store.set(b"b".to_vec(), b"seven".to_vec());
        assert_eq!(store.flush_renewals(), 2);
        let flushed = files();
        assert_eq!(flushed.len(), records.len() + 1);
        assert!(records.iter().all(|file| flushed.contains(file)));

        let renewals = dir.path().join("renewals");
        std::fs::remove_file(&renewals).unwrap();
        assert_eq!(store.flush_renewals(), 0);
        assert!(!renewals.exists());
    }

    /// The records counted are the live ones, as `iter_all` returns them:
    /// not one expired, nor the marker an expired DID record leaves.
    #[test]
    fn only_live_records_are_counted() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
        store.set(owner.key.to_vec(), owner.record(6, Some(b"5")));
        store.set(b"expired".to_vec(), b"gone".to_vec());
        time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
        store.set(b"live".to_vec(), b"kept".to_vec());
        assert_eq!(store.live_count(), 3);

        time.store(T0 + TTL_MS, Ordering::Relaxed);
        assert_eq!(store.live_count(), 1);
        assert_eq!(store.prune_expired(), 2);
        assert_eq!(store.marker(&owner.key), Some(6));
        assert_eq!(store.live_count(), 1);
        assert_eq!(store.live_count(), store.iter_all().len());
    }

    /// An expired DID record leaves the marker of its position for one more
    /// TTL, charged to the budget; another record leaves nothing.
    #[test]
    fn an_expired_record_leaves_the_marker_of_its_position_for_one_more_ttl() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
        store.set(owner.key.to_vec(), v6.clone());
        store.set(b"status".to_vec(), b"list".to_vec());
        assert_eq!(store.marker(&owner.key), None);

        time.store(T0 + TTL_MS, Ordering::Relaxed);
        assert_eq!(store.get(&owner.key), None);
        assert_eq!(store.marker(&owner.key), Some(6));
        assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
        assert!(store.iter_all().is_empty());
        assert_eq!(store.prune_expired(), 2);
        assert_eq!(store.marker(&owner.key), Some(6));
        assert_eq!(store.marker(b"status"), None);
        assert_eq!(
            store.current_storage_bytes(),
            owner.key.len() + MARKER_BYTES
        );

        time.store(T0 + 2 * TTL_MS, Ordering::Relaxed);
        assert_eq!(store.marker(&owner.key), None);
        assert_eq!(store.prune_expired(), 1);
        assert_eq!(store.current_storage_bytes(), 0);
    }

    /// The write checks the current marker even before pruning. Refusing
    /// a write changes neither the budget nor the original deadline.
    #[test]
    fn writes_respect_a_marker_until_its_deadline() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let other = owner.record(6, Some(b"other"));
        for pruned in [false, true] {
            let (time, clock) = clock();
            let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
            store.set(owner.key.to_vec(), v6.clone());
            time.store(T0 + TTL_MS, Ordering::Relaxed);
            if pruned {
                assert_eq!(store.prune_expired(), 1);
            }
            let before = store.snapshot(&owner.key);
            let charged = store.current_storage_bytes();
            time.store(T0 + 2 * TTL_MS - 1, Ordering::Relaxed);
            for refused in [v5.as_slice(), other.as_slice(), &[0]] {
                assert_eq!(
                    store.insert_if_absent(owner.key.to_vec(), refused.to_vec()),
                    StorageWriteStatus::Conflict
                );
                assert_eq!(
                    store.set(owner.key.to_vec(), refused.to_vec()),
                    StorageWriteStatus::Conflict
                );
            }
            assert_eq!(store.snapshot(&owner.key), before);
            assert_eq!(store.current_storage_bytes(), charged);
            time.store(T0 + 2 * TTL_MS, Ordering::Relaxed);
            assert_eq!(
                store.insert_if_absent(owner.key.to_vec(), other.clone()),
                StorageWriteStatus::Stored
            );
        }
    }

    /// A record written over a marker replaces it.
    #[test]
    fn a_record_written_over_a_marker_replaces_it() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let v7 = owner.record(7, Some(&v6));
        let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
        store.set(owner.key.to_vec(), v6);
        time.store(T0 + TTL_MS, Ordering::Relaxed);
        store.prune_expired();
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v7.clone()),
            StorageWriteStatus::Stored
        );
        assert_eq!(store.record_or_marker(&owner.key), (Some(v7.clone()), None));
        assert_eq!(store.current_storage_bytes(), owner.key.len() + v7.len());
    }

    /// Restoring the expired bytes or rotating to 7 starts a fresh TTL.
    /// After a restart the next marker must describe the new write.
    #[test]
    fn a_record_written_over_a_marker_keeps_its_own_ttl_and_digest_on_disk() {
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let v7 = owner.record(7, Some(&v6));
        for (seq, incoming) in [(6, &v6), (7, &v7)] {
            let (time, clock) = clock();
            let dir = TestDir::new();
            let store = reopen(&dir, &clock);
            store.set(owner.key.to_vec(), v6.clone());
            time.store(T0 + TTL_MS, Ordering::Relaxed);
            assert_eq!(store.prune_expired(), 1);
            drop(store);

            let written = T0 + TTL_MS + TTL_MS / 2;
            time.store(written, Ordering::Relaxed);
            let store = reopen(&dir, &clock);
            assert_eq!(store.marker(&owner.key), Some(6));
            assert_eq!(
                store.insert_if_absent(owner.key.to_vec(), incoming.clone()),
                StorageWriteStatus::Stored
            );
            drop(store);

            time.store(T0 + 2 * TTL_MS, Ordering::Relaxed);
            let store = reopen(&dir, &clock);
            assert_eq!(store.snapshot(&owner.key), (Some(incoming.clone()), None));
            time.store(written + TTL_MS, Ordering::Relaxed);
            assert_eq!(store.prune_expired(), 1);
            drop(store);

            let marker = Remembered {
                seq,
                digest: Some(digest_bytes(incoming)),
                on_disk: false,
            };
            assert_eq!(
                reopen(&dir, &clock).snapshot(&owner.key),
                (None, Some(marker))
            );
        }
    }

    /// The marker outlives a power cut, whether the record expired while the
    /// node ran or while it was off, and goes once its own deadline passed.
    #[test]
    fn a_marker_survives_a_power_cut_until_its_deadline() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        for pruned_before_the_cut in [true, false] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            let store = reopen(&dir, &clock);
            store.set(owner.key.to_vec(), v6.clone());
            time.store(T0 + TTL_MS, Ordering::Relaxed);
            if pruned_before_the_cut {
                store.prune_expired();
            }
            drop(store);

            let restarted = reopen(&dir, &clock);
            assert_eq!(restarted.record_or_marker(&owner.key), (None, Some(6)));
            drop(restarted);

            time.store(T0 + 2 * TTL_MS, Ordering::Relaxed);
            let restarted = reopen(&dir, &clock);
            assert_eq!(restarted.record_or_marker(&owner.key), (None, None));
            assert_eq!(files_in(dir.path()), 0);
        }
    }

    /// The marker keeps the SHA-256 of the record that expired, across a
    /// power cut: whether the record expired in memory or held on disk
    /// beyond the budget, and whether its marker was written before the cut
    /// or by the restart. It refuses another record at its position and
    /// takes the same bytes, which the replica no longer holds.
    #[test]
    fn a_marker_keeps_the_sha_256_of_its_record_across_a_power_cut() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.large_record(6, b"5");
        let other = owner.record(6, Some(b"other"));
        let expired = Remembered {
            seq: 6,
            digest: Some(digest_bytes(&v6)),
            on_disk: false,
        };
        let on_disk = owner.key.len() + ON_DISK_BYTES;
        for budget in [DEFAULT_MAX_STORAGE_BYTES, on_disk] {
            for pruned_before_the_cut in [true, false] {
                time.store(T0, Ordering::Relaxed);
                let dir = TestDir::new();
                reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());
                let store = open_with(&dir, &clock, budget);
                let held = store.snapshot(&owner.key).1;
                assert_eq!(held.is_some_and(|r| r.on_disk), budget == on_disk);
                time.store(T0 + TTL_MS, Ordering::Relaxed);
                assert_eq!(store.snapshot(&owner.key), (None, Some(expired)));
                if pruned_before_the_cut {
                    assert_eq!(store.prune_expired(), 1);
                }
                drop(store);

                let restarted = open_with(&dir, &clock, budget);
                assert_eq!(restarted.snapshot(&owner.key), (None, Some(expired)));
            }
        }
        assert!(!expired.accepts(6, || digest_bytes(&other)));
        assert!(expired.accepts(6, || digest_bytes(&v6)));
        assert!(!expired.holds(6, || digest_bytes(&v6)));
        assert!(expired.accepts(7, || digest_bytes(&other)));
    }

    /// Restarts across the life of 6, renewed last at `T0`: the record until
    /// `T0 + TTL`, then the marker of its position for one more TTL, then
    /// nothing.
    fn assert_lives_as_renewed_at_t0(
        dir: &TestDir,
        time: &AtomicU64,
        clock: &Clock,
        owner: &TreeOwner,
        v6: &[u8],
    ) {
        for (at, held) in [
            (T0 + TTL_MS / 2, (Some(v6.to_vec()), None)),
            (T0 + TTL_MS - 1, (Some(v6.to_vec()), None)),
            (T0 + TTL_MS, (None, Some(6))),
            (T0 + 2 * TTL_MS - 1, (None, Some(6))),
            (T0 + 2 * TTL_MS, (None, None)),
        ] {
            time.store(at, Ordering::Relaxed);
            assert_eq!(reopen(dir, clock).record_or_marker(&owner.key), held);
        }
    }

    /// R holds 6, written at `T0`, and restarts with its clock ten TTLs
    /// behind, as a board without a battery-backed clock does before it has
    /// the network's time. The same bytes arrive, whichever way they are
    /// written: R answers that it holds them, and the renewal changes
    /// nothing, in memory or on disk. Once the clock is right, R serves 6
    /// and pruning keeps its file; restarted, R holds 6 until its expiry,
    /// then the marker of its position for one more TTL. Renewed at the
    /// clock's time, 6 and its marker had expired ten TTLs back, and pruning
    /// removed the file.
    #[test]
    fn a_renewal_with_the_clock_set_back_keeps_the_expiry() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        for way in ["set", "insert_if_absent", "replace_if"] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());

            time.store(T0 - 10 * TTL_MS, Ordering::Relaxed);
            let store = reopen(&dir, &clock);
            let held = match way {
                "set" => {
                    store.set(owner.key.to_vec(), v6.clone()) == StorageWriteStatus::AlreadyStored
                }
                "insert_if_absent" => {
                    store.insert_if_absent(owner.key.to_vec(), v6.clone())
                        == StorageWriteStatus::AlreadyStored
                }
                _ => store.replace_if(&owner.key, &v6, v6.clone()) == ReplaceStatus::Replaced,
            };
            assert!(held, "{way}");
            assert_eq!(store.flush_renewals(), 0, "{way}");

            time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
            assert_eq!(store.get(&owner.key), Some(v6.clone()), "{way}");
            assert_eq!(store.prune_expired(), 0, "{way}");
            drop(store);
            assert_lives_as_renewed_at_t0(&dir, &time, &clock, &owner, &v6);
        }
    }

    /// The file of 6 is renamed into place at `T0` but the directory cannot
    /// be flushed, and the rename is lost, as a power cut would lose it. The
    /// same bytes arrive with R's clock ten TTLs behind: R writes the file
    /// whole again, with the expiry 6 already had, and confirms it.
    /// Restarted, R holds 6 until that expiry, then the marker of its
    /// position for one more TTL. Written with the clock's time, the file
    /// held an expiry ten TTLs back, and a restart found nothing.
    #[test]
    fn an_unconfirmed_record_written_again_with_the_clock_set_back_keeps_the_expiry() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        if !refuse_directory_flush(dir.path(), true) {
            eprintln!("skipped: this process opens a directory it may not read");
            return;
        }
        let first = store.set(owner.key.to_vec(), v6.clone());
        refuse_directory_flush(dir.path(), false);
        assert_eq!(first, StorageWriteStatus::WriteFailed);
        std::fs::remove_file(dir.path().join(format!("{}.rec", hex::encode(owner.key)))).unwrap();

        time.store(T0 - 10 * TTL_MS, Ordering::Relaxed);
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v6.clone()),
            StorageWriteStatus::AlreadyStored
        );
        drop(store);
        assert_lives_as_renewed_at_t0(&dir, &time, &clock, &owner, &v6);
    }

    /// The price of a renewal that never shortens an expiry: R writes 6 with
    /// its clock ten TTLs ahead, then renews it once the clock is right. R
    /// cannot tell which of the two times was wrong and keeps the later
    /// expiry: 6 outlives its due expiry by ten TTLs, rather than R losing a
    /// record, and the marker of its position, early.
    #[test]
    fn a_record_written_with_the_clock_ahead_keeps_that_expiry() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let store = ForgetfulStorage::in_memory(TTL, DEFAULT_MAX_STORAGE_BYTES, clock);
        time.store(T0 + 10 * TTL_MS, Ordering::Relaxed);
        store.set(owner.key.to_vec(), v6.clone());

        time.store(T0, Ordering::Relaxed);
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v6.clone()),
            StorageWriteStatus::AlreadyStored
        );
        time.store(T0 + 11 * TTL_MS - 1, Ordering::Relaxed);
        assert_eq!(store.get(&owner.key), Some(v6));
        time.store(T0 + 11 * TTL_MS, Ordering::Relaxed);
        assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
    }

    // ---- A budget below what the directory holds -------------------------

    fn open_with(dir: &TestDir, clock: &Clock, budget: usize) -> ForgetfulStorage {
        ForgetfulStorage::open(dir.path().to_path_buf(), TTL, budget, Arc::clone(clock)).unwrap()
    }

    fn file_of(dir: &TestDir, key: &[u8]) -> Vec<u8> {
        std::fs::read(dir.path().join(format!("{}.rec", hex::encode(key)))).unwrap()
    }

    /// A record of no position, of `len` bytes, whose file sorts before the
    /// file of any DID record: it is the first loaded.
    const FIRST: [u8; 1] = [0];

    /// R holds 6 on disk and restarts with a budget lowered below it that
    /// would still hold position 0. R keeps 6 in its file and charges its
    /// position and SHA-256 alone: the reads of memory return nothing of it,
    /// while the protocol serves, lists and sends it from its file, which
    /// it reads back whole. Its own bytes again find no room: they renew it
    /// on disk, and the file of 6 stays as it is; restarted with the budget
    /// it had, R holds 6 in memory again. Left out of memory with nothing in
    /// its place, the key was empty, position 0 was stored over the file of
    /// 6, and the second restart found 0.
    #[test]
    fn a_record_beyond_a_lowered_budget_is_held_as_its_position() {
        let (_, clock) = clock();
        let owner = TreeOwner::new(1);
        let v0 = owner.record(0, None);
        let v6 = owner.record(6, Some(b"5"));
        assert!(v0.len() < v6.len());
        let dir = TestDir::new();
        reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());
        let file = file_of(&dir, &owner.key);

        let lowered = open_with(&dir, &clock, owner.key.len() + v0.len());
        assert_eq!(lowered.record_or_marker(&owner.key), (None, Some(6)));
        assert_eq!(lowered.marker(&owner.key), Some(6));
        assert_eq!(lowered.get(&owner.key), None);
        assert_eq!(lowered.live_count(), 0);
        assert!(lowered.live_keys().is_empty());
        assert_eq!(lowered.replication_keys(0), vec![owner.key]);
        assert!(lowered.is_due(&owner.key, 0));
        assert_eq!(lowered.read_held_on_disk(&owner.key), Some(v6.clone()));
        assert_eq!(lowered.get_if_due(&owner.key, 0), None);
        assert!(lowered.iter_all().is_empty());
        assert!(lowered.iter_older_than(0).is_empty());
        assert_eq!(
            lowered.current_storage_bytes(),
            owner.key.len() + ON_DISK_BYTES
        );
        assert_eq!(
            lowered.insert_if_absent(owner.key.to_vec(), v6.clone()),
            StorageWriteStatus::AlreadyStored
        );
        assert_eq!(lowered.record_or_marker(&owner.key), (None, Some(6)));
        assert_eq!(file_of(&dir, &owner.key), file);
        drop(lowered);

        assert_eq!(reopen(&dir, &clock).get(&owner.key), Some(v6));
    }

    /// R holds 6 on disk, beyond its budget, behind a record loaded whole.
    /// Without room, 6's own bytes renew it on disk, and a higher position
    /// is refused. That record expires and makes room. 6's own bytes then
    /// take it back into memory without writing its file, renewed as any
    /// record; a higher position replaces it and its file instead.
    #[test]
    fn a_record_held_on_disk_is_taken_back_by_its_bytes_once_they_fit() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let v7 = owner.record(7, Some(&v6));
        let filler = vec![7; v7.len()];
        for incoming in [&v6, &v7] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            let store = reopen(&dir, &clock);
            store.set(FIRST.to_vec(), filler.clone());
            time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
            store.set(owner.key.to_vec(), v6.clone());
            drop(store);
            let file = file_of(&dir, &owner.key);

            let budget = FIRST.len() + filler.len() + owner.key.len() + ON_DISK_BYTES + 100;
            let store = open_with(&dir, &clock, budget);
            assert_eq!(store.get(&FIRST), Some(filler.clone()));
            assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
            assert_eq!(
                store.insert_if_absent(owner.key.to_vec(), incoming.clone()),
                if incoming == &v6 {
                    StorageWriteStatus::AlreadyStored
                } else {
                    StorageWriteStatus::CapacityExceeded
                }
            );

            time.store(T0 + TTL_MS, Ordering::Relaxed);
            assert_eq!(store.prune_expired(), 1);
            if incoming == &v6 {
                assert_eq!(
                    store.insert_if_absent(owner.key.to_vec(), v6.clone()),
                    StorageWriteStatus::AlreadyStored
                );
                assert_eq!(file_of(&dir, &owner.key), file);
                assert_eq!(store.flush_renewals(), 1);
            } else {
                assert_eq!(
                    store.insert_if_absent(owner.key.to_vec(), v7.clone()),
                    StorageWriteStatus::Stored
                );
            }
            assert_eq!(store.get(&owner.key), Some(incoming.clone()));
            assert_eq!(
                store.current_storage_bytes(),
                owner.key.len() + incoming.len()
            );
            drop(store);

            time.store(T0 + 2 * TTL_MS - 1, Ordering::Relaxed);
            assert_eq!(reopen(&dir, &clock).get(&owner.key), Some(incoming.clone()));
        }
    }

    /// The write itself protects the position and digest held on disk,
    /// including the interval between expiry and pruning.
    #[test]
    fn a_record_held_on_disk_refuses_another_record_at_its_position() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.large_record(6, &v5);
        let other = owner.record(6, Some(&v5));
        let v7 = owner.record(7, Some(&v6));
        let budget = owner.key.len() + other.len().max(v7.len());
        for expired in [false, true] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());
            let file = file_of(&dir, &owner.key);
            let store = open_with(&dir, &clock, budget);
            assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));

            assert_eq!(store.read_held_on_disk(&owner.key), Some(v6.clone()));
            if expired {
                time.store(T0 + TTL_MS, Ordering::Relaxed);
                assert_eq!(store.read_held_on_disk(&owner.key), None);
            }
            for refused in [&other, &v5] {
                assert_eq!(
                    store.insert_if_absent(owner.key.to_vec(), refused.clone()),
                    StorageWriteStatus::Conflict
                );
            }
            assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
            assert_eq!(file_of(&dir, &owner.key), file);
            drop(store);
            let restarted = reopen(&dir, &clock);
            if expired {
                assert_eq!(restarted.marker(&owner.key), Some(6));
            } else {
                assert_eq!(restarted.get(&owner.key), Some(v6.clone()));
            }
            drop(restarted);

            let store = open_with(&dir, &clock, budget);
            assert_eq!(
                store.insert_if_absent(owner.key.to_vec(), v7.clone()),
                StorageWriteStatus::Stored
            );
            assert_eq!(store.get(&owner.key), Some(v7.clone()));
        }
    }

    /// Without room in memory, 6's own bytes renew it on disk: the renewal
    /// reaches the file of renewals, and 6 outlives its first expiry, also
    /// across a restart. Its bytes, read back from its file, are what a
    /// replacement compares with, as with a record in memory: from another
    /// record a replacement is refused, from 6 a higher position replaces
    /// it. Unrenewed, a record its holders kept republishing expired on a
    /// replica without room.
    #[test]
    fn a_record_held_on_disk_is_renewed_and_replaced_by_its_bytes() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.large_record(6, &v5);
        let other = owner.record(6, Some(&v5));
        let v7 = owner.record(7, Some(&v6));
        let budget = owner.key.len() + other.len().max(v7.len());
        time.store(T0, Ordering::Relaxed);
        let dir = TestDir::new();
        reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());
        let store = open_with(&dir, &clock, budget);

        time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v6.clone()),
            StorageWriteStatus::AlreadyStored
        );
        assert_eq!(store.flush_renewals(), 1);
        drop(store);

        time.store(T0 + TTL_MS, Ordering::Relaxed);
        let store = open_with(&dir, &clock, budget);
        assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
        assert_eq!(store.read_held_on_disk(&owner.key), Some(v6.clone()));
        assert_eq!(
            store.replace_if(&owner.key, &other, v7.clone()),
            ReplaceStatus::Changed
        );
        assert_eq!(
            store.replace_if(&owner.key, &v6, v7.clone()),
            ReplaceStatus::Replaced
        );
        assert_eq!(store.get(&owner.key), Some(v7));
    }

    /// A record held on disk is read back whole for a republication
    /// (`current_due`) and for a read that serves it (`current_served`),
    /// within `MAX_DISK_READS` at once: a request from another node gives
    /// up when they are all taken, and is answered by the position alone;
    /// this node's own reads wait for one.
    #[tokio::test]
    async fn a_record_held_on_disk_is_read_back_within_the_disk_reads() {
        let (_, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.large_record(6, b"5");
        let dir = TestDir::new();
        reopen(&dir, &clock).set(owner.key.to_vec(), v6.clone());
        let store = Arc::new(open_with(&dir, &clock, owner.key.len() + ON_DISK_BYTES));
        let remembered = Remembered {
            seq: 6,
            digest: Some(digest_bytes(&v6)),
            on_disk: true,
        };
        assert_eq!(store.current_due(&owner.key, 0).await, Some(v6.clone()));
        assert_eq!(
            store.current_served(&owner.key, Turn::Now).await,
            Some((Some(v6.clone()), Some(remembered)))
        );

        let all = store.take_disk_reads();
        assert_eq!(
            store.current_served(&owner.key, Turn::Now).await,
            Some((None, Some(remembered)))
        );
        let key = owner.key;
        let waiting = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.current_due(&key, 0).await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(all);
        assert_eq!(waiting.await.unwrap(), Some(v6));
    }

    /// Once 6 expires on disk, accepting its bytes again must persist a
    /// fresh expiry even if pruning has yet to replace its file by a marker.
    #[test]
    fn an_expired_record_on_disk_is_stored_durably_again_even_before_pruning() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let budget = FIRST.len() + v6.len() + owner.key.len() + ON_DISK_BYTES;
        let expires = T0 + TTL_MS / 2 + TTL_MS;
        for (now, prune) in [(expires, true), (expires, false), (expires + TTL_MS, false)] {
            time.store(T0, Ordering::Relaxed);
            let dir = TestDir::new();
            let store = reopen(&dir, &clock);
            store.set(FIRST.to_vec(), vec![7; v6.len()]);
            time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
            store.set(owner.key.to_vec(), v6.clone());
            drop(store);

            let store = open_with(&dir, &clock, budget);
            assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
            // Make room while 6 is still live on disk.
            time.store(T0 + TTL_MS, Ordering::Relaxed);
            assert_eq!(store.prune_expired(), 1);
            time.store(now, Ordering::Relaxed);
            if prune {
                assert_eq!(store.prune_expired(), 1);
            }
            let status = store.insert_if_absent(owner.key.to_vec(), v6.clone());
            drop(store); // Power cut before any renewal flush.

            let store = open_with(&dir, &clock, budget);
            assert_eq!(
                store.get(&owner.key).as_ref(),
                Some(&v6),
                "now={now}, prune={prune}, {status:?}"
            );
            assert_eq!(status, StorageWriteStatus::Stored);
            time.store(now + TTL_MS - 1, Ordering::Relaxed);
            assert_eq!(store.get(&owner.key), Some(v6.clone()));
            time.store(now + TTL_MS, Ordering::Relaxed);
            assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
        }
    }

    /// 6 was renewed, and its renewal flushed, before R restarted with a
    /// budget that left 6 on disk. Another renewal makes R write the file of
    /// renewals again: it keeps the renewal of 6, which outlives its first
    /// expiry once the budget is back. Rewritten from memory alone, the file
    /// lost it, and 6 was a marker by then.
    #[test]
    fn a_record_held_on_disk_keeps_its_renewal() {
        let (time, clock) = clock();
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let filler = vec![7; v6.len()];
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(FIRST.to_vec(), filler.clone());
        store.set(owner.key.to_vec(), v6.clone());
        time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
        store.insert_if_absent(FIRST.to_vec(), filler.clone());
        store.insert_if_absent(owner.key.to_vec(), v6.clone());
        assert_eq!(store.flush_renewals(), 2);
        drop(store);

        time.store(T0 + TTL_MS / 2 + 1_000, Ordering::Relaxed);
        let budget = FIRST.len() + filler.len() + owner.key.len() + ON_DISK_BYTES;
        let store = open_with(&dir, &clock, budget);
        assert_eq!(store.record_or_marker(&owner.key), (None, Some(6)));
        time.store(T0 + TTL_MS / 2 + 2_000, Ordering::Relaxed);
        store.insert_if_absent(FIRST.to_vec(), filler.clone());
        assert_eq!(store.flush_renewals(), 2);
        drop(store);

        time.store(T0 + TTL_MS + 1_000, Ordering::Relaxed);
        assert_eq!(reopen(&dir, &clock).get(&owner.key), Some(v6));
    }

    /// A record is loaded whole, filling the budget; the marker of another
    /// DID comes next and does not fit. The record gives its room and is
    /// held as its position: R forgets neither position. Positions alone
    /// beyond the budget refuse the opening, and lose nothing.
    #[test]
    fn positions_take_the_room_of_records_loaded_whole() {
        let (time, clock) = clock();
        let mut owners = [TreeOwner::new(1), TreeOwner::new(2)];
        owners.sort_by_key(|owner| hex::encode(owner.key));
        let [whole, expired] = &owners;
        let v6 = whole.record(6, Some(b"5"));
        let v3 = expired.record(3, Some(b"2"));
        let dir = TestDir::new();
        let store = reopen(&dir, &clock);
        store.set(expired.key.to_vec(), v3);
        time.store(T0 + TTL_MS / 2, Ordering::Relaxed);
        store.set(whole.key.to_vec(), v6.clone());
        drop(store);

        time.store(T0 + TTL_MS, Ordering::Relaxed);
        let store = open_with(&dir, &clock, whole.key.len() + v6.len());
        assert_eq!(store.record_or_marker(&whole.key), (None, Some(6)));
        assert_eq!(store.record_or_marker(&expired.key), (None, Some(3)));
        assert_eq!(
            store.current_storage_bytes(),
            whole.key.len() + ON_DISK_BYTES + expired.key.len() + MARKER_BYTES
        );
        drop(store);

        let refused = ForgetfulStorage::open(
            dir.path().to_path_buf(),
            TTL,
            whole.key.len() + ON_DISK_BYTES,
            Arc::clone(&clock),
        );
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
        let reopened = reopen(&dir, &clock);
        assert_eq!(reopened.get(&whole.key), Some(v6));
        assert_eq!(reopened.marker(&expired.key), Some(3));
    }
}
