//! Persistent record writes (ADR 0009). A guard names exactly one key,
//! from the conditional write through installation in memory. The disk
//! thread owns the guard once admitted, even if the RPC is cancelled.

use super::*;
use std::collections::HashMap;
use std::sync::Condvar;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

/// Waiting jobs, plus one active write. The byte limit covers both.
const MAX_WRITES: usize = 64;
const MAX_WRITE_BYTES: usize = 2 * 1024 * 1024;
/// One deadline across successive writes, below the RPC timeout.
const WAIT: Duration = Duration::from_secs(1);

type Job = Box<dyn FnOnce() + Send>;

pub(super) struct Writer {
    jobs: mpsc::Sender<Job>,
    #[cfg(test)]
    before_write: Mutex<Option<Job>>,
    #[cfg(test)]
    record_writes: AtomicUsize,
    bytes: Arc<Semaphore>,
    active: Arc<Active>,
}

#[derive(Default)]
struct Active {
    keys: Mutex<HashMap<Vec<u8>, watch::Sender<()>>>,
    changed: Condvar,
}

/// Closing the watch wakes asynchronous readers even when the write
/// finishes between subscribing and polling the first time.
pub(super) struct Lease {
    active: Arc<Active>,
    key: Vec<u8>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let signal = self
            .active
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        drop(signal);
        self.active.changed.notify_all();
    }
}

impl Writer {
    #[cfg(test)]
    pub(super) fn run_hook(&self) {
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        let hook = self.before_write.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(super) fn start() -> io::Result<Self> {
        let (jobs, mut rx) = mpsc::channel::<Job>(MAX_WRITES);
        // No idle reference to the store or directory. The receiver ends
        // when the last store (including any admitted writes) is dropped.
        std::thread::Builder::new()
            .name("dht-storage".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    job();
                }
            })?;
        Ok(Self {
            jobs,
            #[cfg(test)]
            before_write: Mutex::new(None),
            #[cfg(test)]
            record_writes: AtomicUsize::new(0),
            bytes: Arc::new(Semaphore::new(MAX_WRITE_BYTES)),
            active: Arc::default(),
        })
    }

    fn reserve(&self, key: &[u8], keys: &mut HashMap<Vec<u8>, watch::Sender<()>>) -> Lease {
        keys.insert(key.to_vec(), watch::channel(()).0);
        Lease {
            active: self.active.clone(),
            key: key.to_vec(),
        }
    }

    /// Synchronous IStorage callers and the blocking pruning task take
    /// part in the same serialization as the network paths.
    pub(super) fn blocking_lease(&self, key: &[u8]) -> Lease {
        let keys = self
            .active
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut keys = self
            .active
            .changed
            .wait_while(keys, |keys| keys.contains_key(key))
            .unwrap_or_else(PoisonError::into_inner);
        self.reserve(key, &mut keys)
    }

    pub(super) fn blocking_wait(&self, key: &[u8]) {
        let keys = self
            .active
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        drop(
            self.active
                .changed
                .wait_while(keys, |keys| keys.contains_key(key))
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn writing(&self, key: &[u8]) -> bool {
        self.active
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(key)
    }

    async fn wait(&self, key: &[u8], claim: bool) -> Result<Option<Lease>, ()> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let mut rx = {
                let mut keys = self
                    .active
                    .keys
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match keys.get(key) {
                    None => return Ok(claim.then(|| self.reserve(key, &mut keys))),
                    Some(tx) => tx.subscribe(),
                }
            };
            // A stream of writers must not extend a reader's deadline.
            if tokio::time::Instant::now() >= deadline {
                return Err(());
            }
            let _ = tokio::time::timeout_at(deadline, rx.changed())
                .await
                .map_err(|_| ())?;
        }
    }

    async fn submit(
        &self,
        store: &Arc<ForgetfulStorage>,
        lease: Lease,
        plan: Write,
    ) -> StorageWriteStatus {
        let fail = StorageWriteStatus::WriteFailed;
        let reserve = plan.extra;
        let Ok(place) = self.jobs.try_reserve() else {
            store.release_bytes(reserve);
            return fail;
        };
        let cost = plan.value.capacity().saturating_add(plan.key.capacity());
        let Some(bytes) = u32::try_from(cost)
            .ok()
            .and_then(|n| self.bytes.clone().try_acquire_many_owned(n).ok())
        else {
            store.release_bytes(reserve);
            return fail;
        };
        let (tx, rx) = oneshot::channel();
        let storage = store.clone();
        place.send(Box::new(move || {
            let result = storage.commit(plan);
            drop(bytes);
            drop(lease);
            drop(storage);
            let _ = tx.send(result);
        }));
        rx.await.unwrap_or(fail)
    }
}

impl ForgetfulStorage {
    /// Stop runs this after cancelling the handlers, before the final
    /// renewal flush. An admitted write outlives its caller.
    pub(crate) async fn drain_writes(&self) {
        if let Some(writer) = &self.writer {
            let (tx, rx) = oneshot::channel();
            if writer
                .jobs
                .send(Box::new(move || {
                    let _ = tx.send(());
                }))
                .await
                .is_ok()
            {
                let _ = rx.await;
            }
        }
    }

    pub(crate) fn writing(&self, key: &[u8]) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|writer| writer.writing(key))
    }

    /// Outer None is a timeout. It must not be interpreted as a missing
    /// key, a reason to run a lookup, or permission to serve the old bytes.
    pub(crate) async fn current(&self, key: &[u8]) -> Option<(Option<Vec<u8>>, Option<u64>)> {
        if let Some(writer) = &self.writer {
            writer.wait(key, false).await.ok()?;
        }
        Some(self.snapshot(key))
    }

    pub(crate) async fn current_due(&self, key: &[u8], age_secs: u64) -> Option<Vec<u8>> {
        if let Some(writer) = &self.writer {
            writer.wait(key, false).await.ok()?;
        }
        self.get_if_due(key, age_secs)
    }

    async fn write_async(
        self: &Arc<Self>,
        key: Vec<u8>,
        value: Vec<u8>,
        condition: Condition<'_>,
    ) -> StorageWriteStatus {
        let Some(writer) = &self.writer else {
            return self.write(key, value, condition);
        };
        let Ok(Some(lease)) = writer.wait(&key, true).await else {
            return StorageWriteStatus::WriteFailed;
        };
        match self.prepare(key, value, condition) {
            Prepared::Persist(plan) => writer.submit(self, lease, plan).await,
            Prepared::Finished(status) => status,
        }
    }

    pub(crate) async fn insert_async(
        self: &Arc<Self>,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> StorageWriteStatus {
        self.write_async(key, value, Condition::Absent).await
    }

    pub(crate) async fn set_async(
        self: &Arc<Self>,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> StorageWriteStatus {
        self.write_async(key, value, Condition::Any).await
    }

    pub(crate) async fn replace_async(
        self: &Arc<Self>,
        key: &[u8],
        expected: &[u8],
        value: Vec<u8>,
    ) -> ReplaceStatus {
        ReplaceStatus::from_write(
            self.write_async(key.to_vec(), value, Condition::Matches(expected))
                .await,
        )
    }
}

#[cfg(test)]
impl ForgetfulStorage {
    /// Attempts to write a record file, excluding the file of renewals.
    pub(crate) fn record_writes(&self) -> usize {
        self.writer
            .as_ref()
            .unwrap()
            .record_writes
            .load(Ordering::Relaxed)
    }

    /// Pause the next write at the point where it enters the filesystem.
    /// Dropping the release handle also lets the writer finish.
    pub(crate) fn pause_write(&self) -> (oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let hook = move || {
            let _ = entered.send(());
            let _ = gate.recv_timeout(Duration::from_secs(5));
        };
        *self.writer.as_ref().unwrap().before_write.lock().unwrap() = Some(Box::new(hook));
        (ready, release)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durable::test_dir::{refuse_directory_flush, set_read_only, TestDir};
    use futures::poll;

    fn open(dir: &TestDir) -> Arc<ForgetfulStorage> {
        Arc::new(ForgetfulStorage::persistent(dir.path(), 3600, DEFAULT_MAX_STORAGE_BYTES).unwrap())
    }

    /// The other key deliberately maps to the very same DashMap shard.
    #[tokio::test]
    async fn only_the_key_being_written_waits_for_disk() {
        let dir = TestDir::new();
        let store = open(&dir);
        let key = [0; ID_LEN];
        store.set(key.to_vec(), vec![6]);
        let other = {
            let _held = store.data.get_mut(&key[..]).unwrap();
            (1u32..100_000)
                .map(|i| {
                    let mut k = key;
                    k[..4].copy_from_slice(&i.to_le_bytes());
                    k
                })
                .find(|k| store.data.try_get(&k[..]).is_locked())
                .unwrap()
        };
        store.set(other.to_vec(), vec![1]);
        let (entered, release) = store.pause_write();
        let mut write = Box::pin(store.replace_async(&key, &[6], vec![7]));
        assert!(poll!(&mut write).is_pending());
        entered.await.unwrap();
        assert!(!store.data.try_get(&other[..]).is_locked());
        assert_eq!(store.current(&other).await, Some((Some(vec![1]), None)));
        let mut read = Box::pin(store.current(&key));
        let mut later = Box::pin(store.replace_async(&key, &[6], vec![8]));
        assert!(poll!(&mut read).is_pending());
        assert!(poll!(&mut later).is_pending());
        release.send(()).unwrap();
        assert_eq!(write.await, ReplaceStatus::Replaced);
        assert_eq!(later.await, ReplaceStatus::Changed);
        assert_eq!(read.await, Some((Some(vec![7]), None)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_timeout_does_not_expose_the_old_record_or_cancel_the_write() {
        let dir = TestDir::new();
        let store = open(&dir);
        let key = [1; ID_LEN];
        store.set(key.to_vec(), vec![6]);
        let (entered, release) = store.pause_write();
        let mut write = Box::pin(store.replace_async(&key, &[6], vec![7, 7]));
        assert!(poll!(&mut write).is_pending());
        entered.await.unwrap();
        drop(write);
        let start = tokio::time::Instant::now();
        assert_eq!(store.current(&key).await, None);
        assert!(start.elapsed() >= WAIT);
        assert_eq!(
            store.replace_async(&key, &[6], vec![8]).await,
            ReplaceStatus::WriteFailed
        );
        assert!(store.writing(&key));
        release.send(()).unwrap();
        store.drain_writes().await;
        assert_eq!(store.current_storage_bytes(), ID_LEN + 2);
        drop(store);
        assert_eq!(open(&dir).get(&key), Some(vec![7, 7]));
    }

    #[tokio::test]
    async fn both_queue_limits_return_the_budget_and_the_key() {
        for size in [1, 200 * 1024] {
            let dir = TestDir::new();
            let store = open(&dir);
            let (entered, release) = store.pause_write();
            let count = (MAX_WRITES + 1).min(MAX_WRITE_BYTES / (ID_LEN + size));
            let mut first = Box::pin(store.insert_async(vec![0; ID_LEN], vec![1; size]));
            assert!(poll!(&mut first).is_pending());
            entered.await.unwrap();
            drop(first);
            for i in 1..count {
                let mut write = Box::pin(store.insert_async(vec![i as u8; ID_LEN], vec![1; size]));
                assert!(poll!(&mut write).is_pending());
            }
            let rejected = vec![255; ID_LEN];
            assert_eq!(
                store.insert_async(rejected.clone(), vec![1; size]).await,
                StorageWriteStatus::WriteFailed
            );
            assert!(!store.writing(&rejected));
            assert_eq!(store.current_storage_bytes(), count * (ID_LEN + size));
            release.send(()).unwrap();
            store.drain_writes().await;
            assert_eq!(store.live_count(), count);
            assert_eq!(
                store.writer.as_ref().unwrap().bytes.available_permits(),
                MAX_WRITE_BYTES
            );
            assert_eq!(
                store.insert_async(rejected, vec![1; size]).await,
                StorageWriteStatus::Stored
            );
        }
    }

    #[tokio::test]
    async fn the_rename_decides_which_record_survives_a_failed_write() {
        let dir = TestDir::new();
        let store = open(&dir);
        let key = [3; ID_LEN];
        store.set(key.to_vec(), vec![6]);
        if !set_read_only(dir.path(), true) {
            return;
        }
        assert_eq!(
            store.replace_async(&key, &[6], vec![7, 7]).await,
            ReplaceStatus::WriteFailed
        );
        assert_eq!(store.current(&key).await.unwrap().0, Some(vec![6]));
        assert_eq!(store.current_storage_bytes(), ID_LEN + 1);
        assert!(set_read_only(dir.path(), false));
        if !refuse_directory_flush(dir.path(), true) {
            return;
        }
        assert_eq!(
            store.replace_async(&key, &[6], vec![7, 7]).await,
            ReplaceStatus::WriteFailed
        );
        assert_eq!(store.current(&key).await.unwrap().0, Some(vec![7, 7]));
        assert_eq!(
            store.insert_async(key.to_vec(), vec![7, 7]).await,
            StorageWriteStatus::WriteFailed
        );
        assert!(refuse_directory_flush(dir.path(), false));
        assert_eq!(
            store.insert_async(key.to_vec(), vec![7, 7]).await,
            StorageWriteStatus::AlreadyStored
        );
        drop(store);
        assert_eq!(open(&dir).get(&key), Some(vec![7, 7]));
    }
}
