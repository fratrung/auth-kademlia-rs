//! What a node that has just started asks its neighbours: which records it
//! should hold (`ListKeys`), so that it fetches those it lacks or holds at a
//! lower position. Nodes that meet a node send it its records
//! (`welcome.rs`), but a neighbour that never noticed it was gone sends
//! nothing, and a node restarted from its data directory misses what was
//! rotated or first published while it was down: both would wait for a
//! republication, once a day.
//!
//! A neighbour answers with lists of keys, each with the position and
//! SHA-256 of its record, one datagram per page; the node fetches each
//! record from a neighbour that listed it, checks that it is what was
//! listed, verifies its signature, and writes it by the rules of a replica.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use primitive_types::U256;
use rand::Rng;
use tokio::sync::Semaphore;

use crate::auth_handler::rules::{decide_locally, Held, Local};
use crate::auth_handler::tree::tree_form;
use crate::crawling::{LookupNodes, NodeSpiderCrawl, RPCFindResponse, SpiderProtocol};
use crate::node::{select_responsible_nodes, Node};
use crate::protocol::messages::{record_hash, KeyEntry, RpcMessage, RECORD_HASH_LEN};
use crate::routing::RoutingTable;
use crate::storage::{Remembered, StorageWriteStatus};
use crate::utils::{digest, ID_LEN, STATUS_LIST_KEY};

use super::welcome::WELCOME_SCAN_CHUNK;
use super::AuthKademliaProtocol;

/// Entries in one page: the most that fit in one datagram with the frame
/// around them (`FRAG_CHUNK_SIZE`), so that a page is never fragmented. A
/// lost page is asked again alone, and a page takes no place among the
/// messages in reassembly, which the fetches use.
pub(super) const PAGE_ENTRIES: usize = 19;

/// Maximum duration of one pass, from its first list request.
/// With neighbours that answer, the records of DIDs take well under a
/// second; a neighbour that lists keys it never shows costs two fetches at
/// most (`BROKEN_LISTS_LIMIT`), and the lists 5 s (`LIST_DEADLINE`), so this
/// is a last bound. A partial pass keeps all installed records.
const SYNC_DEADLINE: Duration = Duration::from_secs(30);

/// One startup, at most two passes. Keep no lists or record contents.
#[cfg(feature = "testbed")]
#[derive(Default, serde::Serialize)]
pub(super) struct SyncTrace {
    finished: bool,
    no_retry_neighbours: bool,
    passes: Vec<SyncPass>,
    #[serde(skip)]
    writes: BTreeMap<[u8; RECORD_HASH_LEN], Origin>,
}

#[cfg(feature = "testbed")]
#[derive(serde::Serialize)]
struct Origin {
    peer: String,
    // A STORE has no pass. Its sender's reason for sending is unknown.
    pass: Option<usize>,
}

#[cfg(feature = "testbed")]
#[derive(serde::Serialize)]
struct SyncPass {
    neighbours: Vec<String>,
    result: Option<Progress>,
}

#[cfg(feature = "testbed")]
impl AuthKademliaProtocol {
    fn trace(&self) -> std::sync::MutexGuard<'_, SyncTrace> {
        self.sync_trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A snapshot for the testbed's control socket. Reading it never resets it.
    pub fn synchronization_trace(&self) -> serde_json::Value {
        let mut trace = serde_json::json!(&*self.trace());
        trace["lying"] = serde_json::json!(self.lie() != super::Lie::Honest);
        trace
    }

    /// Record only writes that installed new bytes. Seeing or renewing a
    /// record never changes its origin. Bound the testbed's memory per listen.
    pub(super) fn note_install(
        &self,
        hash: [u8; RECORD_HASH_LEN],
        peer: [u8; ID_LEN],
        pulled: bool,
    ) {
        let mut trace = self.trace();
        if trace.writes.len() < 4096 {
            let pass = pulled.then_some(trace.passes.len());
            trace.writes.insert(
                hash,
                Origin {
                    peer: hex::encode(peer),
                    pass,
                },
            );
        }
    }

    /// Match the exact bytes returned by the local read. An untracked
    /// record has no inferred origin, even when the pull took other keys.
    pub fn record_origin(&self, record: &[u8]) -> serde_json::Value {
        let hash = record_hash(record);
        serde_json::json!(self.trace().writes.get(&hash))
    }
}

/// Pages asked of one neighbour at most, about 1,200 keys: the records of
/// DIDs take one or two. A neighbour that lists made-up keys page after page
/// fills no more memory than this before the deadline; keys beyond them come
/// with a republication.
const MAX_PAGES: usize = 64;

/// How long the lists are waited for at most, from the first list request:
/// those of DIDs take one or two pages, and `MAX_PAGES` take about 4.5 s at
/// a round trip of 70 ms. A neighbour slow to send its pages holds the
/// fetches back no longer; what it listed by then is merged.
const LIST_DEADLINE: Duration = Duration::from_secs(5);

/// Records fetched at once.
const FETCHES: usize = 4;

/// Records fetched at once from one neighbour, so that the fetches spread
/// over several neighbours and one slow to answer holds back two at most.
const FETCHES_PER_NEIGHBOUR: usize = 2;

/// Neighbours asked at least, whatever `k`. With a small `k` the other
/// holders of a key are few and all close to this node: in a simulation
/// with `k` = 3, the 3 closest held no copy of 4% to 6% of the keys a node
/// should hold, the 10 closest of none.
const MIN_ASKED: usize = 10;

// Bound the extra work before fetching, within the existing pass deadline.
const PLACEMENT_LOOKUPS: usize = 3;
const PLACEMENT_TIMEOUT: Duration = Duration::from_millis(350);
const PLACEMENT_BUDGET: Duration = Duration::from_secs(2);

/// Records a neighbour may fail to show, of those it listed, before it is
/// asked for no more: it says it holds none, shows another record that is
/// not a higher position, or one that does not verify, or does not answer.
/// No honest neighbour lies so, and one that answered its list and is then
/// silent through the resends of two requests has most likely left. Each
/// such record would otherwise cost a fetch, about 7 KB when it shows one,
/// `RPC_TIMEOUT` when it is silent.
const BROKEN_LISTS_LIMIT: usize = 2;

impl AuthKademliaProtocol {
    /// Answer `ListKeys`: the next page of the keys of the records this node
    /// holds of which the sender is one of the `k` closest nodes it knows,
    /// the test the welcome replication makes. One page at a time, whoever
    /// asks: a request that arrives while one is built gets no answer, which
    /// bounds the scans of the storage however many addresses ask, and the
    /// sender asks again or goes on with its other neighbours.
    pub(super) async fn rpc_list_keys(
        self: &Arc<Self>,
        sender_id: [u8; ID_LEN],
        sender_addr: (String, u16),
        after: Option<[u8; ID_LEN]>,
    ) -> Option<RpcMessage> {
        let source = Node::new(sender_id, Some(sender_addr.0), Some(sender_addr.1));
        self.schedule_welcome_if_new(source.clone()).await;
        let Some(_building) = Building::start(&self.building_page) else {
            log::debug!("No page for {source}: another one is being built");
            return None;
        };
        let (entries, more) = self.page_for(&source, after).await;
        #[cfg(feature = "testbed")]
        if self.lie() == super::Lie::MadeUpKeys {
            return Some(RpcMessage::KeyList {
                entries: made_up_page(after, &entries),
                more: true,
            });
        }
        Some(RpcMessage::KeyList { entries, more })
    }

    /// The keys after `after` that `requester` should hold, in key order, at
    /// most one page, and whether more follow.
    async fn page_for(
        &self,
        requester: &Node,
        after: Option<[u8; ID_LEN]>,
    ) -> (Vec<KeyEntry>, bool) {
        // Every live record, also those held on disk beyond the budget.
        let mut keys: Vec<[u8; ID_LEN]> = self
            .storage
            .replication_keys(0)
            .into_iter()
            .filter(|key| after.is_none_or(|after| *key > after))
            .collect();
        keys.sort_unstable();
        let mut entries = Vec::with_capacity(PAGE_ENTRIES);
        let mut keys = keys.into_iter().peekable();
        while keys.peek().is_some() {
            // One read lock per chunk, as the welcome scan: a node making
            // contact meanwhile enters the table without waiting for the
            // whole scan.
            let router = self.router.read().await;
            for key in keys.by_ref().take(WELCOME_SCAN_CHUNK) {
                if !should_hold(&router, requester, &key, self.ksize) {
                    continue;
                }
                if entries.len() == PAGE_ENTRIES {
                    return (entries, true);
                }
                if let Some(entry) = self.entry_of(key) {
                    entries.push(entry);
                }
            }
        }
        (entries, false)
    }

    /// The entry of the record held for `key`, if it is live and one this
    /// node serves (`rpc_find_value`). A record held on disk beyond the
    /// budget is listed from memory, its position and SHA-256: its file is
    /// read when the requester fetches it.
    fn entry_of(&self, key: [u8; ID_LEN]) -> Option<KeyEntry> {
        // Do not wait for a disk write under the routing table lock.
        if self.storage.writing(&key) {
            return None;
        }
        let Some(value) = self.storage.get_if_due(&key, 0) else {
            return match self.storage.snapshot(&key) {
                (
                    None,
                    Some(Remembered {
                        seq,
                        digest: Some(hash),
                        on_disk: true,
                    }),
                ) => Some(KeyEntry { key, seq, hash }),
                _ => None,
            };
        };
        if !self.key_binding_is_valid(&key, &value) {
            return None;
        }
        Some(KeyEntry {
            key,
            seq: tree_form(&key, &value).map_or(0, |form| form.seq),
            hash: record_hash(&value),
        })
    }

    /// Whether this node has started its synchronization since it began
    /// listening.
    pub(crate) fn synchronization_started(&self) -> bool {
        self.sync_started.load(Ordering::Acquire)
    }

    /// Start, once per `listen`, the synchronization with the neighbours
    /// `to_ask` chooses. Nothing when none of them can be asked: a later
    /// lookup starts it.
    pub(crate) async fn start_synchronization(self: &Arc<Self>, answered: &[Node]) {
        if self.synchronization_started() {
            return;
        }
        let neighbours = self.to_ask(answered).await;
        if neighbours.is_empty() || self.sync_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let protocol = Arc::clone(self);
        self.spawn_task(async move {
            if protocol.pull_once(&neighbours).await != End::Partial {
                return;
            }
            // Only this task can start the second pass. Keep no lists,
            // records or cursors during the delay. Stop cancels the task.
            drop(neighbours);
            let delay = Duration::from_millis(rand::thread_rng().gen_range(30_000..=35_000));
            log::info!("Retrying partial synchronization once in {delay:?}");
            tokio::time::sleep(delay).await;
            let neighbours = protocol.to_ask(&[]).await;
            if neighbours.is_empty() {
                #[cfg(feature = "testbed")]
                {
                    let mut trace = protocol.trace();
                    trace.no_retry_neighbours = true;
                    trace.finished = true;
                }
                log::warn!("Synchronization remains partial: no healthy neighbours for the retry");
                return;
            }
            protocol.pull_once(&neighbours).await;
        });
    }

    async fn pull_once(self: &Arc<Self>, neighbours: &[Node]) -> End {
        #[cfg(feature = "testbed")]
        self.trace().passes.push(SyncPass {
            neighbours: neighbours.iter().map(|n| hex::encode(n.id)).collect(),
            result: None,
        });
        log::info!("Synchronizing with {} neighbours", neighbours.len());
        let mut progress = Progress::default();
        if tokio::time::timeout(SYNC_DEADLINE, self.synchronize(neighbours, &mut progress))
            .await
            .is_err()
        {
            progress.partial();
            log::warn!("Synchronization reached its deadline");
        }
        #[cfg(feature = "testbed")]
        {
            let mut trace = self.trace();
            if let Some(pass) = trace.passes.last_mut() {
                pass.result = Some(progress.clone());
            }
            trace.finished = progress.end != End::Partial || trace.passes.len() == 2;
        }
        let Progress { end, listed, taken } = progress;
        let counts = format!("{listed} keys listed, {taken} records taken");
        match end {
            End::Complete => log::info!("Synchronization pass complete: {counts}"),
            End::Partial => log::warn!("Synchronization partial: {counts}"),
            End::Full => log::warn!("Synchronization stopped at the storage budget: {counts}"),
            End::WriteFailed => log::error!("Synchronization stopped on a write failure: {counts}"),
        }
        end
    }

    /// The neighbours a synchronization asks:
    /// `max(alpha, ceil(k / 2), MIN_ASKED)`, chosen by `spread` among the
    /// `max(k, that number)` closest to this node of `answered`, the nodes
    /// that answered a lookup of its own id, and of its contacts that are not
    /// failing. With `k` = 20, 10 of the 20 closest; with `k` below 10, the
    /// 10 closest, more than a lookup returns.
    async fn to_ask(&self, answered: &[Node]) -> Vec<Node> {
        let count = self.alpha.max(self.ksize.div_ceil(2)).max(MIN_ASKED);
        let among = self.ksize.max(count);
        // Those that answered first: of one id known twice, the address it
        // answered from is kept.
        let mut known = answered.to_vec();
        known.extend(
            self.router
                .read()
                .await
                .healthy_closest(&self.source_node, among),
        );
        spread(&self.source_node, &known, among, count)
    }

    /// Ask `neighbours` for the keys this node should hold, and take the
    /// records it lacks or holds at a lower position, the keys listed by more
    /// neighbours first, once every list is over or `LIST_DEADLINE` has
    /// passed. Stops when the storage budget is reached or a write cannot be
    /// made durable.
    async fn synchronize(self: &Arc<Self>, neighbours: &[Node], progress: &mut Progress) {
        let lists_end = tokio::time::Instant::now() + LIST_DEADLINE;
        let lists = futures::future::join_all(
            neighbours
                .iter()
                .map(|neighbour| self.list_of(neighbour, lists_end)),
        )
        .await;
        let lists: Vec<_> = lists
            .into_iter()
            .map(|(entries, complete)| {
                if !complete {
                    progress.partial();
                }
                entries
            })
            .collect();
        let wanted = merge(&lists);
        drop(lists);
        progress.listed = wanted.len();
        let excluded = self.check_placement(&wanted).await;
        let sources: Vec<Source> = neighbours.iter().map(Source::new).collect();
        // A concurrent STORE may have made this an update since the lookup.
        let mut pending = wanted
            .iter()
            .filter(|item| !excluded.contains(&item.key) || !self.needs_placement_check(item));
        let mut running = FuturesUnordered::new();
        // Drain admitted fetches after a storage failure. The only await
        // in this loop polls all the fetches (DESIGN, section 12).
        loop {
            if !progress.blocked() {
                for item in pending.by_ref().take(FETCHES - running.len()) {
                    running.push(self.take(item, &sources));
                }
            }
            match running.next().await {
                None => break,
                Some(Taken::Written) => progress.taken += 1,
                Some(Taken::Kept) => {}
                Some(Taken::NotShown | Taken::Busy) => progress.partial(),
                Some(Taken::Full) if !progress.blocked() => progress.end = End::Full,
                Some(Taken::Full) => {}
                Some(Taken::Failed) => progress.end = End::WriteFailed,
            }
        }
    }

    /// Only new DID placements need a lookup. Keep updates, including those
    /// to live disk-only records, on the ordinary verification path.
    fn needs_placement_check(&self, item: &Wanted) -> bool {
        let key = &item.key;
        if *key == digest(STATUS_LIST_KEY) || self.storage.writing(key) {
            return false;
        }
        match self.storage.snapshot(key) {
            (Some(_), _) => false,
            (None, Some(marker)) => {
                !marker.on_disk
                    && item
                        .claims
                        .iter()
                        .any(|claim| marker.accepts(claim.seq, || claim.hash))
            }
            (None, None) => true,
        }
    }

    /// Preserve merge priority for both lookups and fetches. Unfinished and
    /// unstarted keys remain eligible when the shared budget runs out.
    async fn check_placement(self: &Arc<Self>, wanted: &[Wanted]) -> HashSet<[u8; ID_LEN]> {
        let end = tokio::time::Instant::now() + PLACEMENT_BUDGET;
        let mut excluded = HashSet::new();
        let mut running = FuturesUnordered::new();
        let mut pending = wanted.iter();
        loop {
            while running.len() < PLACEMENT_LOOKUPS {
                let Some(item) = pending.next() else { break };
                if tokio::time::Instant::now() >= end {
                    return excluded;
                }
                if self.needs_placement_check(item) {
                    running.push(self.check_key(item.key, end));
                }
            }
            match running.next().await {
                Some(Some(key)) => {
                    excluded.insert(key);
                }
                Some(None) => {}
                None => return excluded,
            }
        }
    }

    async fn check_key(
        self: &Arc<Self>,
        key: [u8; ID_LEN],
        end: tokio::time::Instant,
    ) -> Option<[u8; ID_LEN]> {
        let target = Node::from_id(key);
        let deadline = end.min(tokio::time::Instant::now() + PLACEMENT_TIMEOUT);
        let lookup = async {
            let nearest = self.router.read().await.find_neighbors(&target, None);
            NodeSpiderCrawl::new(
                Arc::clone(self),
                target.clone(),
                nearest,
                self.ksize,
                self.alpha,
            )
            .find_lookup_nodes()
            .await
        };
        let found = tokio::time::timeout_at(deadline, lookup).await.ok()?;
        self.outside_replica_set(&target, found).then_some(key)
    }

    fn outside_replica_set(&self, target: &Node, found: LookupNodes) -> bool {
        if found.cut_short || found.unresponsive != 0 || found.nodes.len() < self.ksize {
            return false;
        }
        let (local, _) =
            select_responsible_nodes(&self.source_node, target, found.nodes, self.ksize);
        !local
    }

    /// The keys `neighbour` lists for this node, page after page, up to
    /// `MAX_PAGES` or until `end`, the pages received by then. A page longer
    /// than `PAGE_ENTRIES`, or whose keys do not follow the last one received
    /// in order, ends the list. Only a final page confirms completion.
    async fn list_of(&self, neighbour: &Node, end: tokio::time::Instant) -> (Vec<KeyEntry>, bool) {
        let mut listed: Vec<KeyEntry> = Vec::new();
        for _ in 0..MAX_PAGES {
            let after = listed.last().map(|entry| entry.key);
            let Ok(answer) =
                tokio::time::timeout_at(end, self.call_list_keys(neighbour, after)).await
            else {
                log::warn!(
                    "{neighbour} was still listing keys when the lists were over: {} taken from it",
                    listed.len()
                );
                break;
            };
            let Some((page, more)) = answer else {
                break;
            };
            if page.len() > PAGE_ENTRIES || !follows(after, &page) {
                log::warn!("{neighbour} sent a page out of order or too long");
                break;
            }
            if page.is_empty() && more {
                break;
            }
            listed.extend(page);
            if !more {
                return (listed, true);
            }
        }
        (listed, false)
    }

    /// Fetch and write a record of `wanted`: the highest position listed
    /// that this node would take, from a neighbour that listed it. Past a
    /// neighbour that does not show it, or shows something else, the next
    /// one that listed it, then a lower position. A neighbour that has
    /// `BROKEN_LISTS_LIMIT` times not shown a record it listed is passed
    /// over.
    async fn take(self: &Arc<Self>, wanted: &Wanted, sources: &[Source<'_>]) -> Taken {
        let key = wanted.key;
        let mut result = Taken::Kept;
        for claim in &wanted.claims {
            if !self.would_take(&key, claim) {
                continue;
            }
            result = Taken::NotShown;
            for &index in &claim.listers {
                let source = &sources[index];
                let fetched = {
                    let Ok(_permit) = source.permits.acquire().await else {
                        continue;
                    };
                    if !source.still_asked() {
                        continue;
                    }
                    let fetched = self.fetch(source.node, key, claim).await;
                    // Counted before the permit is released, so that the
                    // next fetch from it sees the count.
                    if matches!(fetched, Fetched::Broken | Fetched::Silent)
                        && source.broken.fetch_add(1, Ordering::Relaxed) + 1 == BROKEN_LISTS_LIMIT
                    {
                        log::warn!(
                            "{} listed records it does not show: no more are asked of it",
                            source.node
                        );
                    }
                    fetched
                };
                let what = match fetched {
                    Fetched::Listed(record) => {
                        let taken = self.write_pulled(&key, record).await;
                        #[cfg(feature = "testbed")]
                        if taken == Taken::Written {
                            self.note_install(claim.hash, source.node.id, true);
                        }
                        return taken;
                    }
                    Fetched::Broken => "did not show the record it listed",
                    Fetched::Moved => "showed a position above the one it listed",
                    Fetched::Silent => "did not answer for the record it listed",
                };
                log::debug!("{} {what} of {}", source.node, hex::encode(key));
            }
        }
        result
    }

    /// Whether this node would take a record of `key` at `seq`, by what it
    /// holds: nothing, a lower position, or a remembered position not above
    /// it. A record held on disk beyond the budget is held: neither its own
    /// bytes nor another record at its position are fetched. The Status
    /// List only when it holds none: first writer wins.
    fn would_take(&self, key: &[u8; ID_LEN], claim: &Claim) -> bool {
        if *key == digest(STATUS_LIST_KEY) {
            return !self.storage.contains_live(key);
        }
        match self.storage.snapshot(key) {
            // Only verified records are stored, so one without this form
            // predates it: any valid record replaces it.
            (Some(held), _) => tree_form(key, &held).map_or(true, |form| claim.seq > form.seq),
            (None, Some(remembered)) => {
                !remembered.holds(claim.seq, || claim.hash)
                    && remembered.accepts(claim.seq, || claim.hash)
            }
            (None, None) => true,
        }
    }

    /// Fetch from `peer` the record of `key` it listed in `claim`, and tell
    /// what it gave against that entry.
    async fn fetch(self: &Arc<Self>, peer: &Node, key: [u8; ID_LEN], claim: &Claim) -> Fetched {
        let answer = RPCFindResponse::new(
            Arc::clone(self)
                .call_find_value(peer.clone(), Node::from_id(key))
                .await,
        );
        let Some(record) = answer.get_value() else {
            return if answer.happened() {
                Fetched::Broken
            } else {
                Fetched::Silent
            };
        };
        if shows_entry(&key, claim, &record) {
            return if self.verify_for_key(&key, &record).await {
                Fetched::Listed(record)
            } else {
                Fetched::Broken
            };
        }
        if moved_since_listed(&key, claim, &record) {
            Fetched::Moved
        } else {
            Fetched::Broken
        }
    }

    /// Write `record`, verified, by the rules of a replica, as a repair does:
    /// over nothing, a remembered position or a lower one, never over a
    /// higher position or another record at its own. A concurrent writer may
    /// store a record meanwhile: the write is decided once more.
    async fn write_pulled(&self, key: &[u8; ID_LEN], record: Vec<u8>) -> Taken {
        if *key == digest(STATUS_LIST_KEY) {
            return match self.storage.try_write_if(key, None, record).await {
                Ok(status) => Taken::of(status),
                Err(_) => Taken::Busy,
            };
        }
        for _ in 0..2 {
            let Some((held, marker)) = self.storage.current(key).await else {
                return Taken::Busy;
            };
            let expected = match decide_locally(
                key,
                Held::of(held.as_deref(), marker.map(|r| r.seq)),
                &record,
            ) {
                Local::AskNetwork(ref form)
                    if marker.is_some_and(|r| !r.accepts(form.seq, || record_hash(&record))) =>
                {
                    return Taken::Kept
                }
                Local::AskNetwork(_) => None,
                Local::VerifyAndReplace => {
                    let Some(held) = held.as_deref() else {
                        continue;
                    };
                    Some(held)
                }
                Local::AlreadyStored
                | Local::Stale { .. }
                | Local::VerifyConflict(_)
                | Local::Invalid(_) => return Taken::Kept,
            };
            match self
                .storage
                .try_write_if(key, expected, record.clone())
                .await
            {
                Ok(StorageWriteStatus::Conflict) => continue,
                Ok(status) => return Taken::of(status),
                Err(_) => return Taken::Busy,
            }
        }
        Taken::Busy
    }
}

/// Holds the flag of the page being built; dropped, it releases it.
struct Building<'a>(&'a AtomicBool);

impl<'a> Building<'a> {
    fn start(flag: &'a AtomicBool) -> Option<Self> {
        // `then`, not `then_some`: a guard built when the flag is taken
        // would be dropped at once, and its drop would clear the flag of
        // the page being built.
        (!flag.swap(true, Ordering::AcqRel)).then(|| Self(flag))
    }
}

impl Drop for Building<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Testbed only: the page a node that lies in `ListKeys` sends after
/// `after`: the keys of `honest`, the page it would send, at a position far
/// ahead under made-up hashes, then made-up keys after them up to a full
/// page, in key order. Made-up keys follow each other closely, so that pages
/// never run out.
#[cfg(feature = "testbed")]
fn made_up_page(after: Option<[u8; ID_LEN]>, honest: &[KeyEntry]) -> Vec<KeyEntry> {
    use crate::auth_handler::did::MAX_INTEGER;
    let lie = |key| KeyEntry {
        key,
        seq: MAX_INTEGER,
        hash: rand::random(),
    };
    let mut entries: Vec<KeyEntry> = honest.iter().map(|entry| lie(entry.key)).collect();
    let mut last = match (honest.last(), after) {
        (Some(entry), _) => U256::from_big_endian(&entry.key),
        (None, Some(after)) => U256::from_big_endian(&after),
        (None, None) => U256::from_big_endian(&rand::random::<[u8; ID_LEN]>()) >> 1,
    };
    while entries.len() < PAGE_ENTRIES {
        let step = (U256::one() << 200) + U256::from(rand::random::<u64>());
        let Some(next) = last.checked_add(step) else {
            break;
        };
        last = next;
        let mut key = [0; ID_LEN];
        next.to_big_endian(&mut key);
        entries.push(lie(key));
    }
    entries
}

/// Whether `node` should hold `key` by the contacts of `router`: fewer than
/// `k` nodes are closer to the key than `node`, the node of `router` among
/// them, as in `select_responsible_nodes`. Its own table does not hold this
/// node, and left out it listed the key to the node after the `k` closest,
/// which took a copy beyond them that rotations never reached.
fn should_hold(router: &RoutingTable, node: &Node, key: &[u8; ID_LEN], k: usize) -> bool {
    let target = Node::from_id(*key);
    let distance = node.distance_to(&target);
    let closer_contacts = router
        .find_neighbors(&target, Some(node))
        .iter()
        .filter(|contact| contact.distance_to(&target) < distance)
        .count();
    closer_contacts + usize::from(router.node.distance_to(&target) < distance) < k
}

/// Whether the keys of `page` come after `after` in strictly increasing
/// order.
fn follows(after: Option<[u8; ID_LEN]>, page: &[KeyEntry]) -> bool {
    let mut last = after;
    page.iter().all(|entry| {
        let in_order = last.is_none_or(|last| entry.key > last);
        last = Some(entry.key);
        in_order
    })
}

/// `count` of `known`, among the `among` closest to `own`, spread across the
/// tree of ids: the closest first, then each time the one farthest, by XOR,
/// from the nearest of those already chosen, passing over a node at an IP
/// address already chosen. Nodes far from each other are close to different
/// keys, so they list more of the keys this node should hold than as many
/// nodes next to each other do; made-up ids close to this node share one
/// branch, from which few are taken, and one address gets one place however
/// many ids answer from it.
pub(super) fn spread(own: &Node, known: &[Node], among: usize, count: usize) -> Vec<Node> {
    let mut candidates: Vec<&Node> = known
        .iter()
        .filter(|node| node.id != own.id && node.address().is_some())
        .collect();
    // Stable: of one id known twice, the first is kept.
    candidates.sort_by_key(|node| node.distance_to(own));
    candidates.dedup_by_key(|node| node.id);
    candidates.truncate(among);

    let mut chosen: Vec<&Node> = Vec::with_capacity(count);
    let mut addresses: HashSet<&str> = HashSet::new();
    while chosen.len() < count {
        let mut best: Option<(usize, U256)> = None;
        for (index, candidate) in candidates.iter().enumerate() {
            let Some(ip) = candidate.ip.as_deref() else {
                continue;
            };
            if addresses.contains(ip) {
                continue;
            }
            let apart = chosen
                .iter()
                .map(|node| node.distance_to(candidate))
                .min()
                .unwrap_or(U256::MAX);
            // Strictly farther: among equals, the one closer to this node.
            if best.is_none_or(|(_, farthest)| apart > farthest) {
                best = Some((index, apart));
            }
        }
        let Some((index, _)) = best else {
            break;
        };
        let node = candidates.remove(index);
        if let Some(ip) = node.ip.as_deref() {
            addresses.insert(ip);
        }
        chosen.push(node);
    }
    chosen.into_iter().cloned().collect()
}

/// A record listed for one key: its position and hash, and the neighbours
/// that listed it, by index.
#[derive(Debug, PartialEq, Eq)]
struct Claim {
    seq: u64,
    hash: [u8; RECORD_HASH_LEN],
    listers: Vec<usize>,
}

/// A key listed by some neighbours: what they listed, the highest position
/// first, and how many listed it.
#[derive(Debug, PartialEq, Eq)]
struct Wanted {
    key: [u8; ID_LEN],
    listers: usize,
    claims: Vec<Claim>,
}

/// The keys of `lists`, the list of each neighbour, those listed by more
/// neighbours first. A key this node should hold is listed by most of the
/// neighbours it asks; a key made up by one is listed by that one alone, so
/// its fetches come last, where the deadline cuts them.
fn merge(lists: &[Vec<KeyEntry>]) -> Vec<Wanted> {
    let mut keys: BTreeMap<[u8; ID_LEN], Vec<Claim>> = BTreeMap::new();
    for (neighbour, list) in lists.iter().enumerate() {
        for entry in list {
            let claims = keys.entry(entry.key).or_default();
            match claims
                .iter_mut()
                .find(|claim| claim.seq == entry.seq && claim.hash == entry.hash)
            {
                Some(claim) => claim.listers.push(neighbour),
                None => claims.push(Claim {
                    seq: entry.seq,
                    hash: entry.hash,
                    listers: vec![neighbour],
                }),
            }
        }
    }
    let mut wanted: Vec<Wanted> = keys
        .into_iter()
        .map(|(key, mut claims)| {
            claims.sort_by(|a, b| {
                b.seq
                    .cmp(&a.seq)
                    .then(b.listers.len().cmp(&a.listers.len()))
            });
            Wanted {
                key,
                listers: claims.iter().map(|claim| claim.listers.len()).sum(),
                claims,
            }
        })
        .collect();
    // Stable: in key order among keys listed by as many neighbours.
    wanted.sort_by_key(|wanted| std::cmp::Reverse(wanted.listers));
    wanted
}

/// Whether `record`, fetched for `claim`, is the record listed: it hashes to
/// the entry, and a DID record has the form of a record of `key` at the
/// position listed. The caller then verifies its signature.
fn shows_entry(key: &[u8; ID_LEN], claim: &Claim, record: &[u8]) -> bool {
    record_hash(record) == claim.hash
        && (*key == digest(STATUS_LIST_KEY)
            || tree_form(key, record).is_ok_and(|form| form.seq == claim.seq))
}

/// Whether `record`, not the one listed for `claim`, may still come from an
/// honest neighbour: a record of `key` at a higher position, which it may
/// have taken after its list, or the Status List, which an update replaces
/// at position 0. Positions only rise and the owner signs each once, so a
/// lower position or another record at the one listed cannot.
fn moved_since_listed(key: &[u8; ID_LEN], claim: &Claim, record: &[u8]) -> bool {
    *key == digest(STATUS_LIST_KEY) || tree_form(key, record).is_ok_and(|form| form.seq > claim.seq)
}

/// A neighbour records are fetched from: the fetches it may have in flight,
/// and how many records it listed and then did not show, silent included.
struct Source<'a> {
    node: &'a Node,
    permits: Semaphore,
    broken: AtomicUsize,
}

impl<'a> Source<'a> {
    fn new(node: &'a Node) -> Self {
        Self {
            node,
            permits: Semaphore::new(FETCHES_PER_NEIGHBOUR),
            broken: AtomicUsize::new(0),
        }
    }

    /// Whether it is still asked for records: it has failed fewer than
    /// `BROKEN_LISTS_LIMIT` times to show one it listed. A higher position
    /// does not count, since it may have taken it after its list.
    fn still_asked(&self) -> bool {
        self.broken.load(Ordering::Relaxed) < BROKEN_LISTS_LIMIT
    }
}

/// What a neighbour gave for a record it listed.
enum Fetched {
    /// The record listed, verified.
    Listed(Vec<u8>),
    /// A broken list: no record (it answered with nodes), another one that
    /// is not a higher position, or the record listed, failing its checks.
    Broken,
    /// A higher position than the one listed, or another Status List.
    Moved,
    /// No answer, the request sent again included: counted as `Broken`.
    Silent,
}

/// How the synchronization of one key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    Written,
    /// Nothing written: this node holds it already, or holds now a higher
    /// position or another record at its own.
    Kept,
    /// No neighbour showed a record it would take.
    NotShown,
    /// Contention for a key or the bounded write queue.
    Busy,
    /// The storage budget is reached.
    Full,
    /// The record could not be made durable.
    Failed,
}

impl Taken {
    fn of(status: StorageWriteStatus) -> Self {
        match status {
            StorageWriteStatus::Stored => Self::Written,
            StorageWriteStatus::AlreadyStored | StorageWriteStatus::Conflict => Self::Kept,
            StorageWriteStatus::CapacityExceeded => Self::Full,
            StorageWriteStatus::WriteFailed => Self::Failed,
        }
    }
}

/// A completed pass covers the lists received, never a global snapshot.
#[cfg_attr(
    feature = "testbed",
    derive(Clone, serde::Serialize),
    serde(rename_all = "snake_case")
)]
#[derive(Debug, Default, PartialEq, Eq)]
enum End {
    #[default]
    Complete,
    Partial,
    Full,
    WriteFailed,
}

#[cfg_attr(feature = "testbed", derive(Clone, serde::Serialize))]
#[derive(Default)]
struct Progress {
    listed: usize,
    taken: usize,
    end: End,
}

impl Progress {
    fn blocked(&self) -> bool {
        matches!(self.end, End::Full | End::WriteFailed)
    }

    /// A timeout or an unfinished fetch must not hide a storage failure.
    fn partial(&mut self) {
        if !self.blocked() {
            self.end = End::Partial;
        }
    }
}

#[cfg(test)]
mod tests {
    mod placement;
    mod retry;

    use crate::storage::IStorage;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    use tokio::net::UdpSocket;

    use crate::auth_handler::test_tree::{body, TreeOwner, PLACEHOLDER};
    use crate::fragmentation::FRAG_CHUNK_SIZE;
    use crate::protocol::messages::Frame;
    use crate::protocol::test_support::*;
    use crate::protocol::transport::RPC_TIMEOUT;
    use crate::storage::ForgetfulStorage;

    use super::*;

    /// A node with id `id` holding `records` in `storage`, serving.
    async fn node_with_storage(
        id: [u8; ID_LEN],
        records: &[([u8; ID_LEN], Vec<u8>)],
        storage: ForgetfulStorage,
    ) -> Arc<AuthKademliaProtocol> {
        for (key, record) in records {
            storage.set(key.to_vec(), record.clone());
        }
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        let protocol = Arc::new(
            AuthKademliaProtocol::new(
                contact_at(id, port),
                socket,
                Arc::new(storage),
                crate::protocol::AuthKademliaConfig::default(),
                Arc::new(CountingDidHandler::new()),
                None,
            )
            .expect("valid protocol configuration"),
        );
        serve(&protocol);
        protocol
    }

    async fn node(
        id: [u8; ID_LEN],
        records: &[([u8; ID_LEN], Vec<u8>)],
    ) -> Arc<AuthKademliaProtocol> {
        node_with_storage(id, records, ForgetfulStorage::new(-1)).await
    }

    /// `node` asks `neighbours` for its records and takes them, with no
    /// deadline; how many it took.
    async fn synchronize(node: &Arc<AuthKademliaProtocol>, neighbours: &[Node]) -> usize {
        let mut progress = Progress::default();
        node.synchronize(neighbours, &mut progress).await;
        progress.taken
    }

    fn entry(key: [u8; ID_LEN], seq: u64, record: &[u8]) -> KeyEntry {
        KeyEntry {
            key,
            seq,
            hash: record_hash(record),
        }
    }

    /// A neighbour that lists `entries`, in key order, in one page, and
    /// answers a `FindValue` with the record `shown` holds for its key, or
    /// with no record, counting the fetches.
    fn scripted_neighbour(
        socket: UdpSocket,
        mut entries: Vec<KeyEntry>,
        shown: HashMap<[u8; ID_LEN], Vec<u8>>,
        fetches: Arc<AtomicUsize>,
    ) {
        entries.sort_by_key(|entry| entry.key);
        tokio::spawn(async move {
            while let Some((frame, from)) = try_read_message(&socket, Duration::from_secs(10)).await
            {
                let answer = match frame.message {
                    RpcMessage::ListKeys { after: None, .. } => RpcMessage::KeyList {
                        entries: entries.clone(),
                        more: false,
                    },
                    RpcMessage::ListKeys { .. } => RpcMessage::KeyList {
                        entries: vec![],
                        more: false,
                    },
                    RpcMessage::FindValue { key, .. } => {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        match shown.get(&key) {
                            Some(record) => RpcMessage::FindValueHit {
                                value: record.clone(),
                            },
                            None => RpcMessage::FindValueNodes { nodes: vec![] },
                        }
                    }
                    _ => continue,
                };
                send_raw(&socket, from, frame.msg_id, false, answer).await;
            }
        });
    }

    #[test]
    fn a_full_page_fits_in_one_datagram_and_one_more_entry_does_not() {
        let encoded = |entries: usize| {
            let frame = Frame {
                msg_id: u32::MAX,
                is_request: false,
                message: RpcMessage::KeyList {
                    entries: vec![
                        KeyEntry {
                            key: [0xff; ID_LEN],
                            seq: u64::MAX,
                            hash: [0xff; RECORD_HASH_LEN],
                        };
                        entries
                    ],
                    more: true,
                },
            };
            bincode::serialize(&frame).unwrap().len()
        };
        assert!(encoded(PAGE_ENTRIES) <= FRAG_CHUNK_SIZE);
        assert!(encoded(PAGE_ENTRIES + 1) > FRAG_CHUNK_SIZE);
    }

    /// The requester is listed a key it is closer to than the other
    /// contacts, not one that `k` contacts are closer to.
    #[tokio::test]
    async fn a_neighbour_lists_only_the_keys_the_requester_should_hold() {
        let requester = [0x80; ID_LEN];
        let mut near = requester;
        near[ID_LEN - 1] ^= 1;
        let far = [0x40; ID_LEN];
        let storage = Arc::new(ForgetfulStorage::new(-1));
        storage.set(near.to_vec(), b"near".to_vec());
        storage.set(far.to_vec(), b"far".to_vec());
        let protocol =
            test_protocol_with_storage(Arc::new(TestHandler::new(true, true)), false, storage)
                .await;
        {
            let mut router = protocol.router.write().await;
            for tag in 1..=20u8 {
                let mut id = far;
                id[ID_LEN - 1] ^= tag;
                router.add_contact(contact_at(id, 9000 + u16::from(tag)));
            }
        }

        let answer = protocol
            .rpc_list_keys(requester, ("127.0.0.1".into(), 9100), None)
            .await;
        let Some(RpcMessage::KeyList { entries, more }) = answer else {
            panic!("no page: {answer:?}");
        };
        assert_eq!(entries, vec![entry(near, 0, b"near")]);
        assert!(!more);
    }

    /// Whether the requester should hold a key counts this node among the
    /// nodes closer to the key than the requester, as a publication does:
    /// with `k` = 3 a requester fourth, after this node and two contacts,
    /// holds nothing, and third it does; with `k` = 1 a requester holds a
    /// key only if it is closer to it than this node.
    #[test]
    fn this_node_takes_its_own_place_among_the_k_closest() {
        let key = [0x55; ID_LEN];
        let at = |distance: u8| {
            let mut id = key;
            id[ID_LEN - 1] ^= distance;
            id
        };
        let table = |own: u8, k: usize, contacts: &[u8]| {
            let mut router = RoutingTable::new(Node::from_id(at(own)), k);
            for (port, distance) in (9000u16..).zip(contacts) {
                router.add_contact(contact_at(at(*distance), port));
            }
            router
        };
        let requester = |distance: u8| contact_at(at(distance), 9100);

        assert!(!should_hold(
            &table(1, 3, &[2, 3, 5]),
            &requester(4),
            &key,
            3
        ));
        assert!(should_hold(
            &table(1, 3, &[2, 5, 6]),
            &requester(3),
            &key,
            3
        ));
        assert!(!should_hold(&table(1, 1, &[]), &requester(4), &key, 1));
        assert!(should_hold(&table(8, 1, &[]), &requester(4), &key, 1));
    }

    /// 45 keys come in three pages, in key order, each after the last key of
    /// the one before.
    #[tokio::test]
    async fn pages_follow_each_other_in_key_order() {
        let storage = Arc::new(ForgetfulStorage::new(-1));
        let mut keys: Vec<[u8; ID_LEN]> = (0..45u8)
            .map(|tag| {
                let mut key = [0x55; ID_LEN];
                key[0] = tag.wrapping_mul(97);
                key
            })
            .collect();
        for key in &keys {
            storage.set(key.to_vec(), key.to_vec());
        }
        keys.sort_unstable();
        let protocol =
            test_protocol_with_storage(Arc::new(TestHandler::new(true, true)), false, storage)
                .await;

        let mut listed = vec![];
        let mut after = None;
        let mut pages = vec![];
        loop {
            let answer = protocol
                .rpc_list_keys([0x80; ID_LEN], ("127.0.0.1".into(), 9100), after)
                .await;
            let Some(RpcMessage::KeyList { entries, more }) = answer else {
                panic!("no page: {answer:?}");
            };
            pages.push(entries.len());
            after = entries.last().map(|entry| entry.key);
            listed.extend(entries.iter().map(|entry| entry.key));
            if !more {
                break;
            }
        }
        assert_eq!(
            pages,
            vec![PAGE_ENTRIES, PAGE_ENTRIES, 45 - 2 * PAGE_ENTRIES]
        );
        assert_eq!(listed, keys);
    }

    /// A start refused while a page is built leaves the flag to its
    /// builder: a third request is refused too, until the first page is
    /// done.
    #[test]
    fn a_refused_start_leaves_the_page_being_built_marked() {
        let flag = AtomicBool::new(false);
        let first = Building::start(&flag);
        assert!(first.is_some());
        assert!(Building::start(&flag).is_none());
        assert!(Building::start(&flag).is_none());
        drop(first);
        assert!(Building::start(&flag).is_some());
    }

    #[tokio::test]
    async fn a_request_while_a_page_is_built_gets_no_answer() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let ask = || protocol.rpc_list_keys([0x80; ID_LEN], ("127.0.0.1".into(), 9100), None);
        let building = Building::start(&protocol.building_page).unwrap();
        assert!(ask().await.is_none());
        drop(building);
        assert!(matches!(ask().await, Some(RpcMessage::KeyList { .. })));
    }

    fn at(id_last: u8, top: u8, ip: &str) -> Node {
        let mut id = [0; ID_LEN];
        id[0] = top;
        id[ID_LEN - 1] = id_last;
        Node::new(id, Some(ip.to_string()), Some(9000))
    }

    /// Of a, b next to this node and c, d far from it and from each other,
    /// three spread nodes are a, c, d where the three closest are a, b, d.
    #[test]
    fn the_closest_comes_first_then_the_farthest_from_those_chosen() {
        let own = Node::from_id([0; ID_LEN]);
        let a = at(1, 0, "10.0.0.1");
        let b = at(2, 0, "10.0.0.2");
        let c = at(0, 0x80, "10.0.0.3");
        let d = at(0, 0x40, "10.0.0.4");
        let answered = [d.clone(), c.clone(), b, a.clone()];
        let ids = |nodes: Vec<Node>| nodes.iter().map(|node| node.id).collect::<Vec<_>>();
        assert_eq!(ids(spread(&own, &answered, 20, 3)), ids(vec![a, c, d]));
    }

    #[test]
    fn one_address_gets_one_place() {
        let own = Node::from_id([0; ID_LEN]);
        let a = at(1, 0, "10.0.0.1");
        let same_address = at(0, 0x80, "10.0.0.1");
        let c = at(0, 0x40, "10.0.0.3");
        let chosen = spread(&own, &[a.clone(), same_address, c.clone()], 20, 3);
        assert_eq!(
            chosen.iter().map(|node| node.id).collect::<Vec<_>>(),
            vec![a.id, c.id]
        );
    }

    /// Fewer nodes answered than it would ask: all of them, but neither
    /// itself, a node without an address, nor one beyond the `k` closest.
    #[test]
    fn fewer_nodes_than_asked_are_all_asked_among_the_k_closest() {
        let own = Node::new([0; ID_LEN], Some("10.0.0.9".into()), Some(9000));
        let a = at(1, 0, "10.0.0.1");
        let b = at(2, 0, "10.0.0.2");
        let beyond_k = at(0, 0x80, "10.0.0.3");
        let no_address = Node::from_id([7; ID_LEN]);
        let answered = [own.clone(), beyond_k, no_address, b.clone(), a.clone()];
        let mut chosen: Vec<_> = spread(&own, &answered, 2, 10)
            .iter()
            .map(|node| node.id)
            .collect();
        chosen.sort_unstable();
        assert_eq!(chosen, vec![a.id, b.id]);
    }

    /// A node with `k` that knows `known` contacts: one per distance from
    /// it, the closest last, each at its own address and in its own bucket.
    async fn knowing(k: usize, known: usize) -> (AuthKademliaProtocol, Vec<Node>) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        let protocol = AuthKademliaProtocol::new(
            contact_at([0; ID_LEN], port),
            socket,
            Arc::new(ForgetfulStorage::new(-1)),
            crate::protocol::AuthKademliaConfig { ksize: k, alpha: 3 },
            Arc::new(CountingDidHandler::new()),
            None,
        )
        .expect("valid protocol configuration");
        let contacts: Vec<Node> = (0..known)
            .map(|bit| {
                let mut id = [0; ID_LEN];
                id[bit / 8] = 0x80 >> (bit % 8);
                let ip = format!("10.0.{}.{}", bit / 200, bit % 200 + 1);
                Node::new(id, Some(ip), Some(9000))
            })
            .collect();
        for contact in &contacts {
            protocol.router.write().await.add_contact(contact.clone());
        }
        (protocol, contacts)
    }

    fn sorted_ids(nodes: &[Node]) -> Vec<[u8; ID_LEN]> {
        let mut ids: Vec<_> = nodes.iter().map(|node| node.id).collect();
        ids.sort_unstable();
        ids
    }

    /// With `k` = 3 the lookup returns the 3 closest; the node asks the 10
    /// closest it knows.
    #[tokio::test]
    async fn with_a_small_k_the_ten_closest_it_knows_are_asked() {
        let (protocol, contacts) = knowing(3, 12).await;
        let answered = &contacts[9..];
        let asked = protocol.to_ask(answered).await;
        assert_eq!(sorted_ids(&asked), sorted_ids(&contacts[2..]));
    }

    /// With `k` = 20 the node asks 10, all among the 20 closest.
    #[tokio::test]
    async fn with_k_20_ten_of_the_twenty_closest_are_asked() {
        let (protocol, contacts) = knowing(20, 25).await;
        let asked = protocol.to_ask(&contacts[5..]).await;
        assert_eq!(asked.len(), 10);
        let closest = sorted_ids(&contacts[5..]);
        assert!(asked.iter().all(|node| closest.contains(&node.id)));
    }

    #[test]
    fn keys_listed_by_more_neighbours_come_first_the_highest_position_first() {
        let (k1, k2, k3) = ([1; ID_LEN], [2; ID_LEN], [3; ID_LEN]);
        let lists = vec![
            vec![entry(k1, 0, b"1"), entry(k2, 5, b"5"), entry(k3, 0, b"3")],
            vec![entry(k2, 6, b"6"), entry(k3, 0, b"3")],
            vec![entry(k2, 5, b"5")],
        ];
        let wanted = merge(&lists);
        let order: Vec<_> = wanted.iter().map(|w| (w.key, w.listers)).collect();
        assert_eq!(order, vec![(k2, 3), (k3, 2), (k1, 1)]);
        let claims: Vec<_> = wanted[0]
            .claims
            .iter()
            .map(|claim| (claim.seq, claim.listers.clone()))
            .collect();
        assert_eq!(claims, vec![(6, vec![1]), (5, vec![0, 2])]);
    }

    #[test]
    fn a_page_follows_only_in_strictly_increasing_order_after_the_cursor() {
        let page = |keys: &[u8]| -> Vec<KeyEntry> {
            keys.iter()
                .map(|&key| entry([key; ID_LEN], 0, b""))
                .collect()
        };
        assert!(follows(None, &page(&[1, 2, 3])));
        assert!(follows(Some([0; ID_LEN]), &page(&[1, 2])));
        assert!(!follows(Some([2; ID_LEN]), &page(&[2, 3])));
        assert!(!follows(None, &page(&[1, 3, 2])));
        assert!(!follows(None, &page(&[1, 1])));
        assert!(follows(Some([9; ID_LEN]), &page(&[])));
    }

    #[tokio::test]
    async fn an_empty_node_takes_the_records_its_neighbours_list() {
        let (one, two) = (TreeOwner::new(1), TreeOwner::new(2));
        let (one_0, two_0) = (one.record(0, None), two.record(0, None));
        let a = node(
            [0x20; ID_LEN],
            &[(one.key, one_0.clone()), (two.key, two_0.clone())],
        )
        .await;
        let b = node([0x30; ID_LEN], &[(one.key, one_0.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [a.source_node.clone(), b.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 2);
        assert_eq!(empty.storage.get(&one.key), Some(one_0));
        assert_eq!(empty.storage.get(&two.key), Some(two_0));
    }

    #[tokio::test]
    async fn a_disk_only_record_survives_a_conflicting_startup_list() {
        use crate::durable::test_dir::TestDir;
        use crate::storage::{DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL};

        let owner = TreeOwner::new(1);
        let first = owner.large_record(5, b"4");
        let other = owner.record(5, Some(b"4"));
        let dir = TestDir::new();
        let open = |limit| ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, limit).unwrap();
        open(DEFAULT_MAX_STORAGE_BYTES).set(owner.key.to_vec(), first);
        let storage = open(owner.key.len() + other.len());
        assert_eq!(storage.marker(&owner.key), Some(5));
        let replica = node_with_storage([1; ID_LEN], &[], storage).await;
        let (socket, peer) = raw_peer([2; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        scripted_neighbour(
            socket,
            vec![entry(owner.key, 5, &other)],
            HashMap::from([(owner.key, other.clone())]),
            fetches.clone(),
        );
        assert_eq!(replica.pull_once(&[peer]).await, End::Complete);
        assert_eq!(replica.storage.record_writes(), 0);
        assert_eq!(fetches.load(Ordering::Relaxed), 0);
        // Even a fetch already in flight must recheck the record at installation.
        assert_eq!(replica.write_pulled(&owner.key, other).await, Taken::Kept);
        assert_eq!(
            replica.storage.record_or_marker(&owner.key),
            (None, Some(5))
        );
    }

    /// A record held on disk beyond the budget is listed from memory, its
    /// position and SHA-256, and its own bytes, listed by a neighbour, are
    /// not fetched again: the replica holds them.
    #[tokio::test]
    async fn a_record_held_on_disk_is_listed_and_not_fetched_again() {
        use crate::durable::test_dir::TestDir;
        use crate::storage::{DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL};

        let owner = TreeOwner::new(1);
        let first = owner.large_record(5, b"4");
        let dir = TestDir::new();
        let open = |limit| ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, limit).unwrap();
        open(DEFAULT_MAX_STORAGE_BYTES).set(owner.key.to_vec(), first.clone());
        let replica = node_with_storage([1; ID_LEN], &[], open(owner.key.len() + 100)).await;
        assert_eq!(replica.storage.marker(&owner.key), Some(5));
        let answer = replica
            .rpc_list_keys([0x80; ID_LEN], ("127.0.0.1".into(), 9100), None)
            .await;
        let Some(RpcMessage::KeyList { entries, more }) = answer else {
            panic!("no page: {answer:?}");
        };
        assert_eq!(entries, vec![entry(owner.key, 5, &first)]);
        assert!(!more);

        let (socket, peer) = raw_peer([2; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        scripted_neighbour(
            socket,
            vec![entry(owner.key, 5, &first)],
            HashMap::from([(owner.key, first.clone())]),
            fetches.clone(),
        );
        assert_eq!(replica.pull_once(&[peer]).await, End::Complete);
        assert_eq!(fetches.load(Ordering::Relaxed), 0);
        assert_eq!(replica.storage.record_writes(), 0);
    }

    /// A replica whose 5 expired remembers the SHA-256 of 5 with its
    /// position. It does not list 5, which it no longer holds, and takes 5
    /// back from a neighbour that lists it; another record at 5, listed by
    /// a neighbour, is not fetched, and one already fetched is not written.
    #[tokio::test]
    async fn an_expired_record_is_taken_back_and_another_at_its_position_is_not() {
        use crate::storage::DEFAULT_MAX_STORAGE_BYTES;
        use std::sync::atomic::AtomicU64;

        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let other = owner.record(5, Some(b"other"));
        for listed in [&v5, &other] {
            let time = Arc::new(AtomicU64::new(0));
            let now = Arc::clone(&time);
            let storage = ForgetfulStorage::in_memory(
                100,
                DEFAULT_MAX_STORAGE_BYTES,
                Arc::new(move || now.load(Ordering::Relaxed)),
            );
            storage.set(owner.key.to_vec(), v5.clone());
            time.store(100_000, Ordering::Relaxed);
            let replica = node_with_storage([1; ID_LEN], &[], storage).await;
            assert_eq!(replica.storage.marker(&owner.key), Some(5));
            let answer = replica
                .rpc_list_keys([0x80; ID_LEN], ("127.0.0.1".into(), 9100), None)
                .await;
            let Some(RpcMessage::KeyList { entries, .. }) = answer else {
                panic!("no page: {answer:?}");
            };
            assert!(entries.is_empty());

            let (socket, peer) = raw_peer([2; ID_LEN]).await;
            let fetches = Arc::new(AtomicUsize::new(0));
            scripted_neighbour(
                socket,
                vec![entry(owner.key, 5, listed)],
                HashMap::from([(owner.key, listed.clone())]),
                fetches.clone(),
            );
            if listed == &v5 {
                assert_eq!(synchronize(&replica, &[peer]).await, 1);
                assert!(fetches.load(Ordering::Relaxed) > 0);
                assert_eq!(replica.storage.get(&owner.key), Some(v5.clone()));
            } else {
                assert_eq!(synchronize(&replica, &[peer]).await, 0);
                assert_eq!(fetches.load(Ordering::Relaxed), 0);
                assert_eq!(
                    replica.write_pulled(&owner.key, other.clone()).await,
                    Taken::Kept
                );
                assert_eq!(
                    replica.storage.record_or_marker(&owner.key),
                    (None, Some(5))
                );
            }
        }
    }

    #[tokio::test]
    async fn the_highest_position_listed_is_written() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let a = node([0x20; ID_LEN], &[(owner.key, v5)]).await;
        let b = node([0x30; ID_LEN], &[(owner.key, v6.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [a.source_node.clone(), b.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 1);
        assert_eq!(empty.storage.get(&owner.key), Some(v6));
    }

    #[tokio::test]
    async fn a_restarted_node_takes_the_rotation_it_missed() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let a = node([0x20; ID_LEN], &[(owner.key, v6.clone())]).await;
        let behind = node([0x10; ID_LEN], &[(owner.key, v5)]).await;

        assert_eq!(
            synchronize(&behind, std::slice::from_ref(&a.source_node)).await,
            1
        );
        assert_eq!(behind.storage.get(&owner.key), Some(v6));
    }

    /// One neighbour lists 7 and does not show it, another shows 6: 6 is
    /// written.
    #[tokio::test]
    async fn a_position_listed_and_not_shown_refuses_nothing() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        scripted_neighbour(
            socket,
            vec![entry(owner.key, 7, b"never shown")],
            HashMap::new(),
            Arc::clone(&fetches),
        );
        let honest = node([0x20; ID_LEN], &[(owner.key, v6.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [liar, honest.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 1);
        assert_eq!(empty.storage.get(&owner.key), Some(v6));
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }

    /// A neighbour lists ten keys and says it holds none: after two such
    /// answers it is asked for no more, and the record another lists is
    /// written. A fetch already in flight may still end.
    #[tokio::test]
    async fn a_neighbour_that_twice_does_not_hold_what_it_listed_is_asked_no_more() {
        let owner = TreeOwner::new(1);
        let v0 = owner.record(0, None);
        let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        let made_up = (1..=10u8)
            .map(|tag| entry([tag; ID_LEN], 0, b"made up"))
            .collect();
        scripted_neighbour(socket, made_up, HashMap::new(), Arc::clone(&fetches));
        let honest = node([0x20; ID_LEN], &[(owner.key, v0.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [liar, honest.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 1);
        assert_eq!(empty.storage.get(&owner.key), Some(v0));
        let fetched = fetches.load(Ordering::Relaxed);
        assert!(
            (BROKEN_LISTS_LIMIT..BROKEN_LISTS_LIMIT + FETCHES_PER_NEIGHBOUR).contains(&fetched),
            "{fetched} fetches"
        );
    }

    /// A neighbour that lists six positions 0 and shows the positions 1 is
    /// still asked for each key it listed: it may have taken them after its
    /// list. Nothing is written, since nothing shown was listed.
    #[tokio::test]
    async fn a_neighbour_showing_a_position_above_the_one_listed_is_still_asked() {
        let owners: Vec<TreeOwner> = (1..=6).map(TreeOwner::new).collect();
        let (socket, neighbour) = raw_peer([0x40; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        let (listed, shown) = owners
            .iter()
            .map(|owner| {
                let v0 = owner.record(0, None);
                let v1 = owner.record(1, Some(&v0));
                (entry(owner.key, 0, &v0), (owner.key, v1))
            })
            .unzip();
        scripted_neighbour(socket, listed, shown, Arc::clone(&fetches));
        let empty = node([0x10; ID_LEN], &[]).await;

        assert_eq!(synchronize(&empty, &[neighbour]).await, 0);
        assert_eq!(fetches.load(Ordering::Relaxed), owners.len());
        assert!(empty.storage.is_empty());
    }

    /// The owner rotates between the lists and the fetches. Two neighbours
    /// list four keys at position 1; the first has since taken position 2
    /// of each and shows it, the second shows position 1. Each key is
    /// written at position 1, from the second, and the first, whose
    /// rotations are no lies, is still asked for a fifth key only it
    /// listed: counted against it, two of them would have left that key
    /// out.
    #[tokio::test]
    async fn a_neighbour_that_rotated_after_its_list_is_still_asked_for_other_keys() {
        let rotated: Vec<TreeOwner> = (1..=4).map(TreeOwner::new).collect();
        let only = TreeOwner::new(5);
        let only_v0 = only.record(0, None);
        let (socket_x, x) = raw_peer([0x40; ID_LEN]).await;
        let (socket_y, y) = raw_peer([0x50; ID_LEN]).await;
        let (mut listed_x, mut shown_x) = (vec![entry(only.key, 0, &only_v0)], HashMap::new());
        let (mut listed_y, mut shown_y) = (vec![], HashMap::new());
        let mut written = vec![(only.key, only_v0.clone())];
        shown_x.insert(only.key, only_v0);
        for owner in &rotated {
            let v0 = owner.record(0, None);
            let v1 = owner.record(1, Some(&v0));
            let v2 = owner.record(2, Some(&v1));
            listed_x.push(entry(owner.key, 1, &v1));
            listed_y.push(entry(owner.key, 1, &v1));
            shown_x.insert(owner.key, v2);
            shown_y.insert(owner.key, v1.clone());
            written.push((owner.key, v1));
        }
        scripted_neighbour(socket_x, listed_x, shown_x, Arc::new(AtomicUsize::new(0)));
        scripted_neighbour(socket_y, listed_y, shown_y, Arc::new(AtomicUsize::new(0)));
        let empty = node([0x10; ID_LEN], &[]).await;

        assert_eq!(synchronize(&empty, &[x, y]).await, written.len());
        for (key, record) in &written {
            assert_eq!(empty.storage.get(key).as_ref(), Some(record));
        }
    }

    /// A neighbour lists six keys it holds at position 9 under made-up
    /// hashes and shows their positions 0: no honest neighbour shows a
    /// lower position than it listed, and after two it is asked for no
    /// more. The record another lists is written. A fetch already in flight
    /// may still end.
    #[tokio::test]
    async fn a_neighbour_that_twice_shows_a_lower_position_than_listed_is_asked_no_more() {
        let owners: Vec<TreeOwner> = (1..=6).map(TreeOwner::new).collect();
        let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        let (listed, shown) = owners
            .iter()
            .map(|owner| {
                (
                    entry(owner.key, 9, b"made up"),
                    (owner.key, owner.record(0, None)),
                )
            })
            .unzip();
        scripted_neighbour(socket, listed, shown, Arc::clone(&fetches));
        let other = TreeOwner::new(7);
        let v0 = other.record(0, None);
        let honest = node([0x20; ID_LEN], &[(other.key, v0.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [liar, honest.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 1);
        assert_eq!(empty.storage.get(&other.key), Some(v0));
        let fetched = fetches.load(Ordering::Relaxed);
        assert!(
            (BROKEN_LISTS_LIMIT..BROKEN_LISTS_LIMIT + FETCHES_PER_NEIGHBOUR).contains(&fetched),
            "{fetched} fetches"
        );
    }

    /// A record whose key is not the tree's at its position, or whose
    /// signature does not verify, listed under its own hash and shown:
    /// nothing is written.
    #[tokio::test]
    async fn a_forged_record_listed_and_shown_is_not_written() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let wrong_key = owner.record_from(
            &body(PLACEHOLDER, owner.keys[5].public_key(), 6, Some(&v5)),
            6,
        );
        let unsigned = {
            let mut record = owner.record(6, Some(&v5));
            record[20] ^= 1;
            record
        };
        for forged in [wrong_key, unsigned] {
            let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
            scripted_neighbour(
                socket,
                vec![entry(owner.key, 6, &forged)],
                HashMap::from([(owner.key, forged)]),
                Arc::new(AtomicUsize::new(0)),
            );
            let empty = node([0x10; ID_LEN], &[]).await;
            assert_eq!(synchronize(&empty, &[liar]).await, 0);
            assert_eq!(empty.storage.get(&owner.key), None);
        }
    }

    /// The position held, under its own hash or another one, and a lower
    /// position: nothing is fetched.
    #[tokio::test]
    async fn a_node_fetches_nothing_it_would_not_take() {
        let owners = [TreeOwner::new(1), TreeOwner::new(2), TreeOwner::new(3)];
        let held: Vec<_> = owners
            .iter()
            .map(|owner| (owner.key, owner.record(5, Some(b"4"))))
            .collect();
        let (socket, neighbour) = raw_peer([0x40; ID_LEN]).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        scripted_neighbour(
            socket,
            vec![
                entry(owners[0].key, 5, &held[0].1),
                entry(owners[1].key, 5, b"another record at 5"),
                entry(owners[2].key, 4, b"a record at 4"),
            ],
            HashMap::new(),
            Arc::clone(&fetches),
        );
        let restarted = node([0x10; ID_LEN], &held).await;

        assert_eq!(restarted.pull_once(&[neighbour]).await, End::Complete);
        assert_eq!(fetches.load(Ordering::Relaxed), 0);
        for (key, record) in &held {
            assert_eq!(restarted.storage.get(key).as_ref(), Some(record));
        }
    }

    /// The budget holds one record: the synchronization stops at the first
    /// one refused, and nothing held is evicted.
    #[tokio::test]
    async fn the_storage_budget_stops_the_synchronization() {
        let owners = [TreeOwner::new(1), TreeOwner::new(2), TreeOwner::new(3)];
        let records: Vec<_> = owners
            .iter()
            .map(|owner| (owner.key, owner.record(0, None)))
            .collect();
        let a = node([0x20; ID_LEN], &records[1..]).await;
        let budget = ID_LEN + records[0].1.len() + 64;
        let full = node_with_storage(
            [0x10; ID_LEN],
            &records[..1],
            ForgetfulStorage::with_max_storage_bytes(-1, budget),
        )
        .await;

        assert_eq!(
            full.pull_once(std::slice::from_ref(&a.source_node)).await,
            End::Full
        );
        assert_eq!(full.storage.get(&records[0].0), Some(records[0].1.clone()));
        assert_eq!(full.storage.get(&records[1].0), None);
        assert_eq!(full.storage.get(&records[2].0), None);
    }

    #[tokio::test]
    async fn nothing_is_written_when_no_neighbour_answers() {
        let (_silent, contact) = raw_peer([0x40; ID_LEN]).await;
        let empty = node([0x10; ID_LEN], &[]).await;
        assert_eq!(empty.pull_once(&[contact]).await, End::Partial);
        assert!(empty.storage.is_empty());
    }

    /// 20 records come in two pages.
    #[tokio::test]
    async fn a_list_longer_than_one_page_is_taken_whole() {
        let records: Vec<_> = (1..=20u8)
            .map(|tag| {
                let owner = TreeOwner::new(tag);
                (owner.key, owner.record(0, None))
            })
            .collect();
        let a = node([0x20; ID_LEN], &records).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        assert_eq!(
            synchronize(&empty, std::slice::from_ref(&a.source_node)).await,
            20
        );
        for (key, record) in &records {
            assert_eq!(empty.storage.get(key).as_ref(), Some(record));
        }
    }

    /// A neighbour that answers every `ListKeys`, `delay` after it arrives,
    /// with a page of `page_len` made-up keys after the cursor, saying more
    /// follow, counting the pages it sent. It answers nothing else.
    fn endless_neighbour(
        socket: UdpSocket,
        page_len: usize,
        delay: Duration,
        pages: Arc<AtomicUsize>,
    ) {
        tokio::spawn(async move {
            while let Some((frame, from)) = try_read_message(&socket, Duration::from_secs(10)).await
            {
                let RpcMessage::ListKeys { after, .. } = frame.message else {
                    continue;
                };
                tokio::time::sleep(delay).await;
                let first = after.map_or(1, |key| {
                    u64::from_be_bytes(key[ID_LEN - 8..].try_into().unwrap()) + 1
                });
                let entries = (first..first + page_len as u64)
                    .map(|n| {
                        let mut key = [0; ID_LEN];
                        key[ID_LEN - 8..].copy_from_slice(&n.to_be_bytes());
                        entry(key, 0, b"made up")
                    })
                    .collect();
                pages.fetch_add(1, Ordering::Relaxed);
                let answer = RpcMessage::KeyList {
                    entries,
                    more: true,
                };
                send_raw(&socket, from, frame.msg_id, false, answer).await;
            }
        });
    }

    /// A neighbour that always says more keys follow is asked `MAX_PAGES`
    /// pages, and no more: what it lists stays bounded however fast it
    /// answers.
    #[tokio::test]
    async fn a_neighbour_is_asked_at_most_max_pages() {
        let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
        let pages = Arc::new(AtomicUsize::new(0));
        endless_neighbour(socket, PAGE_ENTRIES, Duration::ZERO, Arc::clone(&pages));
        let node = node([0x10; ID_LEN], &[]).await;

        let (listed, complete) = node
            .list_of(&liar, tokio::time::Instant::now() + Duration::from_secs(60))
            .await;
        assert!(!complete);
        assert_eq!(listed.len(), MAX_PAGES * PAGE_ENTRIES);
        assert_eq!(pages.load(Ordering::Relaxed), MAX_PAGES);
    }

    /// A neighbour that lists `records`, sorted by key, one per page: the
    /// first page at once, each later one `delay` after it is asked for,
    /// and answers a `FindValue` with the record of its key. Each request is
    /// answered in a task of its own, so that the copies a request is sent
    /// in do not hold back the next page.
    fn slow_lister(socket: UdpSocket, records: Vec<([u8; ID_LEN], Vec<u8>)>, delay: Duration) {
        let socket = Arc::new(socket);
        tokio::spawn(async move {
            while let Some((frame, from)) = try_read_message(&socket, Duration::from_secs(10)).await
            {
                let (answer, wait) = match frame.message {
                    RpcMessage::ListKeys { after, .. } => {
                        let next = records
                            .iter()
                            .position(|(key, _)| after.is_none_or(|after| *key > after));
                        let entries = next
                            .map(|i| vec![entry(records[i].0, 0, &records[i].1)])
                            .unwrap_or_default();
                        let more = next.is_some_and(|i| i + 1 < records.len());
                        let wait = if after.is_some() {
                            delay
                        } else {
                            Duration::ZERO
                        };
                        (RpcMessage::KeyList { entries, more }, wait)
                    }
                    RpcMessage::FindValue { key, .. } => {
                        let answer = match records.iter().find(|(held, _)| *held == key) {
                            Some((_, record)) => RpcMessage::FindValueHit {
                                value: record.clone(),
                            },
                            None => RpcMessage::FindValueNodes { nodes: vec![] },
                        };
                        (answer, Duration::ZERO)
                    }
                    _ => continue,
                };
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    send_raw(&socket, from, frame.msg_id, false, answer).await;
                });
            }
        });
    }

    /// A neighbour lists one record per page, the first at once and each
    /// later one 2 s after it is asked for: by `LIST_DEADLINE` it has sent
    /// three pages and is still listing. The pages it sent are kept and
    /// their records taken, not dropped with the list cut short; the page
    /// it sends after the deadline is not waited for.
    #[tokio::test]
    async fn the_pages_received_before_the_lists_deadline_are_kept() {
        let mut records: Vec<_> = (1..=4u8)
            .map(|tag| {
                let owner = TreeOwner::new(tag);
                (owner.key, owner.record(0, None))
            })
            .collect();
        records.sort_by_key(|(key, _)| *key);
        let (socket, lister) = raw_peer([0x40; ID_LEN]).await;
        slow_lister(socket, records.clone(), Duration::from_secs(2));
        let empty = node([0x10; ID_LEN], &[]).await;

        let wait = LIST_DEADLINE + Duration::from_secs(3);
        let taken = tokio::time::timeout(wait, synchronize(&empty, &[lister])).await;
        assert_eq!(taken, Ok(3));
        for (key, record) in &records[..3] {
            assert_eq!(empty.storage.get(key).as_ref(), Some(record));
        }
        assert_eq!(empty.storage.get(&records[3].0), None);
    }

    /// A neighbour that takes 400 ms for each page would send its
    /// `MAX_PAGES` pages in about 26 s, and one that answers just before
    /// `RPC_TIMEOUT` in about 160 s, past the synchronization's deadline:
    /// the lists are waited for `LIST_DEADLINE` at most, and the record the
    /// other neighbours listed is taken right after.
    #[tokio::test]
    async fn a_neighbour_slow_to_list_holds_the_records_back_no_longer_than_the_lists_deadline() {
        let owner = TreeOwner::new(1);
        let v0 = owner.record(0, None);
        let (socket, slow) = raw_peer([0x40; ID_LEN]).await;
        let pages = Arc::new(AtomicUsize::new(0));
        endless_neighbour(socket, PAGE_ENTRIES, Duration::from_millis(400), pages);
        let a = node([0x20; ID_LEN], &[(owner.key, v0.clone())]).await;
        let b = node([0x30; ID_LEN], &[(owner.key, v0.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [slow, a.source_node.clone(), b.source_node.clone()];
        let wait = LIST_DEADLINE + Duration::from_secs(2);
        // The slow neighbour's made-up keys come after the key two listed,
        // and their fetches go unanswered until it is asked for no more: the
        // synchronization goes on past the record, so it is read once the
        // wait is over.
        let _ = tokio::time::timeout(wait, synchronize(&empty, &neighbours)).await;
        assert_eq!(empty.storage.get(&owner.key), Some(v0));
    }

    /// A neighbour lists `MAX_PAGES` pages of made-up keys and never answers
    /// a fetch: each would cost `RPC_TIMEOUT`, two at a time, about 25
    /// minutes for its 1,216 keys. After two it is asked for no more, and
    /// the synchronization ends with the record the others listed.
    #[tokio::test]
    async fn a_neighbour_that_twice_does_not_answer_a_fetch_is_asked_no_more() {
        let owner = TreeOwner::new(1);
        let v0 = owner.record(0, None);
        let (socket, silent) = raw_peer([0x40; ID_LEN]).await;
        endless_neighbour(
            socket,
            PAGE_ENTRIES,
            Duration::ZERO,
            Arc::new(AtomicUsize::new(0)),
        );
        let a = node([0x20; ID_LEN], &[(owner.key, v0.clone())]).await;
        let b = node([0x30; ID_LEN], &[(owner.key, v0.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [silent, a.source_node.clone(), b.source_node.clone()];
        let wait = 2 * RPC_TIMEOUT + Duration::from_secs(1);
        let taken = tokio::time::timeout(wait, synchronize(&empty, &neighbours)).await;
        assert_eq!(taken, Ok(1));
        assert_eq!(empty.storage.get(&owner.key), Some(v0));
    }

    /// A page longer than one datagram holds, sent in fragments, ends the
    /// list with nothing taken from it.
    #[tokio::test]
    async fn a_page_longer_than_a_datagram_ends_the_list() {
        let (socket, liar) = raw_peer([0x40; ID_LEN]).await;
        let pages = Arc::new(AtomicUsize::new(0));
        endless_neighbour(socket, PAGE_ENTRIES + 1, Duration::ZERO, Arc::clone(&pages));
        let node = node([0x10; ID_LEN], &[]).await;

        let (listed, complete) = node
            .list_of(&liar, tokio::time::Instant::now() + Duration::from_secs(60))
            .await;
        assert!(!complete);
        assert!(listed.is_empty());
        assert_eq!(pages.load(Ordering::Relaxed), 1);
    }

    /// A node that lies in `ListKeys` lists the key it holds at a position
    /// far ahead under another hash, then made-up keys up to a full page, in
    /// order, saying more follow; the next page holds made-up keys only.
    #[cfg(feature = "testbed")]
    #[tokio::test]
    async fn a_lying_node_lists_its_keys_far_ahead_and_made_up_keys_after_them() {
        use crate::auth_handler::did::MAX_INTEGER;
        let key = [0x55; ID_LEN];
        let storage = Arc::new(ForgetfulStorage::new(-1));
        storage.set(key.to_vec(), b"record".to_vec());
        let protocol =
            test_protocol_with_storage(Arc::new(TestHandler::new(true, true)), false, storage)
                .await;
        protocol.set_lying(super::super::Lie::MadeUpKeys);
        let page =
            |after| protocol.rpc_list_keys([0x80; ID_LEN], ("127.0.0.1".into(), 9100), after);

        let Some(RpcMessage::KeyList { entries, more }) = page(None).await else {
            panic!("no page");
        };
        assert!(more);
        assert_eq!(entries.len(), PAGE_ENTRIES);
        assert!(follows(None, &entries));
        assert_eq!(entries[0].key, key);
        assert_ne!(entries[0].hash, record_hash(b"record"));
        assert!(entries.iter().all(|entry| entry.seq == MAX_INTEGER));

        let last = entries.last().map(|entry| entry.key);
        let Some(RpcMessage::KeyList { entries, more }) = page(last).await else {
            panic!("no page");
        };
        assert!(more);
        assert_eq!(entries.len(), PAGE_ENTRIES);
        assert!(follows(last, &entries));
        assert!(entries.iter().all(|entry| entry.key != key));
    }

    /// Past a neighbour that lists its key far ahead and made-up keys page
    /// after page, a node that starts takes the record an honest neighbour
    /// lists, and stores nothing made up.
    #[cfg(feature = "testbed")]
    #[tokio::test]
    async fn a_node_takes_its_records_past_a_neighbour_lying_in_list_keys() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let liar = node([0x40; ID_LEN], &[(owner.key, v5.clone())]).await;
        liar.set_lying(super::super::Lie::MadeUpKeys);
        let honest = node([0x20; ID_LEN], &[(owner.key, v5.clone())]).await;
        let empty = node([0x10; ID_LEN], &[]).await;

        let neighbours = [liar.source_node.clone(), honest.source_node.clone()];
        assert_eq!(synchronize(&empty, &neighbours).await, 1);
        assert_eq!(empty.storage.get(&owner.key), Some(v5));
        assert_eq!(empty.storage.live_keys().len(), 1);
    }

    /// A node of the testbed told to skip its synchronization asks nobody:
    /// a neighbour holding its record sends it nothing.
    #[cfg(feature = "testbed")]
    #[tokio::test]
    async fn a_node_told_to_skip_its_synchronization_takes_nothing() {
        let owner = TreeOwner::new(1);
        let a = node([0x20; ID_LEN], &[(owner.key, owner.record(0, None))]).await;
        let empty = node([0x10; ID_LEN], &[]).await;
        empty.skip_synchronization();

        empty
            .start_synchronization(std::slice::from_ref(&a.source_node))
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(empty.storage.is_empty());
    }

    /// The Status List is taken when none is held, and only then: first
    /// writer wins.
    #[tokio::test]
    async fn the_status_list_is_taken_only_when_none_is_held() {
        let key = digest(STATUS_LIST_KEY);
        let handler = Arc::new(TestHandler::new(true, true));
        let a = test_protocol_with_storage(handler.clone(), false, {
            let storage = Arc::new(ForgetfulStorage::new(-1));
            storage.set(key.to_vec(), b"the list".to_vec());
            storage
        })
        .await;
        serve(&a);
        let contact = contact_at([1; ID_LEN], a.socket.local_addr().unwrap().port());

        let empty = {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let port = socket.local_addr().unwrap().port();
            Arc::new(
                AuthKademliaProtocol::new(
                    contact_at([0x10; ID_LEN], port),
                    socket,
                    Arc::new(ForgetfulStorage::new(-1)),
                    crate::protocol::AuthKademliaConfig::default(),
                    handler.clone(),
                    None,
                )
                .expect("valid protocol configuration"),
            )
        };
        serve(&empty);
        assert_eq!(synchronize(&empty, std::slice::from_ref(&contact)).await, 1);
        assert_eq!(empty.storage.get(&key), Some(b"the list".to_vec()));

        empty.storage.set(key.to_vec(), b"an earlier list".to_vec());
        assert_eq!(synchronize(&empty, &[contact]).await, 0);
        assert_eq!(empty.storage.get(&key), Some(b"an earlier list".to_vec()));
    }
}
