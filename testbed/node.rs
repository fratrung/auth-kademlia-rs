//! Testbed node: one DHT node per container, driven through a control socket
//! that listens only inside the container. See `testbed/README.md`.
//!
//! `testbed_node`             run the node, configured from the environment
//! `testbed_node ctl <cmd>`   send one command to the node of this container
//! `testbed_node ctl --stream` send a command per stdin line over one connection
//!
//! Environment:
//! NODE_NAME   name shown in the logs (default `node`)
//! NODE_IP     this node's address, removed from SEEDS
//! NODE_PORT   UDP port of the DHT (default 4000)
//! DHT_K       Kademlia k (default 20)
//! DHT_ALPHA   Kademlia alpha (default 3)
//! BACKGROUND_BOOTSTRAP  1 to serve control requests during the join
//! MAX_CONCURRENT_GETS  application read concurrency (default 4)
//! SEEDS       comma-separated `ip:port` list of bootstrap nodes
//! CTL_PORT    TCP port of the control socket, on 127.0.0.1 (default 7000)
//! SIG_CACHE   1 enables the signature cache (default 0)
//! RUST_LOG    log filter (default `warn,testbed_node=info`)
//!
//! Commands: `info`, `new`, `publish`, `update`, `republish`, `discard`,
//! `forget`, `get <did>`, `watch <did> <ms>`, `push <did>`, `lie on|v0|list|off`,
//! `stats`, `counters`, `lookups`, `sync <did>`, `storage [did]`, `routing`.
//! A DID may be given as its suffix, without `did:iiot:`.
//! Each answers with one JSON line. Times named `*_unix_ms` are wall-clock
//! milliseconds: containers share the host clock, so they compare across
//! nodes.
//!
//! The node id is derived from NODE_NAME, so a node that restarts keeps its
//! id, as after a crash, and comes back with empty storage.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use auth_kademlia_rs::auth_handler::did::{key_of_did, DID_PREFIX};
use auth_kademlia_rs::auth_handler::owner::OwnerTree;
use auth_kademlia_rs::auth_handler::tree::Genesis;
use auth_kademlia_rs::auth_handler::DIDSignatureVerifierHandler;
use auth_kademlia_rs::network::{
    AuthKademliaConfig, Server, ServerConfig, SetOutcome, DEFAULT_MAX_CONCURRENT_GETS,
    DEFAULT_SIGNATURE_CACHE_CAPACITY,
};
use auth_kademlia_rs::protocol::Lie;
use auth_kademlia_rs::storage::{
    ForgetfulStorage, IStorage, DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL,
};
use auth_kademlia_rs::utils::{digest, ID_LEN};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};

mod did;
use did::{describe, new_did, position, signing_key_of};

const STATS_EVERY: Duration = Duration::from_secs(30);
const SYNC_SCHEMA: u8 = 2;
const WATCH_PAUSE: Duration = Duration::from_millis(5);

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

struct Identity {
    did: String,
    owner: OwnerTree,
    genesis: Genesis,
    /// Every position published, from 0 to the current one.
    chain: Vec<Vec<u8>>,
    /// The next position, signed and not confirmed yet. It is kept so that a
    /// retry sends exactly the same bytes: the same position signed again is
    /// another record, which the replicas that took the first refuse.
    pending: Option<Vec<u8>>,
}

impl Identity {
    fn current(&self) -> &[u8] {
        self.chain.last().map_or(&[], Vec::as_slice)
    }

    fn seq(&self) -> usize {
        self.chain.len().saturating_sub(1)
    }
}

// ---------------------------------------------------------------------------
// Node and commands
// ---------------------------------------------------------------------------

struct Node {
    name: String,
    address: String,
    server: RwLock<Server>,
    identity: Mutex<Option<Identity>>,
}

fn unix_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_micros() as f64 / 1000.0)
        .unwrap_or(0.0)
}

fn elapsed_ms(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

async fn handle(node: &Node, line: &str) -> Value {
    let mut words = line.split_whitespace();
    match words.next().unwrap_or("") {
        "info" => info(node).await,
        "new" => new_identity(node).await,
        "publish" => publish(node).await,
        "update" => update(node).await,
        "republish" => republish(node).await,
        "discard" => discard(node).await,
        "forget" => forget(node).await,
        "get" => match words.next() {
            Some(target) => get(node, target).await,
            None => json!({ "error": "usage: get <did>" }),
        },
        "watch" => match (words.next(), words.next().and_then(|ms| ms.parse().ok())) {
            (Some(target), Some(ms)) => watch(node, target, ms).await,
            _ => json!({ "error": "usage: watch <did> <ms>" }),
        },
        "push" => match words.next() {
            Some(target) => push(node, target).await,
            None => json!({ "error": "usage: push <did>" }),
        },
        "lie" => match words.next() {
            Some("on") => lie(node, Lie::LaterVersion).await,
            Some("v0") => lie(node, Lie::OtherVersionZero).await,
            Some("list") => lie(node, Lie::MadeUpKeys).await,
            Some("off") => lie(node, Lie::Honest).await,
            _ => json!({ "error": "usage: lie on|v0|list|off" }),
        },
        "stats" => stats(node).await,
        "counters" => counters(node).await,
        "lookups" => lookups(node).await,
        "sync" => match words
            .next()
            .and_then(|target| key_of_did(&did_of_target(target)))
        {
            Some(key) => sync_status(node, key).await,
            None => json!({ "error": "usage: sync <did>" }),
        },
        "storage" => storage(node, words.next()).await,
        "routing" => routing(node).await,
        other => json!({
            "error": format!("unknown command '{other}'"),
            "commands": ["info", "new", "publish", "update", "republish", "discard", "forget",
                         "get <did>", "watch <did> <ms>", "push <did>", "lie on|v0|list|off", "stats",
                         "counters", "lookups", "sync <did>",
                         "storage [did]", "routing"],
        }),
    }
}

async fn info(node: &Node) -> Value {
    let identity = node.identity.lock().await;
    let server = node.server.read().await;
    json!({
        "name": node.name,
        "address": node.address,
        "node_id": hex::encode(server.node.id),
        "did": identity.as_ref().map(|id| id.did.clone()),
        "seq": identity.as_ref().map(Identity::seq),
        "signing_key": identity.as_ref().map(|id| signing_key_of(id.current())),
        "pending_rotation_to": identity
            .as_ref()
            .and_then(|id| id.pending.as_deref().map(signing_key_of)),
    })
}

/// A new DID: a fresh tree of rotation keys, and position 0.
fn fresh_identity() -> Identity {
    let (owner, genesis, did, record) = new_did();
    Identity {
        did,
        owner,
        genesis,
        chain: vec![record],
        pending: None,
    }
}

/// Create a new DID without publishing it, dropping the previous one, so that
/// other nodes can start watching for it before the publication.
async fn new_identity(node: &Node) -> Value {
    let id = fresh_identity();
    let did = id.did.clone();
    log::info!("new DID {did}, not published yet");
    *node.identity.lock().await = Some(id);
    json!({ "did": did })
}

/// Publish position 0 of this node's DID Document, creating the DID on first
/// use. Publishing again sends the same record, so it is a retry; later
/// positions go through `update`.
async fn publish(node: &Node) -> Value {
    let mut identity = node.identity.lock().await;
    let created = identity.is_none();
    let id = identity.get_or_insert_with(fresh_identity);
    let position_zero = id.chain[0].clone();
    let server = node.server.read().await;
    let started_unix_ms = unix_ms();
    let started = Instant::now();
    let outcome = server.set_detailed(&id.did, position_zero.clone()).await;
    let ms = elapsed_ms(started);
    let (status, report) = match &outcome {
        SetOutcome::Complete(report) => ("complete".to_string(), report),
        SetOutcome::Degraded(report) => ("degraded".to_string(), report),
        SetOutcome::Rejected { reason, report } => (format!("rejected: {reason:?}"), report),
    };
    log::info!(
        "publish {} key {}: {} - stored {}, already present {}, unavailable {}, \
         conflicts {}, stale {}, unproven {}, full {} ({} ms)",
        id.did,
        signing_key_of(&position_zero),
        status,
        report.stored_replicas,
        report.already_present,
        report.unavailable_nodes,
        report.conflict_rejections,
        report.stale_rejections,
        report.unproven_refusals,
        report.capacity_rejections,
        ms
    );
    json!({
        "did": id.did,
        "created": created,
        "outcome": status,
        "expected_replicas": report.expected_replicas,
        "stored": report.stored_replicas,
        "already_present": report.already_present,
        "unavailable": report.unavailable_nodes,
        "conflicts": report.conflict_rejections,
        "stale": report.stale_rejections,
        "unproven_refusals": report.unproven_refusals,
        "capacity_rejections": report.capacity_rejections,
        "invalid": report.invalid_rejections,
        "ms": ms,
        "started_unix_ms": started_unix_ms,
        "record": describe(&position_zero),
        "current_seq": id.seq(),
        "pending_rotation": id.pending.is_some(),
    })
}

/// The outcome of a publication, as the control socket reports it.
fn outcome_name(outcome: &SetOutcome) -> String {
    match outcome {
        SetOutcome::Complete(_) => "complete".to_string(),
        SetOutcome::Degraded(_) => "degraded".to_string(),
        SetOutcome::Rejected { reason, .. } => format!("rejected: {reason:?}"),
    }
}

/// Rotate the key: publish the next position, signed by its own key. A
/// rotation that no replica took is retried as it is, until a replica takes
/// it or it is discarded.
async fn update(node: &Node) -> Value {
    let mut identity = node.identity.lock().await;
    let Some(id) = identity.as_mut() else {
        return json!({ "error": "this node has no DID yet: run publish first" });
    };
    let retry = id.pending.is_some();
    let seq = id.chain.len() as u64;
    let record = id
        .pending
        .get_or_insert_with(|| {
            position(
                &id.owner,
                &id.genesis,
                seq,
                id.chain.last().map_or(&[][..], Vec::as_slice),
            )
        })
        .clone();
    let from = signing_key_of(id.current());
    let to = signing_key_of(&record);

    let server = node.server.read().await;
    let started = Instant::now();
    let outcome = server.set_detailed(&id.did, record).await;
    let ms = elapsed_ms(started);
    if matches!(outcome, SetOutcome::Complete(_) | SetOutcome::Degraded(_)) {
        if let Some(record) = id.pending.take() {
            id.chain.push(record);
        }
    }
    let outcome = outcome_name(&outcome);
    log::info!(
        "update {} to position {} key {} -> {}{}: {} ({} ms)",
        id.did,
        seq,
        from,
        to,
        if retry { " (retry)" } else { "" },
        outcome,
        ms
    );
    json!({
        "did": id.did,
        "seq": seq,
        "from_key": from,
        "to_key": to,
        "retry": retry,
        "outcome": outcome,
        "ms": ms,
        "pending_rotation": id.pending.is_some(),
        "hint": if id.pending.is_some() {
            "run update again to retry the same rotation, or discard to drop it"
        } else {
            ""
        },
    })
}

/// Send the current position again, the saved bytes, as the owner does at
/// least once every 24 hours so that copies lost to churn come back. Nothing
/// new is signed.
async fn republish(node: &Node) -> Value {
    let identity = node.identity.lock().await;
    let Some(id) = identity.as_ref() else {
        return json!({ "error": "this node has no DID yet: run publish first" });
    };
    let server = node.server.read().await;
    let started = Instant::now();
    let outcome = outcome_name(&server.set_detailed(&id.did, id.current().to_vec()).await);
    let ms = elapsed_ms(started);
    log::info!(
        "republish {} position {}: {} ({} ms)",
        id.did,
        id.seq(),
        outcome,
        ms
    );
    json!({
        "did": id.did,
        "seq": id.seq(),
        "outcome": outcome,
        "ms": ms,
    })
}

/// Send the record this node holds for a DID to the `k` nodes closest to it,
/// as the daily republication does with every record older than a day,
/// but at once, so that a measurement need not wait for the timer. Each
/// replica decides by its own rules; the answers say what it did, and
/// `repaired` whether this node took a higher record a replica showed when
/// refusing it as stale.
async fn push(node: &Node, target: &str) -> Value {
    let did = did_of_target(target);
    let Some(key) = key_of_did(&did) else {
        return json!({ "error": format!("{did} is not a DID") });
    };
    let server = node.server.read().await;
    let Some(record) = server.storage.get(&key) else {
        return json!({ "did": did, "held": false });
    };
    let Some(protocol) = server.protocol.clone() else {
        return json!({ "error": "the node is not listening" });
    };
    let started = Instant::now();
    let answers = protocol.republish(key, record.clone()).await;
    let repaired = server.storage.get(&key).is_some_and(|held| held != record);
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for answer in &answers {
        let name = match answer {
            Some(status) => format!("{status:?}"),
            None => "no answer".to_string(),
        };
        *tally.entry(name).or_default() += 1;
    }
    let ms = elapsed_ms(started);
    log::info!(
        "push {did} to {} replicas: {tally:?} ({ms} ms)",
        answers.len()
    );
    json!({ "did": did, "held": true, "sent": answers.len(), "answers": tally, "repaired": repaired, "ms": ms })
}

/// Testbed only: make this node answer every `FindHash` with a made-up
/// position far ahead (`on`) or position 0 under a made-up hash (`v0`);
/// or answer `ListKeys` with the keys it holds far ahead under made-up
/// hashes and made-up keys page after page (`list`); or answer honestly
/// again (`off`). A node that restarts answers honestly again.
async fn lie(node: &Node, lie: Lie) -> Value {
    let listening = node.server.read().await.set_lying(lie);
    log::info!("Lying: {lie:?}");
    json!({ "lying": lie != Lie::Honest, "lie": format!("{lie:?}"), "listening": listening })
}

/// Drop the pending rotation. The next `update` signs the same position
/// again: a replica that took the dropped record sees two records at one
/// position and keeps the first.
async fn discard(node: &Node) -> Value {
    let mut identity = node.identity.lock().await;
    let dropped = identity
        .as_mut()
        .and_then(|id| id.pending.take())
        .map(|record| signing_key_of(&record));
    if let Some(key) = &dropped {
        log::info!("discarded the pending rotation to key {key}");
    }
    json!({ "discarded_rotation_to": dropped })
}

/// Drop this node's DID, so that the next `publish` creates a new one. The
/// records already in the network are not touched.
async fn forget(node: &Node) -> Value {
    let dropped = node.identity.lock().await.take().map(|id| id.did);
    if let Some(did) = &dropped {
        log::info!("forgot {did}: the next publish creates a new DID");
    }
    json!({ "forgotten": dropped })
}

/// The DID of a target given as a DID or as its suffix.
fn did_of_target(target: &str) -> String {
    if target.starts_with(DID_PREFIX) {
        target.to_string()
    } else {
        format!("{DID_PREFIX}{target}")
    }
}

/// Whether this node holds a record for `did`.
fn holds(server: &Server, did: &str) -> bool {
    key_of_did(did).is_some_and(|key| server.storage.get(&key).is_some())
}

async fn get(node: &Node, target: &str) -> Value {
    let did = did_of_target(target);
    let server = node.server.read().await;
    let local_copy = holds(&server, &did);
    let started = Instant::now();
    let found = server.get(&did).await;
    let ms = elapsed_ms(started);
    log::info!(
        "get {}: {} ({} ms, {})",
        did,
        match &found {
            Some(record) => format!("found key {}", signing_key_of(record)),
            None => "not found".to_string(),
        },
        ms,
        if local_copy {
            "local copy"
        } else {
            "remote lookup"
        }
    );
    json!({
        "did": did,
        "found": found.is_some(),
        "local_copy": local_copy,
        "ms": ms,
        "record": found.map(|record| describe(&record)),
    })
}

/// Read a DID again and again, until it is found or `ms` milliseconds have
/// passed: to measure when a publication becomes readable from this node.
async fn watch(node: &Node, target: &str, ms: u64) -> Value {
    let did = did_of_target(target);
    let server = node.server.read().await;
    let deadline = Instant::now() + Duration::from_millis(ms);
    let watch_started_unix_ms = unix_ms();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let local_copy = holds(&server, &did);
        let attempt_started = Instant::now();
        if let Some(record) = server.get(&did).await {
            return json!({
                "did": did,
                "found": true,
                "found_unix_ms": unix_ms(),
                "watch_started_unix_ms": watch_started_unix_ms,
                "attempts": attempts,
                "last_get_ms": elapsed_ms(attempt_started),
                "local_copy": local_copy,
                "record": describe(&record),
            });
        }
        if Instant::now() >= deadline {
            return json!({
                "did": did,
                "found": false,
                "watch_started_unix_ms": watch_started_unix_ms,
                "attempts": attempts,
            });
        }
        // A pause between attempts, so that watching does not flood the
        // network with lookups in LAN, where an attempt takes about 1 ms.
        tokio::time::sleep(WATCH_PAUSE).await;
    }
}

async fn stats(node: &Node) -> Value {
    let server = node.server.read().await;
    let stats = server.stats().await;
    json!({
        "bootstrap_pending": server.bootstrap_pending(),
        "name": node.name,
        "node_id": hex::encode(stats.node_id),
        "contacts": stats.routing_nodes,
        "live_contacts": stats.live_routing_nodes,
        "records": stats.storage_records,
        "storage_bytes": stats.storage_bytes,
    })
}

/// What the node has sent since it started (`src/counters.rs`).
async fn counters(node: &Node) -> Value {
    let counters = node.server.read().await.counters();
    json!({ "name": node.name, "counters": counters })
}

/// The lookups the node ended and the most requests it had waiting at one
/// time, since the last `lookups`, which this one starts again
/// (`src/counters.rs`).
async fn lookups(node: &Node) -> Value {
    let lookups = node.server.read().await.take_lookups().await;
    json!({ "name": node.name, "lookups": lookups })
}

/// Read the pass state first. A finished snapshot must include any record
/// the final pass installed. This command never performs a network GET.
async fn sync_status(node: &Node, key: [u8; ID_LEN]) -> Value {
    let server = node.server.read().await;
    let trace = server.protocol.as_ref().map(|p| p.synchronization_trace());
    let held = server.storage.get(&key);
    let origin = server
        .protocol
        .as_ref()
        .zip(held.as_deref())
        .map(|(p, record)| p.record_origin(record));
    json!({
        "sync_schema": SYNC_SCHEMA,
        "sync": trace,
        "origin": origin,
        "signing_key": held.as_deref().map(signing_key_of),
        "records_held": server.storage.live_count(),
    })
}

async fn storage(node: &Node, target: Option<&str>) -> Value {
    let server = node.server.read().await;
    let entries = if let Some(target) = target {
        let Some(key) = key_of_did(&did_of_target(target)) else {
            return json!({ "error": "invalid DID" });
        };
        server
            .storage
            .get(&key)
            .map(|value| (key.to_vec(), value))
            .into_iter()
            .collect()
    } else {
        server.storage.iter_all()
    };
    let records: Vec<Value> = entries
        .into_iter()
        .map(|(key, value)| json!({ "key": hex::encode(&key[..key.len().min(6)]), "record": describe(&value) }))
        .collect();
    json!({ "name": node.name, "records": records })
}

async fn routing(node: &Node) -> Value {
    let server = node.server.read().await;
    let closest: Vec<String> = server
        .bootstrappable_neighbors()
        .await
        .into_iter()
        .map(|(ip, port)| format!("{ip}:{port}"))
        .collect();
    json!({ "name": node.name, "closest_contacts": closest })
}

// ---------------------------------------------------------------------------
// Control socket
// ---------------------------------------------------------------------------

async fn answer(node: Arc<Node>, stream: TcpStream) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        let reply = handle(&node, line.trim()).await;
        write.write_all(format!("{reply}\n").as_bytes()).await?;
    }
    Ok(())
}

async fn serve_control(node: Arc<Node>, port: u16) {
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) => {
            log::error!("control socket on port {port}: {error}");
            return;
        }
    };
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let node = Arc::clone(&node);
                tokio::spawn(async move {
                    if let Err(error) = answer(node, stream).await {
                        log::warn!("control connection: {error}");
                    }
                });
            }
            Err(error) => log::warn!("control socket: {error}"),
        }
    }
}

async fn ctl(port: u16, commands: impl Iterator<Item = io::Result<String>>) -> io::Result<()> {
    let mut stream = BufReader::new(TcpStream::connect(("127.0.0.1", port)).await?);
    let mut stdout = io::stdout().lock();
    for command in commands {
        stream
            .write_all(format!("{}\n", command?).as_bytes())
            .await?;
        let mut reply = String::new();
        stream.read_line(&mut reply).await?;
        if !reply.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control reply ended early",
            ));
        }
        stdout.write_all(reply.as_bytes())?;
        stdout.flush()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

fn parse_seeds(list: &str, own: &(String, u16)) -> Vec<(String, u16)> {
    list.split(',')
        .filter_map(|entry| {
            let (ip, port) = entry.trim().rsplit_once(':')?;
            Some((ip.to_string(), port.parse().ok()?))
        })
        .filter(|seed| seed != own)
        .collect()
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn log_stats_regularly(node: Arc<Node>) {
    loop {
        tokio::time::sleep(STATS_EVERY).await;
        let stats = node.server.read().await.stats().await;
        log::info!(
            "contacts {} live of {}, records {}",
            stats.live_routing_nodes,
            stats.routing_nodes,
            stats.storage_records
        );
    }
}

async fn run(ctl_port: u16) {
    let name = std::env::var("NODE_NAME").unwrap_or_else(|_| "node".to_string());
    let ip = std::env::var("NODE_IP").unwrap_or_default();
    let port = env_or("NODE_PORT", 4000u16);
    let k = env_or("DHT_K", auth_kademlia_rs::protocol::DEFAULT_KSIZE);
    let alpha = env_or("DHT_ALPHA", auth_kademlia_rs::protocol::DEFAULT_ALPHA);
    let seeds = parse_seeds(
        &std::env::var("SEEDS").unwrap_or_default(),
        &(ip.clone(), port),
    );

    let handler = Arc::new(DIDSignatureVerifierHandler::new(PathBuf::from(
        "issuer.bin",
    )));
    let id = digest(&format!("testbed:{name}"));
    // With DATA_DIR the node keeps its records in files, which survive a
    // crash and a restart of its container.
    let storage = match std::env::var("DATA_DIR").ok().filter(|dir| !dir.is_empty()) {
        Some(dir) => {
            match ForgetfulStorage::persistent(&dir, DEFAULT_TTL, DEFAULT_MAX_STORAGE_BYTES) {
                Ok(storage) => Some(Arc::new(storage)),
                Err(error) => {
                    log::error!("cannot use DATA_DIR {dir}: {error}");
                    std::process::exit(1);
                }
            }
        }
        None => None,
    };
    let mut server = Server::try_from(ServerConfig {
        protocol: AuthKademliaConfig { ksize: k, alpha },
        node_id: Some(id),
        storage,
        signature_cache_capacity: (env_or("SIG_CACHE", 0u8) == 1)
            .then_some(DEFAULT_SIGNATURE_CACHE_CAPACITY),
        max_concurrent_gets: env_or("MAX_CONCURRENT_GETS", DEFAULT_MAX_CONCURRENT_GETS),
        ..ServerConfig::new(handler)
    })
    .unwrap_or_else(|error| {
        log::error!("{error}");
        std::process::exit(1);
    });
    if let Err(error) = server.listen(port, "0.0.0.0").await {
        log::error!("cannot listen on UDP port {port}: {error}");
        std::process::exit(1);
    }
    log::info!(
        "{name} listening on {ip}:{port}, k={k}, alpha={alpha}, id {}, {} seeds",
        hex::encode(&server.node.id[..4]),
        seeds.len()
    );
    // With SYNC=0 the node does not ask its neighbours for its records when
    // it starts, as before that existed: a replica restarted empty stays
    // empty, for the check of an empty replica to be measured on it.
    if env_or("SYNC", 1u8) == 0 {
        server.skip_synchronization();
        log::info!("synchronization at start off");
    }
    if env_or("BACKGROUND_BOOTSTRAP", 0u8) == 1 {
        if let Err(error) = server.bootstrap_background(seeds) {
            log::error!("cannot start bootstrap: {error}");
            std::process::exit(1);
        }
    } else {
        let discovered = server.bootstrap(seeds).await;
        if discovered.is_empty() {
            log::info!("no seed answered yet: the node keeps retrying them");
        } else {
            log::info!("bootstrap done: {} contacts found", discovered.len());
        }
    }

    let node = Arc::new(Node {
        name,
        address: format!("{ip}:{port}"),
        server: RwLock::new(server),
        identity: Mutex::new(None),
    });
    let control = tokio::spawn(serve_control(Arc::clone(&node), ctl_port));
    let reporter = tokio::spawn(log_stats_regularly(Arc::clone(&node)));

    shutdown_signal().await;
    control.abort();
    reporter.abort();
    log::info!("stopping: notifying neighbours");
    node.server.write().await.stop().await;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("sync-schema") {
        println!("{SYNC_SCHEMA}");
        return;
    }
    let ctl_port = env_or("CTL_PORT", 7000u16);

    if args.first().map(String::as_str) == Some("ctl") {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let result = if args.get(1).map(String::as_str) == Some("--stream") {
            runtime.block_on(ctl(ctl_port, io::stdin().lock().lines()))
        } else {
            runtime.block_on(ctl(ctl_port, std::iter::once(Ok(args[1..].join(" ")))))
        };
        if let Err(error) = result {
            eprintln!("ctl: {error}");
            std::process::exit(1);
        }
        return;
    }

    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("warn,testbed_node=info"),
    )
    .init();
    // Cap the blocking pool, used for ML-DSA verification, to the cores.
    let parallelism = std::thread::available_parallelism()
        .map(|cores| cores.get())
        .unwrap_or(4);
    tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(parallelism)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(run(ctl_port));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sync_reports_the_local_record_and_the_finished_pass_together() {
        let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
        let mut seed = Server::try_from(ServerConfig {
            protocol: AuthKademliaConfig { ksize: 3, alpha: 3 },
            ..ServerConfig::new(handler.clone())
        })
        .expect("valid server configuration");
        seed.listen(0, "127.0.0.1").await.expect("seed");
        let port = seed
            .protocol
            .as_ref()
            .expect("listening")
            .socket
            .local_addr()
            .expect("address")
            .port();
        let (_, _, did, record) = new_did();
        let signing_key = signing_key_of(&record);
        assert_eq!(seed.set(&did, record).await, Some(true));

        let mut server = Server::try_from(ServerConfig {
            protocol: AuthKademliaConfig { ksize: 3, alpha: 3 },
            ..ServerConfig::new(handler)
        })
        .expect("valid server configuration");
        server.listen(0, "127.0.0.1").await.expect("replica");
        let replica = Node {
            name: "replica".into(),
            address: "127.0.0.1".into(),
            server: RwLock::new(server),
            identity: Mutex::new(None),
        };
        let command = format!("sync {did}");
        let before = handle(&replica, &command).await;
        assert_eq!(before["sync"]["finished"], false);
        assert!(before["signing_key"].is_null());
        replica
            .server
            .read()
            .await
            .bootstrap(vec![("127.0.0.1".into(), port)])
            .await;
        let sample = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let sample = handle(&replica, &command).await;
                if sample["sync"]["finished"] == true {
                    break sample;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("synchronization");
        assert_eq!(sample["signing_key"], signing_key);
        assert_eq!(sample["sync_schema"], 2);
        assert_eq!(sample["origin"]["peer"], hex::encode(seed.node.id));
        assert_eq!(sample["records_held"], 1);
        let pass = &sample["sync"]["passes"][0];
        assert_eq!(pass["neighbours"][0], hex::encode(seed.node.id));
        assert_eq!(pass["result"]["end"], "complete");
        replica.server.write().await.stop().await;
        seed.stop().await;
    }
}
