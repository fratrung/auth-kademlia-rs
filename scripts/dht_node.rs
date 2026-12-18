/// DHT node binary — used as the entry point for every Docker container.
///
/// Environment variables
/// ─────────────────────
/// NODE_PORT       UDP port to listen on (default: 5678)
/// NODE_ID         stable routing id, 32 bytes as 64 hex digits. Assign
///                 once per node. Omit for a temporary random id.
/// IS_SEED         if set, skip bootstrap and act as permanent seed
/// BOOTSTRAP_ADDR  <ip>:<port> of the seed to bootstrap from
/// ROLE            "publisher" (default) | "retriever"
///                   publisher  → generate its keys, publish position 0 of a new
///                                DID, write the DID to /shared/did when that
///                                directory exists, then keep running
///                   retriever  → read the DID from /shared/did (or RETRIEVE_KEY),
///                                fetch its record from the DHT and print it
/// RETRIEVE_KEY    DID to look up instead of the one in /shared/did (optional)
/// MAX_STORAGE_BYTES  per-node key/value budget (default: 536870912 = 512 MiB)
/// DATA_DIR        directory where the node keeps the records it holds across
///                 restarts. Requires synchronized Linux time. Without it
///                 records are kept in memory.
/// RUST_LOG        log filter, e.g. "info", "debug", "auth_kademlia_rs=trace"
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use auth_kademlia_rs::auth_handler::did::PLACEHOLDER;
use auth_kademlia_rs::auth_handler::owner::OwnerTree;
use auth_kademlia_rs::auth_handler::DIDSignatureVerifierHandler;
use auth_kademlia_rs::network::{Server, ServerConfig, DEFAULT_SIGNATURE_CACHE_CAPACITY};
use auth_kademlia_rs::storage::{ForgetfulStorage, DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL};
use auth_kademlia_rs::utils::ID_LEN;

use auth_kademlia_rs::crypto::mldsa;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

/// Where the publisher writes the DID it published, and the retriever reads
/// it: a volume the two containers share.
const DID_FILE: &str = "/shared/did";

/// How long the retriever waits for the DID file.
const DID_FILE_WAIT: Duration = Duration::from_secs(120);

fn base64url_encode(pk: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(pk)
}

/// The draft of position 0 of a new DID: its own DID written as the
/// placeholder, no `id`.
fn position_zero_draft(signing_pk: &[u8]) -> Value {
    let did = PLACEHOLDER;
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [
            {
                "id": format!("{}#k0", did),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-65",
                                  "pub": base64url_encode(signing_pk) }
            }
        ],
        "authentication": [ format!("{}#k0", did) ],
        "service": [{
            "id":              format!("{}#device", did),
            "type":            "DeviceAgent",
            "serviceEndpoint": "http://example.com/device"
        }],
        "seq": 0,
    })
}

/// Write `did` to the DID file through a temporary file and a rename, so the
/// retriever never reads half of it. Without the shared directory (a
/// publisher with no volume, or a run outside Docker) it writes nothing.
fn write_did_file(did: &str) {
    let path = Path::new(DID_FILE);
    let Some(dir) = path.parent().filter(|dir| dir.is_dir()) else {
        log::info!("Publisher: no {} volume, DID not written", DID_FILE);
        return;
    };
    let partial = dir.join("did.partial");
    match std::fs::write(&partial, did).and_then(|()| std::fs::rename(&partial, path)) {
        Ok(()) => log::info!("Publisher: DID written to {}", DID_FILE),
        Err(error) => log::error!("Publisher: cannot write {}: {}", DID_FILE, error),
    }
}

/// The DID to look up: `RETRIEVE_KEY`, or the DID file once the publisher
/// has written it.
async fn did_to_retrieve() -> Option<String> {
    if let Ok(did) = std::env::var("RETRIEVE_KEY") {
        return Some(did);
    }
    log::info!("Retriever: waiting for the publisher's DID in {}", DID_FILE);
    let deadline = Instant::now() + DID_FILE_WAIT;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(DID_FILE) {
            return Some(text.trim().to_string());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    log::error!(
        "Retriever: no DID in {} after {} s",
        DID_FILE,
        DID_FILE_WAIT.as_secs()
    );
    None
}

/// Decode a signed record and return the pretty-printed DID Document JSON.
fn decode_record(record: &[u8]) -> Option<String> {
    // layout: [12 B alg] | [ML-DSA-65 signature] | [DID Document JSON]
    let sig_len = mldsa::signature_len();
    if record.len() < 12 + sig_len {
        return None;
    }
    let alg_raw = &record[..12];
    let alg = std::str::from_utf8(alg_raw)
        .unwrap_or("?")
        .trim_end_matches('\0');
    let json_bytes = &record[12 + sig_len..];
    let doc: Value = serde_json::from_slice(json_bytes).ok()?;
    log::debug!("Record algorithm field: {:?}", alg);
    serde_json::to_string_pretty(&doc).ok()
}

fn configured_id(value: Option<std::ffi::OsString>) -> std::io::Result<Option<[u8; ID_LEN]>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let mut id = [0; ID_LEN];
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "NODE_ID must contain exactly {} hexadecimal digits",
                ID_LEN * 2
            ),
        )
    };
    hex::decode_to_slice(value.to_str().ok_or_else(invalid)?, &mut id).map_err(|_| invalid())?;
    Ok(Some(id))
}

async fn start_server(port: u16, max_storage_bytes: usize) -> std::io::Result<Server> {
    let node_id = configured_id(std::env::var_os("NODE_ID"))?;
    if node_id.is_none() {
        log::warn!("NODE_ID unset: using a temporary routing id for this process");
    }
    let issuer_path = PathBuf::from("issuer.bin");
    if !issuer_path.exists() {
        log::warn!(
            "issuer.bin not found — STATUS_LIST_KEY verification will fail. \
             Normal DID record operations are unaffected."
        );
    }
    let handler = Arc::new(DIDSignatureVerifierHandler::new(issuer_path));
    let storage =
        match std::env::var("DATA_DIR") {
            Ok(dir) => ForgetfulStorage::persistent(&dir, DEFAULT_TTL, max_storage_bytes).map_err(
                |error| std::io::Error::new(error.kind(), format!("DATA_DIR {dir}: {error}")),
            )?,
            Err(_) => ForgetfulStorage::with_max_storage_bytes(DEFAULT_TTL, max_storage_bytes),
        };
    let mut config = ServerConfig {
        node_id,
        storage: Some(Arc::new(storage)),
        signature_cache_capacity: Some(DEFAULT_SIGNATURE_CACHE_CAPACITY),
        ..ServerConfig::new(handler)
    };
    if let Ok(value) = std::env::var("MAX_CONCURRENT_GETS") {
        let limit = value.parse().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid MAX_CONCURRENT_GETS",
            )
        })?;
        config.max_concurrent_gets = limit;
    }
    let mut server = Server::try_from(config)?;
    server.listen(port, "0.0.0.0").await?;
    log::info!(
        "Node listening on 0.0.0.0:{port}, id {}",
        hex::encode(server.node.id)
    );
    Ok(server)
}

/// Bootstrap with retries. Returns true when at least one peer is discovered.
async fn bootstrap_with_retries(server: &Server, ip: &str, port: u16) -> bool {
    let max_retries = 8;
    for attempt in 1..=max_retries {
        log::info!(
            "Bootstrap attempt {}/{} → {}:{}",
            attempt,
            max_retries,
            ip,
            port
        );
        let discovered = server.bootstrap(vec![(ip.to_string(), port)]).await;
        if !discovered.is_empty() {
            log::info!(
                "Bootstrap successful — discovered {} peer(s)",
                discovered.len()
            );
            return true;
        }
        log::warn!(
            "Bootstrap attempt {} returned no peers, retrying in 3 s…",
            attempt
        );
        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
    }
    log::error!("Bootstrap failed after {} attempts", max_retries);
    false
}

async fn run_publisher(server: &Server) {
    // A tree of 64 rotation keys; this demo publishes position 0 only.
    let owner = OwnerTree::generate().expect("a rotation-key tree");
    log::debug!("Publisher: rotation-key tree generated");

    let draft = position_zero_draft(owner.public_key(0).expect("position 0"));
    let genesis = owner.genesis(&draft).expect("a draft body");
    let did = genesis.did();
    let dht_key = did.clone();
    log::info!("Publisher: DID  = {}", did);

    let record = owner.record(&genesis, &draft, 0).expect("position 0");

    log::info!(
        "Publisher: signed record size = {} B ({} fragments over UDP)",
        record.len(),
        record.len().div_ceil(1400),
    );

    let max_attempts = 10;
    for attempt in 1..=max_attempts {
        log::info!("Publisher: set attempt {}/{}", attempt, max_attempts);
        match server.set(&dht_key, record.clone()).await {
            Some(true) => {
                log::info!(
                    "Publisher: DID Document published successfully (key={})",
                    dht_key
                );
                write_did_file(&did);

                // Immediate local round-trip to confirm.
                match server.get(&dht_key).await {
                    Some(retrieved) => {
                        log::info!("Publisher: local get OK ({} B)", retrieved.len());
                        if let Some(pretty) = decode_record(&retrieved) {
                            log::debug!("Publisher: DID Document content:\n{}", pretty);
                        }
                    }
                    None => log::warn!("Publisher: local get returned None right after publish"),
                }
                return;
            }
            Some(false) => {
                log::warn!("Publisher: set returned false on attempt {}", attempt);
            }
            None => {
                log::warn!(
                    "Publisher: set returned None on attempt {} \
                     (key may already exist or signature rejected)",
                    attempt
                );
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    }
    log::error!(
        "Publisher: all {} attempts failed — node keeps running",
        max_attempts
    );
}

async fn run_retriever(server: &Server) {
    let Some(key) = did_to_retrieve().await else {
        return;
    };
    log::info!("Retriever: will look up key={}", key);

    let max_attempts = 10;
    for attempt in 1..=max_attempts {
        log::info!(
            "Retriever: get attempt {}/{} for key={}",
            attempt,
            max_attempts,
            key
        );
        match server.get(&key).await {
            Some(record) => {
                log::info!("Retriever: record found! ({} B, key={})", record.len(), key);
                match decode_record(&record) {
                    Some(pretty) => {
                        log::info!("Retriever: DID Document:\n{}", pretty);
                    }
                    None => log::warn!("Retriever: could not decode record structure"),
                }
                return;
            }
            None => {
                log::warn!(
                    "Retriever: key={} not found on attempt {}/{}",
                    key,
                    attempt,
                    max_attempts
                );
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
    }
    log::error!(
        "Retriever: key={} not found after {} attempts",
        key,
        max_attempts
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let parallelism = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4);

    tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(parallelism)
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let port: u16 = std::env::var("NODE_PORT")
        .unwrap_or_else(|_| "5678".to_string())
        .parse()?;

    let role = std::env::var("ROLE").unwrap_or_else(|_| "publisher".to_string());
    let max_storage_bytes: usize = std::env::var("MAX_STORAGE_BYTES")
        .unwrap_or_else(|_| DEFAULT_MAX_STORAGE_BYTES.to_string())
        .parse()?;

    log::info!(
        "=== DHT node starting | port={} role={} max_storage_bytes={} ===",
        port,
        role,
        max_storage_bytes
    );

    let mut server = start_server(port, max_storage_bytes).await?;

    if std::env::var("IS_SEED").is_ok() {
        log::info!("Running as SEED node — no bootstrap required");
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    } else if let Ok(addr) = std::env::var("BOOTSTRAP_ADDR") {
        let parts: Vec<&str> = addr.splitn(2, ':').collect();
        if parts.len() != 2 {
            log::error!("BOOTSTRAP_ADDR must be <ip>:<port>, got: {}", addr);
            return Err("bad BOOTSTRAP_ADDR".into());
        }
        let bip = parts[0];
        let bport: u16 = parts[1].parse().map_err(|_| "bad port in BOOTSTRAP_ADDR")?;

        log::info!("Peer node — bootstrapping to {}:{}", bip, bport);
        // Brief wait so the seed container finishes binding.
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

        if role == "retriever" {
            server.bootstrap_background(vec![(bip.to_string(), bport)])?;
        } else if !bootstrap_with_retries(&server, bip, bport).await {
            log::warn!("Bootstrap did not discover any peers; continuing anyway");
        }
    } else {
        log::warn!("Neither IS_SEED nor BOOTSTRAP_ADDR is set — running as isolated node");
    }

    match role.as_str() {
        "retriever" => run_retriever(&server).await,
        _ => run_publisher(&server).await,
    }

    log::info!("Node active — waiting for Ctrl-C");
    tokio::signal::ctrl_c().await?;

    log::info!("Shutdown signal received — cleaning up…");
    server.stop().await;
    log::info!("Node stopped gracefully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configured_id_survives_reconstruction_without_a_routing_table() {
        let value = "00Ab".repeat(16);
        let make_server = || {
            Server::try_from(ServerConfig {
                node_id: configured_id(Some(value.clone().into())).unwrap(),
                ..ServerConfig::new(Arc::new(DIDSignatureVerifierHandler::new("unused")))
            })
            .expect("valid server configuration")
        };
        let first = make_server().node.id;
        assert_eq!(hex::encode(first), value.to_ascii_lowercase());
        assert_eq!(make_server().node.id, first);
        assert_eq!(configured_id(None).unwrap(), None);
    }

    #[test]
    fn a_bad_configured_id_never_falls_back_to_random() {
        for value in [
            String::new(),
            "a".repeat(63),
            "b".repeat(65),
            "g".repeat(64),
        ] {
            let err = configured_id(Some(value.into())).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
