#![allow(unexpected_cfgs)]
//! How many requests an honest lookup sends, and how long it takes, for the
//! version of the code it is built with: the lookups of the library
//! (`NodeSpiderCrawl`, `ValueSpiderCrawl`) on a network of `n` nodes made up
//! in memory, which answer in virtual time (a Tokio runtime whose clock
//! moves only when every task waits). `run_sim.sh` copies it into
//! `examples/` of a copy of the repository at each commit it measures, and
//! builds it with `--cfg lookup_sim_rounds` for a commit whose lookups still
//! ask in rounds, whose `SpiderProtocol` has `failing_among` in place of
//! `held_among`.
//!
//!   lookup_sim <version> <seed> <lookups> <n>...
//!
//! For each `n`, each knowledge, each (`k`, `alpha`) and each variant, it
//! runs `lookups` lookups of nodes and `lookups` lookups of a value, one at a
//! time, and prints one JSON line per kind of lookup. The network, the
//! targets, the readers and the delays come from the seed alone, so two
//! versions built from the same seed meet the same networks.
//!
//! - Knowledge: `all`, every node knows every other; `buckets`, every node
//!   keeps, for each length of the prefix it shares with another node's id,
//!   the first `k` of those nodes in a random order (Kademlia, section 2.2:
//!   a k-bucket keeps its oldest contacts). A node answers with the `k`
//!   closest to the target it knows, the requester left out, as
//!   `find_neighbors_to_advertise`.
//! - Variants: `honest`, every node answers in 10 to 190 ms; `slow`, one node
//!   in ten answers in 600 to 2 000 ms, after its request is set aside
//!   (500 ms, a node never measured) and before the request timeout
//!   (2.5 s); `gone`, those same nodes left after the routing tables were
//!   built: they stay in them, and a request to them fails at 2.5 s.
//! - A lookup of nodes starts from a live node, from the `k` closest to the
//!   target in its table, as `find_neighbors`. A lookup of a value looks
//!   for a key held by the `k` nodes closest to it, those gone included,
//!   from a live node that does not hold it.
//! - Requests are counted by the made-up network, each time a lookup asks a
//!   node. The reader's routing table holds every node it knows, none of
//!   them known to be failing; every node is one never measured, so a
//!   request is set aside after 500 ms (`set_aside_after`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(not(lookup_sim_rounds))]
use auth_kademlia_rs::counters::Lookup;
#[cfg(not(lookup_sim_rounds))]
use auth_kademlia_rs::crawling::Held;
use auth_kademlia_rs::crawling::{
    FindPayload, NodeSpiderCrawl, RawResponse, SpiderProtocol, ValueSpiderCrawl,
};
use auth_kademlia_rs::node::Node;
use auth_kademlia_rs::utils::{digest, ID_LEN};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use tokio::time::Instant;

/// When a request to a node that does not answer fails: the protocol's
/// `RPC_TIMEOUT` (`src/protocol/transport.rs`).
const REQUEST_TIMEOUT: Duration = Duration::from_millis(2500);
/// (`k`, `alpha`): those of the bound's simulation, and the second
/// configuration of the testbed.
const CONFIGS: [(usize, usize); 4] = [(3, 3), (5, 3), (20, 3), (25, 5)];
/// The largest `k`: the routing tables keep this many per bucket, and a
/// smaller `k` takes the first of them.
const KMAX: usize = 25;
const RECORD: &[u8] = b"record";

#[derive(Clone, Copy, PartialEq)]
enum Knowledge {
    All,
    Buckets,
}

#[derive(Clone, Copy, PartialEq)]
enum Variant {
    Honest,
    Slow,
    Gone,
}

/// A random generator for one use of one network: the same for every
/// version built from the same seed.
fn rng_for(seed: u64, n: usize, what: &str) -> StdRng {
    let id = digest(&format!("lookup-sim {seed} {n} {what}"));
    let mut first = [0u8; 8];
    first.copy_from_slice(&id[..8]);
    StdRng::seed_from_u64(u64::from_le_bytes(first))
}

/// The nodes of a network, their ids, and their k-buckets.
struct Net {
    nodes: Vec<Node>,
    index: HashMap<[u8; ID_LEN], u32>,
    /// For each node, its non-empty buckets: the first `KMAX` nodes met in a
    /// random order with each length of shared prefix.
    buckets: Vec<Vec<Vec<u32>>>,
}

impl Net {
    fn new(seed: u64, n: usize) -> Self {
        let nodes: Vec<Node> = (0..n)
            .map(|i| {
                let ip = format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255);
                Node::new(digest(&format!("lookup-sim {seed} node {i}")), Some(ip), Some(4000))
            })
            .collect();
        let index = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| (node.id, i as u32))
            .collect();
        let mut order: Vec<u32> = (0..n as u32).collect();
        let mut buckets = Vec::with_capacity(n);
        for (i, owner) in nodes.iter().enumerate() {
            order.shuffle(&mut rng_for(seed, n, &format!("table {i}")));
            let mut by_prefix: Vec<Vec<u32>> = vec![Vec::new(); 257];
            for &j in &order {
                if j as usize == i {
                    continue;
                }
                let prefix = owner.distance_to(&nodes[j as usize]).leading_zeros() as usize;
                if by_prefix[prefix].len() < KMAX {
                    by_prefix[prefix].push(j);
                }
            }
            buckets.push(by_prefix.into_iter().filter(|b| !b.is_empty()).collect());
        }
        Self {
            nodes,
            index,
            buckets,
        }
    }

    /// Every node, closest to `target` first.
    fn order(&self, target: &Node) -> Vec<u32> {
        let mut by_distance: Vec<_> = (0..self.nodes.len() as u32)
            .map(|i| (self.nodes[i as usize].distance_to(target), i))
            .collect();
        by_distance.sort_unstable();
        by_distance.into_iter().map(|(_, i)| i).collect()
    }

    /// The nodes `node` knows.
    fn table(&self, node: u32, knowledge: Knowledge, k: usize) -> Vec<u32> {
        match knowledge {
            Knowledge::All => (0..self.nodes.len() as u32).filter(|&j| j != node).collect(),
            Knowledge::Buckets => self.buckets[node as usize]
                .iter()
                .flat_map(|bucket| bucket.iter().take(k).copied())
                .collect(),
        }
    }

    /// The `k` nodes `node` knows closest to the target whose `order` is
    /// given, `exclude` left out.
    fn closest_known(
        &self,
        node: u32,
        order: &[u32],
        target: &Node,
        exclude: Option<u32>,
        knowledge: Knowledge,
        k: usize,
    ) -> Vec<u32> {
        match knowledge {
            Knowledge::All => order
                .iter()
                .copied()
                .filter(|&j| j != node && Some(j) != exclude)
                .take(k)
                .collect(),
            Knowledge::Buckets => {
                let mut known: Vec<_> = self
                    .table(node, knowledge, k)
                    .into_iter()
                    .filter(|&j| Some(j) != exclude)
                    .map(|j| (self.nodes[j as usize].distance_to(target), j))
                    .collect();
                known.sort_unstable();
                known.into_iter().take(k).map(|(_, j)| j).collect()
            }
        }
    }
}

/// How long each node takes to answer, `None` for a node gone.
fn delays(seed: u64, n: usize, variant: Variant) -> Vec<Option<Duration>> {
    let mut rng = rng_for(seed, n, "delays");
    let mut delays: Vec<Option<Duration>> = (0..n)
        .map(|_| Some(Duration::from_millis(rng.gen_range(10..=190))))
        .collect();
    let mut picked: Vec<usize> = (0..n).collect();
    picked.shuffle(&mut rng_for(seed, n, "picked"));
    let mut slow = rng_for(seed, n, "slow");
    for &i in &picked[..n / 10] {
        match variant {
            Variant::Honest => {}
            Variant::Slow => delays[i] = Some(Duration::from_millis(slow.gen_range(600..=2000))),
            Variant::Gone => delays[i] = None,
        }
    }
    delays
}

/// The network as one lookup sees it.
struct Mock {
    net: Arc<Net>,
    knowledge: Knowledge,
    k: usize,
    reader: u32,
    /// The nodes of the reader's routing table: lookups in rounds do not ask
    /// which triples it holds.
    #[cfg_attr(lookup_sim_rounds, allow(dead_code))]
    reader_table: HashSet<u32>,
    /// Every node, closest to the target of this lookup first.
    order: Arc<Vec<u32>>,
    target: Node,
    delays: Arc<Vec<Option<Duration>>>,
    /// Nodes that answer a FIND_VALUE with the record.
    holders: HashSet<u32>,
    /// Requests the lookup sent.
    sent: AtomicUsize,
    /// The requests the lookup reported sending (`lookup_ended`).
    reported: Mutex<Option<usize>>,
}

impl Mock {
    async fn answer(&self, peer: Node, find_value: bool) -> RawResponse {
        self.sent.fetch_add(1, Relaxed);
        let answering = self
            .net
            .index
            .get(&peer.id)
            .and_then(|&i| Some((i, self.delays[i as usize]?)));
        let Some((node, delay)) = answering else {
            tokio::time::sleep(REQUEST_TIMEOUT).await;
            return RawResponse(false, FindPayload::Empty);
        };
        tokio::time::sleep(delay).await;
        if find_value && self.holders.contains(&node) {
            return RawResponse(true, FindPayload::Value(RECORD.to_vec()));
        }
        let nodes = self
            .net
            .closest_known(node, &self.order, &self.target, Some(self.reader), self.knowledge, self.k)
            .into_iter()
            .map(|j| {
                let known = &self.net.nodes[j as usize];
                (known.id.to_vec(), known.ip.clone(), known.port)
            })
            .collect();
        RawResponse(true, FindPayload::Nodes(nodes))
    }
}

#[async_trait::async_trait]
impl SpiderProtocol for Mock {
    async fn call_find_node(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
        self.answer(peer, false).await
    }

    async fn call_find_value(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
        self.answer(peer, true).await
    }

    #[cfg(not(lookup_sim_rounds))]
    async fn held_among(&self, nodes: &[Node]) -> HashMap<Node, Held> {
        nodes
            .iter()
            .filter(|node| {
                self.net
                    .index
                    .get(&node.id)
                    .is_some_and(|j| self.reader_table.contains(j))
            })
            .map(|node| (node.clone(), Held::Live))
            .collect()
    }

    #[cfg(lookup_sim_rounds)]
    async fn failing_among(&self, _nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
        HashSet::new()
    }

    #[cfg(not(lookup_sim_rounds))]
    fn lookup_ended(&self, lookup: Lookup) {
        *self.reported.lock().unwrap_or_else(|p| p.into_inner()) = Some(lookup.asked);
    }
}

/// Count, mean, median, 95th and 99th percentile (nearest rank) and maximum.
fn ranked(values: &[f64]) -> Value {
    if values.is_empty() {
        return json!({"n": 0});
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = |p: f64| sorted[((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1];
    json!({
        "n": sorted.len(),
        "mean": sorted.iter().sum::<f64>() / sorted.len() as f64,
        "p50": rank(0.50),
        "p95": rank(0.95),
        "p99": rank(0.99),
        "max": sorted[sorted.len() - 1],
    })
}

/// What the lookups of one kind did.
#[derive(Default)]
struct Tally {
    sent: Vec<f64>,
    ms: Vec<f64>,
    cut_short: usize,
    /// Lookups of nodes: how many of the `k` closest live nodes each found.
    found_closest: Vec<f64>,
    /// Lookups of a value: how many found it.
    found: usize,
    /// Lookups whose own count of requests differs from the network's.
    miscounted: usize,
}

impl Tally {
    fn note(&mut self, mock: &Mock, started: Instant) {
        let sent = mock.sent.load(Relaxed);
        self.sent.push(sent as f64);
        self.ms.push(started.elapsed().as_secs_f64() * 1000.0);
        let reported = *mock.reported.lock().unwrap_or_else(|p| p.into_inner());
        if reported.is_some_and(|asked| asked != sent) {
            self.miscounted += 1;
        }
    }

    fn json(&self, case: &Value, kind: &str) -> Value {
        let mut histogram = BTreeMap::new();
        for &sent in &self.sent {
            *histogram.entry((sent as usize).to_string()).or_insert(0usize) += 1;
        }
        let mut line = case.clone();
        line["kind"] = json!(kind);
        line["sent"] = ranked(&self.sent);
        line["sent_histogram"] = json!(histogram);
        line["ms"] = ranked(&self.ms);
        line["cut_short"] = json!(self.cut_short);
        line["miscounted"] = json!(self.miscounted);
        if kind == "nodes" {
            line["found_closest"] = ranked(&self.found_closest);
        } else {
            line["found"] = json!(self.found);
        }
        line
    }
}

/// A live node, the same for every version: the first live one of a
/// sequence drawn for lookup `j`, `excluded` left out.
fn reader(seed: u64, n: usize, j: usize, delays: &[Option<Duration>], excluded: &HashSet<u32>) -> u32 {
    let mut rng = rng_for(seed, n, &format!("reader {j}"));
    loop {
        let r = rng.gen_range(0..n as u32);
        if delays[r as usize].is_some() && !excluded.contains(&r) {
            return r;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_case(
    net: &Arc<Net>,
    seed: u64,
    lookups: usize,
    knowledge: Knowledge,
    k: usize,
    alpha: usize,
    delays: &Arc<Vec<Option<Duration>>>,
    case: &Value,
) -> (Value, Value) {
    let n = net.nodes.len();
    let mock = |reader: u32, target: &Node, order: Arc<Vec<u32>>, holders: HashSet<u32>| {
        Arc::new(Mock {
            net: Arc::clone(net),
            knowledge,
            k,
            reader,
            reader_table: net.table(reader, knowledge, k).into_iter().collect(),
            order,
            target: target.clone(),
            delays: Arc::clone(delays),
            holders,
            sent: AtomicUsize::new(0),
            reported: Mutex::new(None),
        })
    };
    let peers = |mock: &Mock| -> Vec<Node> {
        net.closest_known(mock.reader, &mock.order, &mock.target, None, knowledge, k)
            .into_iter()
            .map(|j| net.nodes[j as usize].clone())
            .collect()
    };

    let mut nodes = Tally::default();
    for j in 0..lookups {
        let target = Node::from_id(digest(&format!("lookup-sim {seed} target {j}")));
        let order = Arc::new(net.order(&target));
        let reader = reader(seed, n, j, delays, &HashSet::new());
        let closest: HashSet<[u8; ID_LEN]> = order
            .iter()
            .filter(|&&i| i != reader && delays[i as usize].is_some())
            .take(k)
            .map(|&i| net.nodes[i as usize].id)
            .collect();
        let mock = mock(reader, &target, order, HashSet::new());
        let started = Instant::now();
        let found = NodeSpiderCrawl::new(Arc::clone(&mock), target, peers(&mock), k, alpha)
            .find_lookup_nodes()
            .await;
        nodes.note(&mock, started);
        nodes.cut_short += usize::from(found.cut_short);
        let hits = found.nodes.iter().filter(|node| closest.contains(&node.id)).count();
        nodes.found_closest.push(hits as f64);
    }

    let mut value = Tally::default();
    for j in 0..lookups {
        let key = Node::from_id(digest(&format!("lookup-sim {seed} key {j}")));
        let order = Arc::new(net.order(&key));
        let holders: HashSet<u32> = order.iter().take(k).copied().collect();
        let reader = reader(seed, n, lookups + j, delays, &holders);
        let mock = mock(reader, &key, order, holders);
        let started = Instant::now();
        let found = ValueSpiderCrawl::new(Arc::clone(&mock), key, peers(&mock), k, alpha)
            .find_first_valid(|record| async move { Some(record) })
            .await;
        value.note(&mock, started);
        value.found += usize::from(found.is_some());
    }
    (nodes.json(case, "nodes"), value.json(case, "value"))
}

async fn run(version: String, seed: u64, lookups: usize, sizes: Vec<usize>) {
    for n in sizes {
        let wall = std::time::Instant::now();
        let net = Arc::new(Net::new(seed, n));
        eprintln!("n = {n}: tables in {:.1} s", wall.elapsed().as_secs_f64());
        for variant in [Variant::Honest, Variant::Slow, Variant::Gone] {
            let delays = Arc::new(delays(seed, n, variant));
            for knowledge in [Knowledge::All, Knowledge::Buckets] {
                for (k, alpha) in CONFIGS {
                    let wall = std::time::Instant::now();
                    let case = json!({
                        "version": version,
                        "seed": seed,
                        "n": n,
                        "knowledge": match knowledge { Knowledge::All => "all", Knowledge::Buckets => "buckets" },
                        "k": k,
                        "alpha": alpha,
                        "variant": match variant { Variant::Honest => "honest", Variant::Slow => "slow", Variant::Gone => "gone" },
                        "bound": 8 * (k + alpha),
                    });
                    let (nodes, value) =
                        run_case(&net, seed, lookups, knowledge, k, alpha, &delays, &case).await;
                    eprintln!(
                        "{} {} k={k} alpha={alpha} n={n}: most sent {} (nodes), {} (value), {:.1} s",
                        case["variant"], case["knowledge"], nodes["sent"]["max"], value["sent"]["max"],
                        wall.elapsed().as_secs_f64()
                    );
                    println!("{nodes}");
                    println!("{value}");
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "lookup_sim <version> <seed> <lookups> <n>...";
    let (Some(version), Some(seed), Some(lookups)) = (args.get(1), args.get(2), args.get(3)) else {
        eprintln!("{usage}");
        std::process::exit(2);
    };
    let parse = |text: &str| text.parse::<usize>().unwrap_or_else(|_| {
        eprintln!("{usage}: {text} is not a number");
        std::process::exit(2);
    });
    let sizes: Vec<usize> = args[4..].iter().map(|n| parse(n)).collect();
    if sizes.is_empty() || sizes.iter().any(|&n| n < 30) {
        eprintln!("{usage}: give at least one n of 30 nodes or more");
        std::process::exit(2);
    }
    // Virtual time: the clock moves only when every task waits, straight to
    // the next timer.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a Tokio runtime");
    runtime.block_on(run(version.clone(), parse(seed) as u64, parse(lookups), sizes));
}
