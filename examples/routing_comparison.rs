//! Offline comparison of routing and join policies. See experiments/2026-12-15-routing.
//! Use the library's node crawl, limits and 256-bit distances on a virtual clock.
//! No sockets, signatures or records. A and B use the library's routing table.
use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::size_of;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use auth_kademlia_rs::crawling::{FindPayload, Held, NodeSpiderCrawl, RawResponse, SpiderProtocol};
use auth_kademlia_rs::node::Node;
use auth_kademlia_rs::routing::{KBucket, RoutingTable};
use auth_kademlia_rs::utils::{digest, ID_LEN};
use primitive_types::U256;
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use serde_json::json;
use tokio::time::Instant;

const ALPHA: usize = 3;
const KEYS: usize = 128;
type Id = [u8; ID_LEN];

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Policy {
    A,
    B,
    C,
    D,
}

fn cpl(a: &Node, b: &Node) -> usize {
    a.distance_to(b).leading_zeros() as usize
}

// Keep the first 'depth' bits, then fill the suffix from entropy.
fn inside(prefix: U256, depth: usize, entropy: Id) -> U256 {
    let mask = if depth == 0 {
        U256::MAX
    } else if depth == 256 {
        U256::zero()
    } else {
        U256::MAX >> depth
    };
    (prefix & !mask) | (U256::from_big_endian(&entropy) & mask)
}

fn target(key: U256) -> Node {
    let mut id = [0; ID_LEN];
    key.to_big_endian(&mut id);
    Node::from_id(id)
}

fn closest(mut known: Vec<Node>, at: &Node, k: usize) -> Vec<Node> {
    known.sort_unstable_by_key(|n| n.distance_to(at));
    known.truncate(k);
    known
}

// Bounded, live, non-replaceable contacts for C and D. Empty buckets in C
// are counted even though the simulator materializes occupied slots lazily.
enum Table {
    Tree(RoutingTable),
    Bands { fixed: bool, slots: Vec<Vec<Node>> },
}
impl Table {
    fn new(own: &Node, k: usize, policy: Policy) -> Self {
        match policy {
            Policy::A | Policy::B => Self::Tree(RoutingTable::new(own.clone(), k)),
            Policy::C | Policy::D => Self::Bands {
                fixed: policy == Policy::C,
                slots: vec![Vec::new(); if policy == Policy::C { 256 } else { 1 }],
            },
        }
    }

    fn add(&mut self, own: &Node, peer: &Node, k: usize) {
        assert_ne!(own.id, peer.id);
        match self {
            Self::Tree(t) => {
                t.add_contact(peer.clone());
            }
            Self::Bands { fixed, slots } => {
                let depth = cpl(own, peer);
                let mut i = depth.min(slots.len() - 1);
                if slots[i].iter().any(|v| v.id == peer.id) {
                    return;
                }
                if !*fixed && i + 1 == slots.len() && slots[i].len() == k {
                    // Go's final wildcard bucket unfolds until it has room.
                    while slots.last().unwrap().len() == k {
                        let d = slots.len() - 1;
                        let (same, deeper) = slots[d].drain(..).partition(|v| cpl(own, v) == d);
                        slots[d] = same;
                        slots.push(deeper);
                    }
                    i = depth.min(slots.len() - 1);
                }
                if slots[i].len() < k {
                    slots[i].push(peer.clone());
                }
            }
        }
    }

    fn primary(&self) -> Vec<Node> {
        match self {
            Self::Tree(t) => t
                .buckets()
                .iter()
                .flat_map(|b| b.nodes().iter().cloned())
                .collect(),
            Self::Bands { slots, .. } => slots.iter().flatten().cloned().collect(),
        }
    }

    fn holds(&self, n: &Node) -> bool {
        match self {
            Self::Tree(t) => t.holds(n),
            Self::Bands { slots, .. } => slots.iter().flatten().any(|v| v.id == n.id),
        }
    }

    fn targets(&self, own: &Node, policy: Policy, salt: &str) -> Vec<Node> {
        // The same prefix gets identical suffix bits across all four methods.
        let make = |prefix: U256, depth: usize| {
            let start = inside(prefix, depth, [0; ID_LEN]);
            target(inside(
                start,
                depth,
                digest(&format!("{salt} {start:x}/{depth}")),
            ))
        };
        let mut keys: Vec<_> = if policy == Policy::A {
            let Self::Tree(t) = self else { unreachable!() };
            t.buckets()
                .iter()
                .filter(|b| !b.covers(own.long_id))
                .map(|b| make(*b.range.start(), b.depth()))
                .collect()
        } else {
            // One target in each exact distance band farther than the closest
            // confirmed neighbour. Do not query all 256 bands.
            let nearest = self.primary().iter().map(|n| cpl(own, n)).max().unwrap();
            (0..nearest)
                .map(|d| make(own.long_id ^ (U256::one() << (255 - d)), d + 1))
                .collect()
        };
        keys.sort_unstable_by_key(|n| n.id);
        keys
    }

    fn shape(&self, seen: &[Node], k: usize) -> Shape {
        let primary = self.primary().len();
        let (buckets, reserve, headers) = match self {
            Self::Tree(t) => {
                let mut overflow = vec![0usize; t.buckets().len()];
                for n in seen {
                    let i = t.buckets().partition_point(|b| *b.range.end() < n.long_id);
                    overflow[i] += 1;
                }
                let reserve = overflow
                    .iter()
                    .map(|x| x.saturating_sub(k).min(5 * k))
                    .sum::<usize>();
                (
                    overflow.len(),
                    reserve,
                    overflow.len() * size_of::<KBucket>(),
                )
            }
            Self::Bands { slots, .. } => {
                (slots.len(), 0, slots.len() * size_of::<VecDeque<Node>>())
            }
        };
        // One common Rust layout, no allocator slack, health map or async tasks.
        let ram = headers + (primary + reserve) * (size_of::<Node>() + 15);
        Shape {
            primary,
            buckets,
            reserve,
            ram,
        }
    }
}
#[derive(serde::Serialize)]
struct Shape {
    primary: usize,
    buckets: usize,
    reserve: usize,
    ram: usize,
}

// Disjoint common-prefix bands in a sorted array. Avoid building N^2 lists.
struct Net {
    nodes: Vec<Node>,
    sorted: Vec<usize>,
    index: HashMap<Id, usize>,
    k: usize,
    seed: usize,
    exposure: usize,
    peers: Vec<OnceLock<[Vec<usize>; 2]>>,
}
impl Net {
    fn new(n: usize, k: usize, seed: usize, exposure: usize) -> Self {
        let nodes: Vec<_> = (0..n)
            .map(|i| {
                let name = if seed == 0 {
                    format!("testbed:node-{}", i + 1)
                } else {
                    format!("routing {seed} {n} node {i}")
                };
                Node::new(
                    digest(&name),
                    Some(format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255)),
                    Some(4000),
                )
            })
            .collect();
        let mut sorted: Vec<_> = (0..n).collect();
        sorted.sort_unstable_by_key(|&i| nodes[i].id);
        let index = nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
        Self {
            nodes,
            sorted,
            index,
            k,
            seed,
            exposure,
            peers: (0..n).map(|_| OnceLock::new()).collect(),
        }
    }

    fn split<'a>(&self, slice: &'a [usize], at: &Node, depth: usize) -> (&'a [usize], &'a [usize]) {
        let bit = |n: &Node| n.long_id.bit(255 - depth);
        let mid = slice.partition_point(|&i| !bit(&self.nodes[i]));
        let (a, b) = slice.split_at(mid);
        if bit(at) {
            (b, a)
        } else {
            (a, b)
        }
    }

    // Same prior encounters in the same order across policies. Each established
    // peer has seen up to exposure*k random nodes per CPL, including every
    // node in smaller bands. The joining replica always starts empty.
    fn encounters(&self, i: usize) -> Vec<usize> {
        let mut rng = StdRng::from_seed(digest(&format!(
            "prior {} {} {i}",
            self.seed,
            self.nodes.len()
        )));
        let mut pool = Vec::new();
        let mut local = self.sorted.as_slice();
        let mut d = 0;
        while local.len() > 1 {
            let (next, band) = self.split(local, &self.nodes[i], d);
            let take = band.len().min(self.exposure * self.k);
            pool.extend(band.choose_multiple(&mut rng, take).copied());
            local = next;
            d += 1;
        }
        pool.shuffle(&mut rng);
        pool
    }

    fn warm(&self, i: usize, p: Policy) -> (Table, Vec<Node>) {
        let mut table = Table::new(&self.nodes[i], self.k, p);
        let seen: Vec<_> = self
            .encounters(i)
            .iter()
            .map(|&j| self.nodes[j].clone())
            .collect();
        for n in &seen {
            table.add(&self.nodes[i], n, self.k);
        }
        (table, seen)
    }

    fn answer(&self, i: usize, caller: usize, at: &Node, p: Policy) -> Vec<usize> {
        let views = self.peers[i].get_or_init(|| {
            // C and D retain the same first k per CPL on a static stream.
            let (tree, seen) = self.warm(i, Policy::A);
            let mut bands = Table::new(&self.nodes[i], self.k, Policy::C);
            for n in &seen {
                bands.add(&self.nodes[i], n, self.k);
            }
            [tree, bands].map(|t| t.primary().iter().map(|n| self.index[&n.id]).collect())
        });
        let banded = matches!(p, Policy::C | Policy::D) as usize;
        let mut list: Vec<_> = views[banded]
            .iter()
            .copied()
            .filter(|&j| j != caller && self.nodes[j].id != at.id)
            .collect();
        list.sort_unstable_by_key(|&j| self.nodes[j].distance_to(at));
        list.truncate(self.k);
        list
    }

    // Sample keys uniformly conditional on this replica being in the global
    // top k. Discard a sibling range only when it has at least k nodes of its
    // own and the retained range can supply the full top k.
    fn documents(&self, i: usize) -> Vec<Vec<usize>> {
        let mut local = self.sorted.as_slice();
        let mut depth = 0;
        let node = &self.nodes[i];
        loop {
            let (next, other) = self.split(local, node, depth);
            if next.len() < self.k || other.len() < self.k {
                break;
            }
            depth += 1;
            local = next;
        }
        let mut rng = StdRng::from_seed(digest(&format!(
            "DIDs {} {} {i}",
            self.seed,
            self.nodes.len()
        )));
        let mut documents = Vec::new();
        while documents.len() < KEYS {
            let key = target(inside(node.long_id, depth, rng.gen()));
            let mut holders = local.to_vec();
            holders.sort_unstable_by_key(|&j| self.nodes[j].distance_to(&key));
            holders.truncate(self.k);
            #[cfg(test)]
            {
                let mut all = self.sorted.clone();
                all.sort_unstable_by_key(|&j| self.nodes[j].distance_to(&key));
                assert_eq!(holders, all[..self.k]);
            }
            if holders.contains(&i) {
                holders.retain(|&j| j != i);
                documents.push(holders);
            }
        }
        documents
    }
}

#[derive(Default, serde::Serialize)]
struct Cost {
    requests: usize,
    bytes: usize,
    datagrams: usize,
    cut: usize,
}

struct Model {
    net: Arc<Net>,
    me: usize,
    policy: Policy,
    rtt_draw: Option<usize>,
    table: Mutex<Table>,
    seen: Mutex<HashSet<usize>>,
    cost: Mutex<Cost>,
}

impl Model {
    fn own(&self) -> &Node {
        &self.net.nodes[self.me]
    }
    fn learn(&self, i: usize) {
        if self.seen.lock().unwrap().insert(i) {
            self.table
                .lock()
                .unwrap()
                .add(self.own(), &self.net.nodes[i], self.net.k);
        }
    }

    fn delay(&self, peer: usize) -> Duration {
        let byte = match self.rtt_draw {
            None => self.net.nodes[peer].id[31],
            Some(draw) => digest(&format!("S1 RTT {draw} {peer}"))[31],
        };
        Duration::from_millis(12 + u64::from(byte % 25))
    }

    async fn lookup(self: &Arc<Self>, key: Node, start: Vec<Node>) -> Vec<Node> {
        let r = NodeSpiderCrawl::new(self.clone(), key, start, self.net.k, ALPHA)
            .find_lookup_nodes()
            .await;
        self.cost.lock().unwrap().cut += usize::from(r.cut_short);
        r.nodes
    }
}

#[async_trait::async_trait]
impl SpiderProtocol for Model {
    async fn call_find_node(self: Arc<Self>, peer: Node, at: Node) -> RawResponse {
        let i = self.net.index[&peer.id];
        let list = self.net.answer(i, self.me, &at, self.policy);
        {
            // Frame + bincode enum + vector length. WireNode includes two
            // option tags, IPv4 string length, id and port. Charge both ways
            // even if the lookup stops waiting before the answer arrives.
            let reply = 17
                + list
                    .iter()
                    .map(|&j| 44 + self.net.nodes[j].ip.as_ref().unwrap().len())
                    .sum::<usize>();
            let parts = reply.div_ceil(1400);
            let mut cost = self.cost.lock().unwrap();
            cost.requests += 1;
            cost.datagrams += 1 + parts;
            cost.bytes += 85 + reply + 12 * parts;
        }
        tokio::time::sleep(self.delay(i)).await;
        self.learn(i);
        RawResponse(
            true,
            FindPayload::Nodes(
                list.into_iter()
                    .map(|j| {
                        let n = &self.net.nodes[j];
                        (n.id.to_vec(), n.ip.clone(), n.port)
                    })
                    .collect(),
            ),
        )
    }
    async fn call_find_value(self: Arc<Self>, _: Node, _: Node) -> RawResponse {
        unreachable!()
    }
    async fn held_among(&self, nodes: &[Node]) -> HashMap<Node, Held> {
        let table = self.table.lock().unwrap();
        nodes
            .iter()
            .filter(|n| table.holds(n))
            .map(|n| (n.clone(), Held::Live))
            .collect()
    }
}

// ADR 0007. Addresses are unique in these simulations.
fn select(own: &Node, k: usize, mut known: Vec<Node>) -> Vec<Node> {
    let count = 10.max(k.div_ceil(2)).max(ALPHA);
    known.sort_by_key(|n| n.distance_to(own));
    known.dedup_by_key(|n| n.id);
    known.truncate(k.max(count));
    let mut chosen: Vec<Node> = Vec::new();
    while !known.is_empty() && chosen.len() < count {
        let i = known
            .iter()
            .enumerate()
            .max_by_key(|(i, n)| {
                (
                    chosen
                        .iter()
                        .map(|c| c.distance_to(n))
                        .min()
                        .unwrap_or(U256::MAX),
                    std::cmp::Reverse(*i),
                )
            })
            .unwrap()
            .0;
        chosen.push(known.remove(i));
    }
    chosen
}

async fn trial(net: Arc<Net>, me: usize, documents: &[Vec<usize>], p: Policy, draw: usize) {
    let own = &net.nodes[me];
    let k = net.k;
    let sim = Arc::new(Model {
        net: net.clone(),
        me,
        policy: p,
        // Repeat S1's 128 target sets with new per-peer delays.
        rtt_draw: draw.checked_sub(128),
        table: Mutex::new(Table::new(own, k, p)),
        seen: Mutex::new(HashSet::new()),
        cost: Mutex::new(Cost::default()),
    });
    let started = Instant::now();
    let mut seeds: Vec<_> = (0..3).collect();
    seeds.sort_by_key(|&j| sim.delay(j));
    for &j in &seeds {
        sim.learn(j);
    }
    tokio::time::sleep(sim.delay(*seeds.last().unwrap())).await;
    *sim.cost.lock().unwrap() = Cost {
        requests: 3,
        bytes: 3 * 106,
        datagrams: 6,
        cut: 0,
    };
    let answered = sim
        .lookup(
            own.clone(),
            seeds.iter().map(|&i| net.nodes[i].clone()).collect(),
        )
        .await;
    let salt = format!(
        "refresh {} {} {me} {}",
        net.seed,
        net.nodes.len(),
        draw % 128
    );
    let (keys, local) = {
        let t = sim.table.lock().unwrap();
        (t.targets(own, p, &salt), t.primary())
    };
    let refreshes = keys.len();
    let searches = keys
        .into_iter()
        .map(|at| {
            let first = closest(local.clone(), &at, k);
            sim.lookup(at, first)
        })
        .collect::<Vec<_>>();
    futures::future::join_all(searches).await;
    let join_ms = started.elapsed().as_millis() as usize;
    let join = std::mem::take(&mut *sim.cost.lock().unwrap());
    let seen: Vec<_> = sim
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|&j| net.nodes[j].clone())
        .collect();
    let (primary, cold) = {
        let t = sim.table.lock().unwrap();
        (t.primary(), t.shape(&seen, k))
    };
    let (warm, prior) = net.warm(me, p);
    let warm = warm.shape(&prior, k);
    let mut known = answered;
    known.extend(primary.clone());
    let ask: Vec<usize> = select(own, k, known)
        .iter()
        .map(|n| net.index[&n.id])
        .collect();
    let mut covered = 0;
    let mut copies = 0;
    let mut from_table = 0;
    let primary_ids: HashSet<_> = primary.iter().map(|n| net.index[&n.id]).collect();
    for holders in documents {
        let hits = holders.iter().filter(|i| ask.contains(i)).count();
        covered += usize::from(hits > 0);
        copies += hits;
        from_table += usize::from(holders.iter().any(|i| primary_ids.contains(i)));
    }
    // A further ordinary lookup, after measuring the join. Compare against
    // the global top k among the other nodes, irrespective of table layout.
    let at = Node::from_id(digest(&format!(
        "ordinary {} {} {me}",
        net.seed,
        net.nodes.len()
    )));
    let expected = closest(
        net.nodes
            .iter()
            .filter(|n| n.id != own.id)
            .cloned()
            .collect(),
        &at,
        k,
    );
    let initial = closest(primary, &at, k);
    let started = Instant::now();
    let found = sim.lookup(at, initial).await;
    let query_ms = started.elapsed().as_millis() as usize;
    let correct = found.iter().filter(|v| expected.contains(v)).count();
    let query = std::mem::take(&mut *sim.cost.lock().unwrap());
    println!(
        "{}",
        json!({
            "n":net.nodes.len(),"k":k,"seed":net.seed,"replica":me+1,"prior":net.exposure,"policy":format!("{p:?}"),
            "cold":cold,"warm":warm,"join":join,"refreshes":refreshes,"join_ms":join_ms,
            "query":query,"query_ms":query_ms,"correct":correct,"documents":documents.len(),
            "covered":covered,"copies":copies,"from_table":from_table,"ask":ask.iter().map(|i|i+1).collect::<Vec<_>>(),
            "draw":draw,"responders":seen.len(),"seen7":seen.iter().any(|n|n.id==net.nodes[6].id)
        })
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_fixed_retain_the_same_first_k_per_band() {
        for k in [3, 5, 20] {
            let net = Net::new(500, k, 12, 3);
            for i in 0..32 {
                let own = &net.nodes[i];
                let mut fixed = Table::new(own, k, Policy::C);
                let mut wildcard = Table::new(own, k, Policy::D);
                let mut counts = [0; 256];
                let mut expected = HashSet::new();
                for j in net.encounters(i) {
                    let peer = &net.nodes[j];
                    let d = cpl(own, peer);
                    if counts[d] < k {
                        expected.insert(peer.id);
                    }
                    counts[d] += 1;
                    for t in [&mut fixed, &mut wildcard] {
                        t.add(own, peer, k);
                        t.add(own, peer, k);
                    }
                }
                for t in [fixed, wildcard] {
                    let primary = t.primary();
                    assert_eq!(primary.len(), expected.len());
                    assert_eq!(
                        primary.iter().map(|n| n.id).collect::<HashSet<_>>(),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn only_the_cpl_refresh_targets_the_band_of_node_seven() {
        let net = Net::new(10, 3, 0, 3);
        let own = &net.nodes[9];
        let mut table = Table::new(own, 3, Policy::A);
        for peer in &net.nodes[..4] {
            table.add(own, peer, 3);
        }
        let bands = |p| {
            let mut ds: Vec<_> = table
                .targets(own, p, "S1")
                .iter()
                .map(|n| cpl(n, own))
                .collect();
            ds.sort_unstable();
            ds
        };
        assert_eq!(cpl(own, &net.nodes[6]), 1);
        assert_eq!(bands(Policy::A), vec![0]);
        assert_eq!(bands(Policy::B), vec![0, 1]);
        for (p, count) in [
            (Policy::A, 9),
            (Policy::B, 9),
            (Policy::C, 7),
            (Policy::D, 7),
        ] {
            assert_eq!(net.warm(9, p).0.primary().len(), count);
        }
    }

    #[test]
    fn sampled_holders_match_exhaustive_xor_order() {
        for k in [3, 5, 20] {
            let net = Net::new(127, k, 5, 3);
            let documents = net.documents(9);
            assert_eq!(documents.len(), KEYS);
            assert!(documents
                .iter()
                .all(|d| d.len() == k - 1 && !d.contains(&9)));
        }
    }

    #[test]
    fn selection_is_distinct_and_bounded_by_the_closest_pool() {
        let net = Net::new(30, 20, 1, 3);
        let own = &net.nodes[0];
        let peers = [&net.nodes[1..], &net.nodes[1..]].concat();
        for k in [3, 5, 20] {
            let chosen = select(own, k, peers.clone());
            let allowed = closest(net.nodes[1..].to_vec(), own, k.max(10));
            assert_eq!(chosen[0], allowed[0]);
            assert!(chosen.iter().all(|n| allowed.contains(n)));
            assert_eq!(
                chosen.iter().map(|n| n.id).collect::<HashSet<_>>().len(),
                10
            );
        }
    }
}

fn main() {
    let seed: usize = std::env::args()
        .nth(1)
        .expect("network seed (0 for S1)")
        .parse()
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    for n in [10, 30, 127, 500, 1000, 10000] {
        for k in [3, 5, 20] {
            if k >= n || (seed == 0 && (n, k) != (10, 3)) {
                continue;
            }
            for exposure in [3, 1] {
                if exposure == 1 && (seed == 0 || !matches!(n, 127 | 1000 | 10000)) {
                    continue;
                }
                let net = Arc::new(Net::new(n, k, seed, exposure));
                let replicas = if seed == 0 {
                    vec![9]
                } else {
                    (3..n.min(11)).collect()
                };
                for me in replicas {
                    let documents = net.documents(me);
                    for draw in 0..if seed == 0 { 256 } else { 1 } {
                        for p in [Policy::A, Policy::B, Policy::C, Policy::D] {
                            rt.block_on(trial(net.clone(), me, &documents, p, draw));
                        }
                    }
                }
            }
        }
    }
}
