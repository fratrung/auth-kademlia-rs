/// Node and NodeHeap — core Kademlia data structures.
///
/// `Node` represents a single peer: a 256-bit id, an IP address and a port.
/// `NodeHeap` holds the nodes met during an iterative lookup, ordered by XOR
/// distance from a pivot node; reads see those of the closest `maxsize` ids.
use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;

use primitive_types::U256;

use crate::utils::ID_LEN;

/// A Kademlia peer node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    /// Raw 32-byte node id.
    pub id: [u8; ID_LEN],
    pub ip: Option<String>,
    pub port: Option<u16>,
    /// The node id as a 256-bit unsigned integer, for XOR distances, as the
    /// Python AuthKademlia `int(node_id.hex(), 16)`. All 32 bytes are kept,
    /// so the XOR metric and the bucket order are canonical (no folding).
    pub long_id: U256,
}

impl Node {
    /// Create a node with a known address.
    pub fn new(id: [u8; ID_LEN], ip: Option<String>, port: Option<u16>) -> Self {
        let long_id = Self::id_to_u256(&id);
        Self {
            id,
            ip,
            port,
            long_id,
        }
    }

    /// Create a node without an address (used as a lookup key).
    pub fn from_id(id: [u8; ID_LEN]) -> Self {
        Self::new(id, None, None)
    }

    /// Interpret a 32-byte id as a big-endian 256-bit integer. No bit is
    /// discarded: the value lies in `[0, 2^256)`.
    fn id_to_u256(id: &[u8; ID_LEN]) -> U256 {
        U256::from_big_endian(id)
    }

    /// XOR distance to another node (used for Kademlia routing).
    pub fn distance_to(&self, other: &Node) -> U256 {
        self.long_id ^ other.long_id
    }

    /// Returns `true` if both nodes share the same IP and port.
    pub fn same_home_as(&self, other: &Node) -> bool {
        self.ip == other.ip && self.port == other.port
    }

    /// Return the node's address as `(ip, port)` if both are known.
    pub fn address(&self) -> Option<(String, u16)> {
        match (&self.ip, self.port) {
            (Some(ip), Some(port)) => Some((ip.clone(), port)),
            _ => None,
        }
    }

    /// The socket address requests to the node go to. `None` for a node
    /// without an address (a target in the key space), or one whose IP
    /// does not parse.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let (ip, port) = self.address()?;
        format!("{ip}:{port}").parse().ok()
    }
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.ip, self.port) {
            (Some(ip), Some(port)) => write!(f, "{}:{}", ip, port),
            _ => {
                // Key-space target node (no address) — show first 8 bytes of ID as hex.
                let hex: String = self.id[..8].iter().map(|b| format!("{:02x}", b)).collect();
                write!(f, "<key:{}>", hex)
            }
        }
    }
}

/// A triple met by a lookup, with its XOR distance from the heap's pivot.
#[derive(Debug, Clone)]
struct HeapEntry {
    distance: U256,
    /// The routing table holds this triple for its id: it comes before the
    /// other triples of the id.
    preferred: bool,
    /// When it was pushed: among the other triples of its id, those pushed
    /// earlier come first.
    pushed: u64,
    node: Node,
}

/// The nodes met during a lookup, ordered by XOR distance from a pivot; reads
/// see the triples of the `maxsize` closest ids.
///
/// A node is a triple, an id, an IP address and a port (Kademlia §2.3): two
/// triples with one id are kept apart, at one distance from the pivot, the
/// triples the routing table holds first (`push_preferred`), then the
/// others in the order pushed. They hold one place among the `maxsize`
/// closest, so a peer that names nodes at triples of its own does not push
/// other ids out of them.
///
/// Every triple pushed is kept, not only those of the closest `maxsize` ids:
/// when a lookup removes a triple that did not answer, the next id takes its
/// place, so the lookup still ends with `k` ids if it met more (Python's
/// `heapq` + `nsmallest`). `iter`, `to_vec`, `get_ids`, `get_uncontacted`,
/// `have_contacted_all` and `len` see the triples of the closest `maxsize`
/// ids; `contains`, `get_node`, `remove`, `popleft` and `closest_matching`
/// see every triple. Backed by a `Vec` kept sorted by ascending distance,
/// which every read needs. With the full 256-bit metric only the triples of
/// one id tie.
#[derive(Debug, Clone)]
pub struct NodeHeap {
    /// The pivot node — all distances are relative to this.
    pub node: Node,
    /// Every triple pushed and not removed, sorted by ascending XOR distance,
    /// then preferred first, then in the order pushed.
    entries: Vec<HeapEntry>,
    /// The triples in `entries`.
    triples: HashSet<Node>,
    /// Triples that have been marked as contacted.
    pub contacted: HashSet<Node>,
    /// How many of the closest ids the reads see.
    pub maxsize: usize,
    /// Triples pushed so far.
    pushed: u64,
}

impl NodeHeap {
    /// Create an empty heap with the given pivot and capacity.
    pub fn new(node: Node, maxsize: usize) -> Self {
        Self {
            node,
            entries: Vec::new(),
            triples: HashSet::new(),
            contacted: HashSet::new(),
            maxsize,
            pushed: 0,
        }
    }

    /// Insert a batch of triples, ignoring those already in the heap, after
    /// the triples of their ids already there.
    pub fn push(&mut self, nodes: Vec<Node>) {
        self.insert(nodes, false);
    }

    /// Insert triples the routing table holds for their ids, ignoring those
    /// already in the heap: they come before the other triples of their ids.
    pub fn push_preferred(&mut self, nodes: Vec<Node>) {
        self.insert(nodes, true);
    }

    fn insert(&mut self, nodes: Vec<Node>, preferred: bool) {
        let mut added = false;
        for node in nodes {
            if self.triples.insert(node.clone()) {
                let distance = self.node.distance_to(&node);
                self.entries.push(HeapEntry {
                    distance,
                    preferred,
                    pushed: self.pushed,
                    node,
                });
                self.pushed += 1;
                added = true;
            }
        }
        if added {
            self.entries
                .sort_unstable_by_key(|e| (e.distance, !e.preferred, e.pushed));
        }
    }

    /// Insert a single triple.
    pub fn push_one(&mut self, node: Node) {
        self.push(vec![node]);
    }

    /// Remove triples. Preserves the order.
    pub fn remove(&mut self, peers: &[Node]) {
        if peers.is_empty() {
            return;
        }
        let peer_set: HashSet<&Node> = peers.iter().collect();
        self.entries.retain(|e| !peer_set.contains(&e.node));
        self.triples.retain(|node| !peer_set.contains(node));
    }

    /// Pop and return the first triple of the closest id.
    pub fn popleft(&mut self) -> Option<Node> {
        if self.entries.is_empty() {
            None
        } else {
            let node = self.entries.remove(0).node;
            self.triples.remove(&node);
            Some(node)
        }
    }

    /// Return `true` if the triple is in the heap, among those the reads
    /// see or beyond.
    pub fn contains(&self, node: &Node) -> bool {
        self.triples.contains(node)
    }

    /// The first triple of an id.
    pub fn get_node(&self, node_id: &[u8; ID_LEN]) -> Option<Node> {
        self.entries
            .iter()
            .find(|e| &e.node.id == node_id)
            .map(|e| e.node.clone())
    }

    /// Return `true` if every triple the reads see has been contacted.
    pub fn have_contacted_all(&self) -> bool {
        self.get_uncontacted().is_empty()
    }

    /// Return the closest `maxsize` ids (closest first).
    pub fn get_ids(&self) -> Vec<[u8; ID_LEN]> {
        self.by_id()
            .take(self.maxsize)
            .map(|triples| triples[0].node.id)
            .collect()
    }

    /// Number of triples the reads see: those of at most `maxsize` ids.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Mark a triple as contacted so it is excluded from future crawl rounds.
    pub fn mark_contacted(&mut self, node: &Node) {
        self.contacted.insert(node.clone());
    }

    /// Return the triples the reads see that have not yet been contacted,
    /// in order.
    pub fn get_uncontacted(&self) -> Vec<Node> {
        self.iter()
            .filter(|n| !self.contacted.contains(n))
            .collect()
    }

    /// The triples of each id, closest id first: they are next to each
    /// other, since only they share a distance.
    fn by_id(&self) -> impl Iterator<Item = &[HeapEntry]> + '_ {
        self.entries.chunk_by(|a, b| a.node.id == b.node.id)
    }

    /// Iterate over the triples of the closest `maxsize` ids, in order.
    pub fn iter(&self) -> impl Iterator<Item = Node> + '_ {
        self.by_id()
            .take(self.maxsize)
            .flatten()
            .map(|e| e.node.clone())
    }

    /// Collect the triples of the closest `maxsize` ids into a `Vec`, in
    /// order.
    pub fn to_vec(&self) -> Vec<Node> {
        self.iter().collect()
    }

    /// The `count` closest ids with a triple that `rank` ranks, among every
    /// triple in the heap, not only those the reads see (closest first).
    /// Each id once: at the triple the routing table holds if `rank` ranks
    /// it, otherwise at its triple of lowest rank.
    pub fn closest_matching<K: Ord>(
        &self,
        count: usize,
        rank: impl Fn(&Node) -> Option<K>,
    ) -> Vec<Node> {
        self.by_id()
            .filter_map(|triples| {
                triples
                    .iter()
                    .filter_map(|e| Some(((!e.preferred, rank(&e.node)?), &e.node)))
                    .min_by(|a, b| a.0.cmp(&b.0))
                    .map(|(_, node)| node.clone())
            })
            .take(count)
            .collect()
    }
}

impl fmt::Display for NodeHeap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nodes: Vec<String> = self.iter().map(|n| n.to_string()).collect();
        write!(f, "[{}]", nodes.join(", "))
    }
}

/// The `ksize` nodes closest to `target` among `remote_nodes` and
/// `local_node`: whether `local_node` is one of them, and the others. A node
/// that is one of the `k` closest holds its own copy and sends `k` - 1, so a
/// record has `k` copies, not `k` + 1.
pub(crate) fn select_responsible_nodes(
    local_node: &Node,
    target: &Node,
    mut remote_nodes: Vec<Node>,
    ksize: usize,
) -> (bool, Vec<Node>) {
    remote_nodes.push(local_node.clone());
    remote_nodes.sort_by_key(|node| node.distance_to(target));
    remote_nodes.dedup_by_key(|node| node.id);
    remote_nodes.truncate(ksize);

    let store_local = remote_nodes.iter().any(|node| node.id == local_node.id);
    remote_nodes.retain(|node| node.id != local_node.id);
    (store_local, remote_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::digest;

    fn make_node(key: &str) -> Node {
        Node::from_id(digest(key))
    }

    #[test]
    fn heap_respects_maxsize() {
        let pivot = make_node("pivot");
        let mut heap = NodeHeap::new(pivot, 3);
        for i in 0..10 {
            heap.push_one(make_node(&i.to_string()));
        }
        assert_eq!(heap.len(), 3);
        assert_eq!(heap.to_vec().len(), 3);
    }

    /// The node at `distance` from the pivot `[0; ID_LEN]`.
    fn node_at(distance: u8) -> Node {
        let mut id = [0u8; ID_LEN];
        id[ID_LEN - 1] = distance;
        Node::from_id(id)
    }

    /// A node beyond `maxsize` is kept, and comes back when a closer one is
    /// removed: a lookup that drops a peer that did not answer still has `k`
    /// nodes if it met more than `k`.
    #[test]
    fn a_node_beyond_maxsize_comes_back_when_a_closer_one_is_removed() {
        let mut heap = NodeHeap::new(node_at(0), 3);
        heap.push((1..=4).map(node_at).collect());
        let ids = |distances: &[u8]| -> Vec<[u8; ID_LEN]> {
            distances.iter().map(|d| node_at(*d).id).collect()
        };
        assert_eq!(heap.get_ids(), ids(&[1, 2, 3]));
        heap.remove(&[node_at(1)]);
        assert_eq!(heap.get_ids(), ids(&[2, 3, 4]));
        assert!(heap.contains(&node_at(4)));
    }

    /// The id of `node` at `port`.
    fn at_port(node: &Node, port: u16) -> Node {
        Node::new(node.id, Some("127.0.0.1".into()), Some(port))
    }

    /// The triples of one id hold one place among the `maxsize` closest, the
    /// triple the routing table holds first, then the others in the order
    /// pushed; the result of a lookup takes the table's triple if it is
    /// ranked, otherwise the triple of lowest rank.
    #[test]
    fn the_triples_of_one_id_hold_one_place() {
        let mut heap = NodeHeap::new(node_at(0), 2);
        let (first, second, third) = (node_at(1), node_at(2), node_at(3));
        let (moved, held) = (at_port(&first, 7001), at_port(&first, 7002));
        heap.push(vec![third.clone(), first.clone(), moved.clone()]);
        heap.push_preferred(vec![held.clone()]);
        heap.push(vec![second.clone()]);

        assert_eq!(heap.get_ids(), vec![first.id, second.id]);
        assert_eq!(
            heap.to_vec(),
            vec![held.clone(), first.clone(), moved.clone(), second.clone()]
        );
        assert_eq!(heap.len(), 4);

        let answered = [moved.clone(), first.clone(), third.clone()];
        let rank = |node: &Node| answered.iter().position(|answered| answered == node);
        assert_eq!(
            heap.closest_matching(3, rank),
            vec![moved.clone(), third.clone()]
        );
        let answered = [moved.clone(), held.clone()];
        let rank = |node: &Node| answered.iter().position(|answered| answered == node);
        assert_eq!(heap.closest_matching(1, rank), vec![held.clone()]);

        heap.remove(&[held, first, moved]);
        assert_eq!(heap.get_ids(), vec![second.id, third.id]);
    }

    #[test]
    fn heap_no_duplicates() {
        let pivot = make_node("pivot");
        let mut heap = NodeHeap::new(pivot, 10);
        let node = make_node("a");
        heap.push_one(node.clone());
        heap.push_one(node);
        assert_eq!(heap.entries.len(), 1);
    }

    #[test]
    fn contacted_tracking() {
        let pivot = make_node("pivot");
        let mut heap = NodeHeap::new(pivot, 10);
        let node = make_node("peer");
        heap.push_one(node.clone());
        assert!(!heap.have_contacted_all());
        heap.mark_contacted(&node);
        assert!(heap.have_contacted_all());
    }

    // --- Regression tests for the full XOR metric (PORTING_REVIEW §1) ---
    //
    // An earlier implementation folded the then 20-byte (160-bit) id into a
    // u128 by XOR-ing bytes [16..20] into the high 32 bits. That fold is lossy:
    // it both inverts distance ordering and lets distinct ids collide. These two
    // tests pin the canonical behaviour (the Python AuthKademlia int).

    #[test]
    fn xor_metric_respects_the_full_order() {
        // `a` differs from the zero pivot only in a low-significance byte
        // (true XOR distance 2^127); `b` only in the most-significant byte
        // (true XOR distance 2^248). `a` must rank far closer than `b`.
        let pivot = Node::from_id([0u8; ID_LEN]);
        let mut a_id = [0u8; ID_LEN];
        a_id[16] = 0x80;
        let mut b_id = [0u8; ID_LEN];
        b_id[0] = 0x01;
        let a = Node::from_id(a_id);
        let b = Node::from_id(b_id);
        assert!(
            pivot.distance_to(&a) < pivot.distance_to(&b),
            "XOR metric must follow the full 256-bit order (u128 folding inverted it)"
        );
    }

    #[test]
    fn distinct_ids_keep_distinct_long_id() {
        // These two ids differ only in bytes that the old u128 fold collapsed
        // onto each other (byte[0] vs byte[16] in the high 32 bits).
        let mut c1 = [0u8; ID_LEN];
        c1[0] = 0xAA;
        c1[16] = 0x55;
        let mut c2 = [0u8; ID_LEN];
        c2[0] = 0xAA ^ 0x55;
        assert_ne!(
            Node::from_id(c1).long_id,
            Node::from_id(c2).long_id,
            "distinct ids must not collide in long_id"
        );
    }

    fn node_with_last_byte(last: u8) -> Node {
        let mut id = [0u8; ID_LEN];
        id[ID_LEN - 1] = last;
        Node::from_id(id)
    }

    #[test]
    fn responsible_replica_selection_is_xor_sorted_and_never_exceeds_k() {
        let target = Node::from_id([0; ID_LEN]);
        let local = Node::from_id([0xff; ID_LEN]);
        let remotes = vec![
            node_with_last_byte(3),
            node_with_last_byte(1),
            node_with_last_byte(2),
        ];

        let (store_local, selected) = select_responsible_nodes(&local, &target, remotes, 2);
        assert!(!store_local);
        assert_eq!(
            selected.iter().map(|node| node.id).collect::<Vec<_>>(),
            vec![node_with_last_byte(1).id, node_with_last_byte(2).id]
        );

        let local = node_with_last_byte(1);
        let remotes = vec![
            node_with_last_byte(4),
            node_with_last_byte(2),
            node_with_last_byte(3),
        ];
        let (store_local, selected) = select_responsible_nodes(&local, &target, remotes, 3);
        assert!(store_local);
        assert_eq!(selected.len() + usize::from(store_local), 3);
        assert_eq!(
            selected.iter().map(|node| node.id).collect::<Vec<_>>(),
            vec![node_with_last_byte(2).id, node_with_last_byte(3).id]
        );
    }
}
