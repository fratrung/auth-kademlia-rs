// ---------------------------------------------------------------------------
// Application-level fragmentation
// ---------------------------------------------------------------------------
//
// Post-quantum signed records (the ML-DSA-65 signature alone is 3309 bytes,
// plus the JSON DID Document with the base64url-encoded public key) routinely
// produce UDP payloads of ~6.5 KB. Relying on kernel-level IP
// fragmentation is unreliable on UDP: losing a single fragment causes the
// whole datagram to be silently dropped, and middleboxes often filter
// fragmented IP traffic. We therefore implement explicit, application-level
// fragmentation so that every wire packet stays well below the Ethernet MTU.
//
// Wire format of every UDP datagram sent by this module:
//
//   [magic: 4][frag_id: u32][index: u16][total: u16][payload...]
//
// All multi-byte integers are big-endian. `magic` lets the receiver detect
// stray non-fragmented traffic and reject it. `frag_id` is unique per logical
// message and per sender. `index` is 0-based; `total` is the number of
// fragments composing the logical message (>= 1), carried by every fragment
// since any may arrive first. Every fragment but the last carries
// FRAG_CHUNK_SIZE bytes. When `total == 1` the payload is the entire
// serialized frame.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

const FRAG_MAGIC: u32 = 0x4B41_4446; // "KADF"
pub(crate) const FRAG_HEADER_LEN: usize = 4 + 4 + 2 + 2; // 12 bytes
/// Maximum payload bytes per UDP datagram (after our header).
/// 1400 leaves headroom for IP (20) + UDP (8) + VLAN tag (4) + tunnel overhead.
pub const FRAG_CHUNK_SIZE: usize = 1400;
/// Messages in reassembly longer than this after their first fragment are
/// dropped.
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(10);
/// Hard cap on a logical message size to bound memory usage per peer.
pub const MAX_MESSAGE_SIZE: usize = 256 * 1024;
/// The most fragments of a message: those of one of `MAX_MESSAGE_SIZE`
/// bytes, whose last fragment is partly filled. The receiver takes this
/// many, and checks the length once the message is whole, so every message
/// the sender lets through is reassembled.
pub const MAX_FRAGMENTS: usize = MAX_MESSAGE_SIZE.div_ceil(FRAG_CHUNK_SIZE);
/// The bytes all messages in reassembly may hold: their fragments and the
/// allowances below. An answer carrying a record is about 6.5 KB, so 64
/// reads at once with `alpha` = 5, 320 answers, hold about 2.1 MB; a message
/// of `MAX_MESSAGE_SIZE` fits 32 times.
pub const REASSEMBLY_BUDGET: usize = 8 * 1024 * 1024;
/// What a message in reassembly costs besides its fragments: its entries in
/// the map and in the order of arrival.
pub const MESSAGE_ALLOWANCE: usize = 256;
/// What a fragment in reassembly costs besides its bytes.
pub const FRAGMENT_ALLOWANCE: usize = 64;

/// Words of the bitmap of the fragments a message has received.
const RECEIVED_WORDS: usize = MAX_FRAGMENTS.div_ceil(64);

/// A message in reassembly. Its fragments are kept as they arrive: nothing is
/// set aside for the total a fragment announces, which any sender can make
/// up.
struct Partial {
    total: u16,
    received: [u64; RECEIVED_WORDS],
    fragments: Vec<(u16, Vec<u8>)>,
    /// Its place in the order of arrival of first fragments.
    arrival: u64,
    created_at: Instant,
    /// Bytes charged to `REASSEMBLY_BUDGET`.
    cost: usize,
}

impl Partial {
    fn new(total: u16, arrival: u64, created_at: Instant) -> Self {
        Self {
            total,
            received: [0; RECEIVED_WORDS],
            fragments: Vec::new(),
            arrival,
            created_at,
            cost: MESSAGE_ALLOWANCE,
        }
    }

    fn bit(index: u16) -> (usize, u64) {
        (usize::from(index / 64), 1 << (index % 64))
    }

    fn has(&self, index: u16) -> bool {
        let (word, bit) = Self::bit(index);
        self.received.get(word).is_some_and(|w| w & bit != 0)
    }

    fn add(&mut self, index: u16, payload: Vec<u8>) {
        let (word, bit) = Self::bit(index);
        if let Some(w) = self.received.get_mut(word) {
            *w |= bit;
        }
        self.cost += payload.len() + FRAGMENT_ALLOWANCE;
        self.fragments.push((index, payload));
    }

    fn is_whole(&self) -> bool {
        self.fragments.len() == usize::from(self.total)
    }
}

/// The messages in reassembly, by sender and fragment id, within
/// `REASSEMBLY_BUDGET`.
///
/// When a fragment does not fit, the oldest messages leave until it does,
/// whoever sent them. The fragments of a message leave one after the other,
/// so an honest message is whole a few milliseconds after its first fragment
/// arrives. The oldest are those that lost a fragment, which comes again only
/// with a resend of the whole request under the same fragment id, and those
/// a peer opens and never completes, from forged addresses as well. RFC 8900,
/// section 3.7, meets the same exhaustion of reassembly buffers by flushing
/// them when necessary.
#[derive(Default)]
pub struct Reassembly {
    messages: HashMap<(SocketAddr, u32), Partial>,
    /// Keys of `messages`, by order of arrival of their first fragment.
    arrivals: BTreeMap<u64, (SocketAddr, u32)>,
    next_arrival: u64,
    held: usize,
}

impl Reassembly {
    /// Messages in reassembly.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Bytes charged to `REASSEMBLY_BUDGET`.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Take one fragment from `peer`, arrived at `now`, and return the
    /// fragments of its message, in order, once all have arrived. `None`
    /// while fragments are missing, or when the fragment is discarded: its
    /// total is above `MAX_FRAGMENTS`, its index is not below its total, it
    /// was already received, its message left to make room for it, or its
    /// total differs from the first fragment's, which drops the message.
    pub(crate) fn accept(
        &mut self,
        peer: SocketAddr,
        header: &FragHeader,
        chunk: &[u8],
        now: Instant,
    ) -> Option<Vec<(u16, Vec<u8>)>> {
        if usize::from(header.total) > MAX_FRAGMENTS {
            log::warn!(
                "Discarded oversized fragmented message from {} ({} fragments)",
                peer,
                header.total
            );
            return None;
        }
        if header.index >= header.total {
            return None;
        }
        self.expire(now);
        let key = (peer, header.frag_id);
        let opening = match self.messages.get(&key) {
            Some(partial) if partial.total != header.total => {
                log::warn!(
                    "Inconsistent total for frag_id={} from {} (got {}, expected {})",
                    header.frag_id,
                    peer,
                    header.total,
                    partial.total
                );
                self.remove(&key);
                return None;
            }
            Some(partial) if partial.has(header.index) => return None,
            Some(_) => false,
            None => true,
        };

        let cost = chunk.len() + FRAGMENT_ALLOWANCE + if opening { MESSAGE_ALLOWANCE } else { 0 };
        while self.held + cost > REASSEMBLY_BUDGET {
            let Some((_, oldest)) = self.arrivals.pop_first() else {
                break;
            };
            if let Some(partial) = self.messages.remove(&oldest) {
                self.held = self.held.saturating_sub(partial.cost);
            }
            log::warn!(
                "Dropped an incomplete message from {}: reassembly is full",
                oldest.0
            );
            if oldest == key {
                return None;
            }
        }

        let partial = match self.messages.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let arrival = self.next_arrival;
                self.next_arrival += 1;
                self.arrivals.insert(arrival, key);
                entry.insert(Partial::new(header.total, arrival, now))
            }
        };
        partial.add(header.index, chunk.to_vec());
        self.held += cost;
        if !partial.is_whole() {
            return None;
        }
        let mut fragments = self.remove(&key)?.fragments;
        fragments.sort_unstable_by_key(|(index, _)| *index);
        Some(fragments)
    }

    /// Drop the messages whose first fragment arrived `REASSEMBLY_TTL` or
    /// longer before `now`.
    fn expire(&mut self, now: Instant) {
        while let Some((_, &key)) = self.arrivals.first_key_value() {
            let alive = self.messages.get(&key).is_some_and(|partial| {
                now.saturating_duration_since(partial.created_at) < REASSEMBLY_TTL
            });
            if alive {
                break;
            }
            self.arrivals.pop_first();
            if let Some(partial) = self.messages.remove(&key) {
                self.held = self.held.saturating_sub(partial.cost);
            }
        }
    }

    fn remove(&mut self, key: &(SocketAddr, u32)) -> Option<Partial> {
        let partial = self.messages.remove(key)?;
        self.arrivals.remove(&partial.arrival);
        self.held = self.held.saturating_sub(partial.cost);
        Some(partial)
    }

    #[cfg(test)]
    pub(crate) fn holds(&self, peer: SocketAddr, frag_id: u32) -> bool {
        self.messages.contains_key(&(peer, frag_id))
    }
}

pub type ReassemblyMap = Arc<Mutex<Reassembly>>;

/// Fill one reusable datagram. The caller can set the request id in the
/// first fragment's payload without modifying the shared frame.
pub(crate) fn encode_fragment_into<'a>(
    buf: &'a mut Vec<u8>,
    frag_id: u32,
    index: u16,
    total: u16,
    chunk: &[u8],
) -> &'a mut [u8] {
    buf.clear();
    buf.extend_from_slice(&FRAG_MAGIC.to_be_bytes());
    buf.extend_from_slice(&frag_id.to_be_bytes());
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(&total.to_be_bytes());
    buf.extend_from_slice(chunk);
    &mut buf[FRAG_HEADER_LEN..]
}

/// Encode a complete serialized message into one or more fragment datagrams.
pub fn encode_fragments(frag_id: u32, payload: &[u8]) -> Vec<Vec<u8>> {
    if payload.is_empty() {
        let mut buf = Vec::with_capacity(FRAG_HEADER_LEN);
        encode_fragment_into(&mut buf, frag_id, 0, 1, payload);
        return vec![buf];
    }
    let total = payload.len().div_ceil(FRAG_CHUNK_SIZE) as u16;
    let mut datagrams = Vec::with_capacity(total as usize);
    for (i, chunk) in payload.chunks(FRAG_CHUNK_SIZE).enumerate() {
        let mut buf = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
        encode_fragment_into(&mut buf, frag_id, i as u16, total, chunk);
        datagrams.push(buf);
    }
    datagrams
}

/// Parsed fragment header.
pub struct FragHeader {
    pub(crate) frag_id: u32,
    pub(crate) index: u16,
    pub(crate) total: u16,
}

/// Parse a fragment header. Returns `None` if the datagram is malformed or
/// does not carry our magic. Every fragment but the last is full: the sender
/// fills them all.
pub fn parse_fragment(data: &[u8]) -> Option<(FragHeader, &[u8])> {
    if !(FRAG_HEADER_LEN..=FRAG_HEADER_LEN + FRAG_CHUNK_SIZE).contains(&data.len()) {
        return None;
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().ok()?);
    if magic != FRAG_MAGIC {
        return None;
    }
    let frag_id = u32::from_be_bytes(data[4..8].try_into().ok()?);
    let index = u16::from_be_bytes(data[8..10].try_into().ok()?);
    let total = u16::from_be_bytes(data[10..12].try_into().ok()?);
    if total == 0 || index >= total {
        return None;
    }
    let payload = &data[FRAG_HEADER_LEN..];
    if index + 1 < total && payload.len() != FRAG_CHUNK_SIZE {
        return None;
    }
    Some((
        FragHeader {
            frag_id,
            index,
            total,
        },
        payload,
    ))
}

/// Add one fragment of a message from `peer`, and return the message once its
/// last fragment has arrived (`Reassembly::accept`). A whole message longer
/// than `MAX_MESSAGE_SIZE` is dropped. The lock on the reassembly is released
/// before the message is assembled.
pub(crate) async fn accept_fragment(
    reassembly: &ReassemblyMap,
    peer: SocketAddr,
    header: &FragHeader,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    let fragments = {
        let mut reassembly = reassembly.lock().await;
        reassembly.accept(peer, header, chunk, Instant::now())?
    };
    let len: usize = fragments.iter().map(|(_, bytes)| bytes.len()).sum();
    if len > MAX_MESSAGE_SIZE {
        log::warn!("Discarded oversized message from {} ({} bytes)", peer, len);
        return None;
    }
    let mut message = Vec::with_capacity(len);
    for (_, bytes) in fragments {
        message.extend_from_slice(&bytes);
    }
    Some(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Reassemble `datagrams` from one peer, all arriving at once.
    fn reassemble(datagrams: &[Vec<u8>]) -> Option<Vec<u8>> {
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let mut whole = None;
        for dg in datagrams {
            let (header, chunk) = parse_fragment(dg)?;
            whole = if header.total == 1 {
                Some(vec![(0, chunk.to_vec())])
            } else {
                reassembly.accept(peer(9700), &header, chunk, now)
            };
        }
        Some(whole?.into_iter().flat_map(|(_, bytes)| bytes).collect())
    }

    fn record_sized_payload() -> Vec<u8> {
        // ~6.5 KB: 12 B alg + 3309 B signature + a JSON-sized DID Document.
        (0..6500u32).map(|i| (i % 251) as u8).collect()
    }

    /// A datagram with the given header and `payload` bytes after it.
    fn datagram(frag_id: u32, index: u16, total: u16, payload: usize) -> Vec<u8> {
        let mut dg = FRAG_MAGIC.to_be_bytes().to_vec();
        dg.extend_from_slice(&frag_id.to_be_bytes());
        dg.extend_from_slice(&index.to_be_bytes());
        dg.extend_from_slice(&total.to_be_bytes());
        dg.resize(FRAG_HEADER_LEN + payload, 0);
        dg
    }

    /// What one fragment of `len` bytes that opens a message costs.
    fn opening_cost(len: usize) -> usize {
        len + FRAGMENT_ALLOWANCE + MESSAGE_ALLOWANCE
    }

    fn accept(
        reassembly: &mut Reassembly,
        from: SocketAddr,
        dg: &[u8],
        now: Instant,
    ) -> Option<Vec<(u16, Vec<u8>)>> {
        let (header, chunk) = parse_fragment(dg).expect("a well-formed fragment");
        reassembly.accept(from, &header, chunk, now)
    }

    #[test]
    fn single_fragment_round_trip() {
        let payload = b"small payload".to_vec();
        let dgs = encode_fragments(7, &payload);
        assert_eq!(dgs.len(), 1);
        assert_eq!(reassemble(&dgs), Some(payload));
    }

    #[test]
    fn record_round_trip_byte_identical() {
        let payload = record_sized_payload();
        let dgs = encode_fragments(42, &payload);
        assert!(dgs.len() > 1, "a 6 KB record must span multiple fragments");
        assert_eq!(dgs.len(), payload.len().div_ceil(FRAG_CHUNK_SIZE));
        assert_eq!(reassemble(&dgs), Some(payload));
    }

    #[test]
    fn reassembles_out_of_order() {
        let payload = record_sized_payload();
        let mut dgs = encode_fragments(1, &payload);
        dgs.reverse(); // deliver last fragment first
        assert_eq!(reassemble(&dgs), Some(payload));
    }

    #[test]
    fn duplicate_fragments_are_tolerated() {
        let payload = record_sized_payload();
        let dgs = encode_fragments(9, &payload);
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        accept(&mut reassembly, peer(9700), &dgs[0], now);
        let held = reassembly.held();
        assert_eq!(accept(&mut reassembly, peer(9700), &dgs[0], now), None);
        assert_eq!(reassembly.held(), held, "a copy costs nothing more");
        let mut with_dup = vec![dgs[0].clone()];
        with_dup.extend(dgs.iter().cloned());
        assert_eq!(reassemble(&with_dup), Some(payload));
    }

    #[test]
    fn inconsistent_total_fails_clean() {
        // Two fragments sharing a frag_id but disagreeing on `total`.
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let two = encode_fragments(5, &vec![1; FRAG_CHUNK_SIZE + 1]);
        let three = encode_fragments(5, &vec![2; 2 * FRAG_CHUNK_SIZE + 1]);
        assert_eq!(accept(&mut reassembly, peer(9700), &two[0], now), None);
        assert_eq!(accept(&mut reassembly, peer(9700), &three[1], now), None);
        // Must drop the message, never emit a corrupted record.
        assert!(reassembly.is_empty());
        assert_eq!(reassembly.held(), 0);
    }

    #[test]
    fn a_fragment_past_its_total_is_refused() {
        let mut reassembly = Reassembly::default();
        let header = FragHeader {
            frag_id: 1,
            index: 5,
            total: 3,
        };
        assert_eq!(
            reassembly.accept(peer(9700), &header, &[0; 10], Instant::now()),
            None
        );
        assert!(reassembly.is_empty());
    }

    #[test]
    fn parse_rejects_bad_magic() {
        let mut bad = vec![0xDE, 0xAD, 0xBE, 0xEF];
        bad.extend_from_slice(&[0u8; 8]);
        assert!(parse_fragment(&bad).is_none());
    }

    #[test]
    fn parse_rejects_truncated_header() {
        assert!(parse_fragment(&[0x4B, 0x41, 0x44]).is_none());
    }

    #[test]
    fn parse_rejects_index_ge_total() {
        assert!(parse_fragment(&datagram(0, 2, 2, 0)).is_none());
    }

    #[test]
    fn parse_enforces_chunk_size_for_single_and_multi_fragment_messages() {
        let single = encode_fragments(11, &vec![0; FRAG_CHUNK_SIZE])
            .into_iter()
            .next()
            .unwrap();
        assert!(parse_fragment(&single).is_some());

        let mut oversized_single = single;
        oversized_single.push(0);
        assert!(parse_fragment(&oversized_single).is_none());

        let multi = encode_fragments(12, &vec![0; FRAG_CHUNK_SIZE + 1])
            .into_iter()
            .next()
            .unwrap();
        assert!(parse_fragment(&multi).is_some());

        let mut oversized_multi = multi;
        oversized_multi.push(0);
        assert!(parse_fragment(&oversized_multi).is_none());
    }

    /// The sender fills every fragment but the last, so a shorter one is
    /// refused: the 12-byte header alone, or one byte short. The last may be
    /// short.
    #[test]
    fn a_fragment_that_is_not_the_last_must_be_full() {
        assert!(parse_fragment(&datagram(1, 0, 188, 0)).is_none());
        assert!(parse_fragment(&datagram(1, 0, 2, FRAG_CHUNK_SIZE - 1)).is_none());
        assert!(parse_fragment(&datagram(1, 0, 2, FRAG_CHUNK_SIZE)).is_some());
        assert!(parse_fragment(&datagram(1, 1, 2, 1)).is_some());
    }

    /// A fragment announcing a message of `MAX_FRAGMENTS` fragments costs
    /// its own bytes, not the 256 KiB it announces, which any sender can
    /// make up.
    #[test]
    fn a_message_costs_the_fragments_that_arrived_not_the_total_it_announces() {
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let first = datagram(1, 0, MAX_FRAGMENTS as u16, FRAG_CHUNK_SIZE);
        assert_eq!(accept(&mut reassembly, peer(9700), &first, now), None);
        assert_eq!(reassembly.held(), opening_cost(FRAG_CHUNK_SIZE));
        let last = datagram(2, MAX_FRAGMENTS as u16 - 1, MAX_FRAGMENTS as u16, 1);
        assert_eq!(accept(&mut reassembly, peer(9700), &last, now), None);
        assert_eq!(
            reassembly.held(),
            opening_cost(FRAG_CHUNK_SIZE) + opening_cost(1)
        );
    }

    /// With the budget full, a new message gets in and the oldest leave,
    /// whoever sent them: here a peer that opened messages and never
    /// completed them.
    #[test]
    fn a_full_reassembly_lets_the_new_message_in_and_the_oldest_out() {
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let opened = REASSEMBLY_BUDGET / opening_cost(1);
        for frag_id in 0..opened as u32 {
            let last = datagram(frag_id, 1, 2, 1);
            accept(&mut reassembly, peer(9001), &last, now);
        }
        assert_eq!(reassembly.len(), opened);

        let record = record_sized_payload();
        let mut whole = None;
        for dg in encode_fragments(7, &record) {
            whole = accept(&mut reassembly, peer(9700), &dg, now);
        }
        let whole: Vec<u8> = whole
            .expect("the new message is reassembled")
            .into_iter()
            .flat_map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(whole, record);
        assert!(reassembly.held() <= REASSEMBLY_BUDGET);
        assert!(!reassembly.holds(peer(9001), 0), "the oldest left");
        assert!(reassembly.holds(peer(9001), opened as u32 - 1));
    }

    /// A fragment of the oldest message, when the budget is full, makes its
    /// own message leave: a message cannot hold its place by growing.
    #[test]
    fn the_oldest_message_cannot_grow_into_a_full_reassembly() {
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let oldest = encode_fragments(0, &vec![1; 3 * FRAG_CHUNK_SIZE]);
        accept(&mut reassembly, peer(9700), &oldest[0], now);
        let mut frag_id = 1;
        while reassembly.held() + FRAG_CHUNK_SIZE + FRAGMENT_ALLOWANCE <= REASSEMBLY_BUDGET {
            accept(
                &mut reassembly,
                peer(9001),
                &datagram(frag_id, 1, 2, 1),
                now,
            );
            frag_id += 1;
        }
        assert_eq!(accept(&mut reassembly, peer(9700), &oldest[1], now), None);
        assert!(!reassembly.holds(peer(9700), 0));
    }

    /// The bytes held come back when messages end: whole, dropped for an
    /// inconsistent total, left to make room, or expired.
    #[test]
    fn the_bytes_held_come_back_whenever_a_message_ends() {
        let mut reassembly = Reassembly::default();
        let start = Instant::now();
        for dg in encode_fragments(1, &record_sized_payload()) {
            accept(&mut reassembly, peer(9700), &dg, start);
        }
        assert_eq!(reassembly.held(), 0);

        let two = encode_fragments(2, &vec![1; FRAG_CHUNK_SIZE + 1]);
        let three = encode_fragments(2, &vec![1; 2 * FRAG_CHUNK_SIZE + 1]);
        accept(&mut reassembly, peer(9700), &two[0], start);
        accept(&mut reassembly, peer(9700), &three[0], start);
        assert_eq!(reassembly.held(), 0);

        let mut frag_id = 3;
        while reassembly.held() + opening_cost(1) <= REASSEMBLY_BUDGET {
            accept(
                &mut reassembly,
                peer(9001),
                &datagram(frag_id, 1, 2, 1),
                start,
            );
            frag_id += 1;
        }
        accept(
            &mut reassembly,
            peer(9001),
            &datagram(frag_id, 1, 2, 1),
            start,
        );
        assert_eq!(reassembly.held(), reassembly.len() * opening_cost(1));

        let later = start + REASSEMBLY_TTL;
        assert_eq!(accept(&mut reassembly, peer(9700), &two[0], later), None);
        assert_eq!(reassembly.len(), 1, "every older message expired");
        assert_eq!(reassembly.held(), opening_cost(FRAG_CHUNK_SIZE));
    }

    /// A message stays until `REASSEMBLY_TTL` after its first fragment.
    #[test]
    fn a_message_expires_ten_seconds_after_its_first_fragment() {
        let mut reassembly = Reassembly::default();
        let start = Instant::now();
        let record = encode_fragments(1, &record_sized_payload());
        accept(&mut reassembly, peer(9700), &record[0], start);
        let other = encode_fragments(2, &record_sized_payload());
        let just_before = start + REASSEMBLY_TTL - Duration::from_millis(1);
        accept(&mut reassembly, peer(9701), &other[0], just_before);
        assert!(reassembly.holds(peer(9700), 1));
        accept(
            &mut reassembly,
            peer(9701),
            &other[1],
            start + REASSEMBLY_TTL,
        );
        assert!(!reassembly.holds(peer(9700), 1));
        assert!(reassembly.holds(peer(9701), 2));
    }

    /// A gateway reads 64 DIDs at once and asks `alpha` = 5 holders for
    /// each: 320 answers carrying a record, from 127 nodes, their fragments
    /// mixed. Every answer is reassembled. With 64 messages in all and 8 per
    /// peer, a gateway asking 3 holders lost reads.
    #[test]
    fn the_answers_to_64_reads_from_5_holders_each_all_arrive() {
        let mut reassembly = Reassembly::default();
        let now = Instant::now();
        let record = record_sized_payload();
        let answers: Vec<(SocketAddr, Vec<Vec<u8>>)> = (0..320u32)
            .map(|answer| {
                let holder = peer(10_000 + (answer % 127) as u16);
                (holder, encode_fragments(answer, &record))
            })
            .collect();
        let mut whole = 0;
        for index in 0..answers[0].1.len() {
            for (holder, fragments) in &answers {
                if let Some(fragments) = accept(&mut reassembly, *holder, &fragments[index], now) {
                    let bytes: Vec<u8> = fragments.into_iter().flat_map(|(_, b)| b).collect();
                    assert_eq!(bytes, record);
                    whole += 1;
                }
            }
        }
        assert_eq!(whole, 320);
        assert!(reassembly.is_empty());
        assert_eq!(reassembly.held(), 0);
    }

    /// Deliver `datagrams` from `peer` as the receiver does, and return the
    /// message once whole.
    async fn deliver(map: &ReassemblyMap, datagrams: &[Vec<u8>]) -> Option<Vec<u8>> {
        let mut message = None;
        for datagram in datagrams {
            let (header, chunk) = parse_fragment(datagram)?;
            message = accept_fragment(map, peer(9700), &header, chunk).await;
        }
        message
    }

    /// Every message the sender lets through, up to `MAX_MESSAGE_SIZE`
    /// bytes, is reassembled, whatever the length of its last fragment.
    /// Counted as full, those fragments made the receiver drop messages of
    /// 261 801 to 262 144 bytes. A message with more fragments, or longer
    /// once whole, is dropped.
    #[tokio::test]
    async fn every_message_the_sender_lets_through_is_reassembled() {
        let map: ReassemblyMap = Arc::default();
        let full = (MAX_MESSAGE_SIZE / FRAG_CHUNK_SIZE) * FRAG_CHUNK_SIZE;
        for (id, len) in [(1, full), (2, full + 1), (3, MAX_MESSAGE_SIZE)] {
            let message = vec![7u8; len];
            let datagrams = encode_fragments(id, &message);
            assert_eq!(deliver(&map, &datagrams).await, Some(message), "{len}");
        }

        let too_many = encode_fragments(4, &vec![7u8; MAX_FRAGMENTS * FRAG_CHUNK_SIZE + 1]);
        assert_eq!(deliver(&map, &too_many[..1]).await, None);
        assert!(
            map.lock().await.is_empty(),
            "no entry for a message too long"
        );

        // A sender that fills the last fragment too goes past the limit.
        let too_long = encode_fragments(5, &vec![7u8; MAX_FRAGMENTS * FRAG_CHUNK_SIZE]);
        assert_eq!(too_long.len(), MAX_FRAGMENTS);
        assert_eq!(deliver(&map, &too_long).await, None);
        assert!(map.lock().await.is_empty());
        assert_eq!(map.lock().await.held(), 0);
    }
}
