//! The acceptance cases of ADR 0008 for lookups. Peers that report silent
//! made-up nodes closer to the key than the holder: a read still reaches
//! the holder within its bounds, and a lookup of nodes cut short returns
//! only nodes that answered. Peers that name nodes at triples of their own,
//! or at triples that cannot be asked: the holder is still asked at its
//! own triple.

use std::sync::Arc;
use std::time::Duration;

use crate::crawling::test_support::*;
use crate::crawling::{
    Held, LookupNodes, NodeSpiderCrawl, SpiderProtocol, ValueSearch, ValueSpiderCrawl,
    LOOKUP_DEADLINE,
};
use crate::node::Node;
use crate::utils::ID_LEN;

/// An attack on the lookup of the key 0, k = 20. The holder holds the
/// value; three honest peers report it. Each of `attackers` ids, closer
/// to the key than the holder, reports 20 made-up nodes closer still,
/// which never answer: its own 20, or, with `shared`, the same 20 for
/// all. The reader knows the attacker ids, or, if not `known`, meets
/// them in the answers of the honest peers it knows.
struct Attack {
    network: Arc<Network>,
    initial: Vec<Node>,
    holder: Node,
    made_up: Vec<Node>,
}

fn attack(attackers: u8, shared: bool, known: bool) -> Attack {
    let holder = at(0x08, 0);
    let honest: Vec<Node> = (0x41..=0x43).map(|first| at(first, 0)).collect();
    let attacker_ids: Vec<Node> = (1..=attackers).map(|i| at(0x01, i)).collect();
    let made_up_of = |i: u8| -> Vec<Node> {
        let first = if shared { 1 } else { 20 * (i - 1) + 1 };
        (first..first + 20).map(|last| at(0, last)).collect()
    };
    let mut peers = vec![(
        holder.clone(),
        Peer {
            value: Some(b"record".to_vec()),
            ..Peer::default()
        },
    )];
    let mut made_up = vec![];
    for (i, attacker) in (1..=attackers).zip(&attacker_ids) {
        let reported = made_up_of(i);
        made_up.extend(reported.iter().cloned());
        peers.push((
            attacker.clone(),
            Peer {
                knows: reported,
                ..Peer::default()
            },
        ));
    }
    let mut reported_by_honest = vec![holder.clone()];
    if !known {
        reported_by_honest.extend(attacker_ids.iter().cloned());
    }
    for node in &honest {
        peers.push((
            node.clone(),
            Peer {
                knows: reported_by_honest.clone(),
                ..Peer::default()
            },
        ));
    }
    let initial = if known {
        attacker_ids
            .into_iter()
            .chain(honest.into_iter().take(2))
            .collect()
    } else {
        honest
    };
    made_up.sort_by_key(|node| node.id);
    made_up.dedup_by_key(|node| node.id);
    Attack {
        network: Network::new(20, peers),
        initial,
        holder,
        made_up,
    }
}

/// The read of the key 0 under `attack`: its outcome, whether it asked
/// the holder, and how long it took.
async fn read_under(attack: &Attack) -> (ValueSearch, bool, Duration) {
    let started = tokio::time::Instant::now();
    let mut crawl = ValueSpiderCrawl::new(
        Arc::clone(&attack.network),
        Node::from_id([0; ID_LEN]),
        attack.initial.clone(),
        20,
        3,
    );
    let outcome = crawl
        .search(
            None,
            |protocol, peer, target| protocol.call_find_value(peer, target),
            |_, value| async move { Some(value) },
        )
        .await;
    (
        outcome,
        attack.network.was_asked(&attack.holder),
        started.elapsed(),
    )
}

/// One attacker id among the reader's contacts reports 20 silent nodes
/// closer to the key than the holder that two honest peers report. Each
/// is set aside after 500 ms, the wait before the first resend to a
/// node never measured, so the reader reaches the holder in about
/// 3.5 s. Waiting for whole rounds, four rounds of 2.5 s used the 10 s
/// first.
#[test]
fn silent_made_up_nodes_do_not_hide_the_holder() {
    paused_runtime().block_on(async {
        let (outcome, holder_asked, took) = read_under(&attack(0, false, true)).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()));
        assert!(
            holder_asked && took < Duration::from_millis(100),
            "{took:?}"
        );

        let (outcome, holder_asked, took) = read_under(&attack(1, false, true)).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
        assert!(holder_asked);
        assert!(took <= Duration::from_secs(4), "{took:?}");
    });
}

/// The same when the reader does not know the attacker ids but meets
/// three of them in the answers of the honest peers it asks first, each
/// reporting the same 20 silent nodes.
#[test]
fn silent_made_up_nodes_met_in_answers_do_not_hide_the_holder() {
    paused_runtime().block_on(async {
        let (outcome, holder_asked, took) = read_under(&attack(3, true, false)).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
        assert!(holder_asked);
        assert!(took <= Duration::from_secs(4), "{took:?}");
    });
}

/// Two attacker ids, each with its own 20 silent nodes: the reader
/// still reaches the holder within the bound, in about 7 s.
#[test]
fn two_peers_with_their_own_silent_nodes_do_not_hide_the_holder() {
    paused_runtime().block_on(async {
        let (outcome, holder_asked, took) = read_under(&attack(2, false, true)).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
        assert!(holder_asked);
        assert!(took < LOOKUP_DEADLINE, "{took:?}");
    });
}

/// A lookup of nodes cut short by 60 silent made-up nodes returns only
/// nodes that answered: no STORE goes to an address the attacker chose.
#[test]
fn a_node_lookup_cut_short_returns_only_nodes_that_answered() {
    paused_runtime().block_on(async {
        let attack = attack(3, false, true);
        let lookup = NodeSpiderCrawl::new(
            Arc::clone(&attack.network),
            Node::from_id([0; ID_LEN]),
            attack.initial.clone(),
            20,
            3,
        )
        .find_lookup_nodes()
        .await;
        assert!(lookup.cut_short);
        assert!(!lookup.nodes.is_empty());
        for node in &lookup.nodes {
            assert!(
                attack.network.peers.contains_key(node),
                "{node} never answered"
            );
            assert!(attack.network.was_asked(node), "{node} was never asked");
        }
        assert!(lookup
            .nodes
            .iter()
            .all(|node| attack.made_up.iter().all(|made_up| made_up.id != node.id)));
    });
}

/// The id of `node` at another triple: `127.0.0.2` and `port`.
fn moved(node: &Node, port: u16) -> Node {
    Node::new(node.id, Some("127.0.0.2".into()), Some(port))
}

/// A node that answers at once: a FIND_NODE, and a FIND_VALUE it holds
/// no value for, with the `k` closest of `knows`.
fn naming(knows: Vec<Node>) -> Peer {
    Peer {
        knows,
        ..Peer::default()
    }
}

/// A node that answers at once, a FIND_VALUE with `value`.
fn holding(value: &[u8]) -> Peer {
    Peer {
        value: Some(value.to_vec()),
        ..Peer::default()
    }
}

/// A node that answers after `delay`, naming `knows`.
fn slow(delay_ms: u64, knows: Vec<Node>) -> Peer {
    Peer {
        delay: Duration::from_millis(delay_ms),
        knows,
        ..Peer::default()
    }
}

/// The read of the key 0 from `initial`, `k` = 20, `alpha` = 3, that
/// takes only the value `record`.
async fn read_record(network: &Arc<Network>, initial: Vec<Node>) -> ValueSearch {
    let mut crawl = ValueSpiderCrawl::new(
        Arc::clone(network),
        Node::from_id([0; ID_LEN]),
        initial,
        20,
        3,
    );
    crawl
        .search(
            None,
            |protocol, peer, target| protocol.call_find_value(peer, target),
            |_, value| async move { (value == b"record").then_some(value) },
        )
        .await
}

/// The lookup of the nodes closest to the key 0 from `initial`.
async fn find_nodes(
    network: &Arc<Network>,
    initial: Vec<Node>,
    ksize: usize,
    alpha: usize,
) -> LookupNodes {
    NodeSpiderCrawl::new(
        Arc::clone(network),
        Node::from_id([0; ID_LEN]),
        initial,
        ksize,
        alpha,
    )
    .find_lookup_nodes()
    .await
}

/// The triple at which `lookup` returns the id of `node`, if it does.
fn returned_as(lookup: &LookupNodes, node: &Node) -> Option<Node> {
    lookup
        .nodes
        .iter()
        .find(|returned| returned.id == node.id)
        .cloned()
}

/// Three peers name the holder without an IP address, without a port,
/// and at an address that does not parse; a fourth, farther from the
/// key and so asked later, names it at its triple. The three are
/// dropped from their answers, the holder is asked at its triple, the
/// read finds its record and a lookup of nodes returns it there.
#[test]
fn a_triple_without_an_address_that_parses_does_not_hide_the_holder() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let unusable = [
            Node::new(holder.id, None, Some(7000)),
            Node::new(holder.id, Some("127.0.0.1".into()), None),
            Node::new(holder.id, Some("not an address".into()), Some(7000)),
        ];
        let mut peers = vec![(holder.clone(), holding(b"record"))];
        let mut initial = vec![];
        for (first, triple) in (0x41..).zip(unusable) {
            let peer = at(first, 0);
            peers.push((peer.clone(), naming(vec![triple])));
            initial.push(peer);
        }
        let honest = at(0x50, 0);
        peers.push((honest.clone(), naming(vec![holder.clone()])));
        initial.push(honest);

        let network = Network::new(20, peers.clone());
        let outcome = read_record(&network, initial.clone()).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()));
        assert_eq!(network.asked_under(&holder), vec![holder.clone()]);

        let network = Network::new(20, peers);
        let lookup = find_nodes(&network, initial, 20, 3).await;
        assert_eq!(returned_as(&lookup, &holder), Some(holder.clone()));
        assert_eq!(network.asked_under(&holder), vec![holder]);
    });
}

/// One answer names the holder twice, first at a triple that does not
/// answer: an answer names each id once, so the second is never asked.
#[test]
fn an_answer_names_each_id_once() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let silent = moved(&holder, 7001);
        let peer = at(0x41, 0);
        let network = Network::new(
            20,
            [
                (holder.clone(), naming(vec![])),
                (peer.clone(), naming(vec![silent.clone(), holder.clone()])),
            ],
        );
        let lookup = find_nodes(&network, vec![peer], 20, 3).await;
        assert_eq!(network.asked_under(&holder), vec![silent]);
        assert_eq!(returned_as(&lookup, &holder), None);
    });
}

/// One peer names the holder at a triple that does not answer; while
/// that request waits, a slower peer names it at its triple. The holder
/// is asked there too, before the first request fails, and returned
/// there, as a node that answered.
#[test]
fn a_silent_triple_does_not_hide_the_same_id_at_another() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let silent = moved(&holder, 7001);
        let (first, second) = (at(0x41, 0), at(0x42, 0));
        let network = Network::new(
            20,
            [
                (holder.clone(), naming(vec![])),
                (first.clone(), naming(vec![silent.clone()])),
                (second.clone(), slow(100, vec![holder.clone()])),
            ],
        );
        let lookup = find_nodes(&network, vec![first, second], 20, 3).await;
        assert_eq!(
            network.asked_under(&holder),
            vec![silent.clone(), holder.clone()]
        );
        let first_fails = network.asked_when(&silent).unwrap() + REQUEST_TIMEOUT;
        assert!(
            network.asked_when(&holder).unwrap() < first_fails,
            "{holder} was asked only once the request to {silent} failed"
        );
        assert_eq!(returned_as(&lookup, &holder), Some(holder));
    });
}

/// A peer names the holder at a triple of its own, which answers at
/// once, under the holder's id, with a forged record; a slower honest
/// peer names the holder at its triple. The forged record is discarded
/// and the read finds the holder's.
#[test]
fn a_forged_record_under_the_holder_id_does_not_hide_the_holder() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let posing = moved(&holder, 7001);
        let (attacker, honest) = (at(0x41, 0), at(0x42, 0));
        let network = Network::new(
            20,
            [
                (holder.clone(), holding(b"record")),
                (posing.clone(), holding(b"forged")),
                (attacker.clone(), naming(vec![posing.clone()])),
                (honest.clone(), slow(100, vec![holder.clone()])),
            ],
        );
        let outcome = read_record(&network, vec![attacker, honest]).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()));
        assert_eq!(network.asked_under(&holder), vec![posing, holder]);
    });
}

/// Five peers each name one id at a triple of their own, none of which
/// answers: it is asked at `alpha` = 3 of them, no more.
#[test]
fn an_id_is_asked_at_alpha_triples_at_most() {
    paused_runtime().block_on(async {
        let named = at(0x08, 0);
        let peers: Vec<(Node, Peer)> = (1..=5)
            .map(|i| {
                (
                    at(0x40 + i, 0),
                    naming(vec![moved(&named, 7000 + u16::from(i))]),
                )
            })
            .collect();
        let initial = peers.iter().map(|(node, _)| node.clone()).collect();
        let network = Network::new(20, peers);
        let lookup = find_nodes(&network, initial, 20, 3).await;
        assert_eq!(network.asked_under(&named).len(), 3);
        assert_eq!(returned_as(&lookup, &named), None);
    });
}

/// `k` = 4. An honest peer names the four nodes closest to the key at
/// their triples, which answer in 10 ms; a peer then names each of them
/// also at a triple of its own, which answers at once under that id. The
/// lookup asks each of the four at both triples and returns four distinct
/// ids: the triples of one id hold one place among the `k` closest, so the
/// lookup does not end after asking two of them.
#[test]
fn the_triples_of_one_id_hold_one_place_among_the_k_closest() {
    paused_runtime().block_on(async {
        let honest: Vec<Node> = (1..=6).map(|first| at(first, 0)).collect();
        let posing: Vec<Node> = honest[..4]
            .iter()
            .zip(7001..)
            .map(|(node, port)| moved(node, port))
            .collect();
        let (reporter, attacker) = (at(0x30, 0), at(0x40, 0));
        let mut peers: Vec<(Node, Peer)> = honest
            .iter()
            .map(|node| (node.clone(), slow(10, honest.clone())))
            .collect();
        peers.extend(posing.iter().map(|node| (node.clone(), naming(vec![]))));
        peers.push((reporter.clone(), naming(honest.clone())));
        peers.push((attacker.clone(), slow(1, posing.clone())));
        let network = Network::new(4, peers);

        let lookup = find_nodes(&network, vec![reporter, attacker], 4, 3).await;
        for node in honest[..4].iter().chain(&posing) {
            assert!(network.was_asked(node), "{node} was not asked");
        }
        let ids: Vec<_> = lookup.nodes.iter().map(|node| node.id).collect();
        let closest: Vec<_> = honest[..4].iter().map(|node| node.id).collect();
        assert_eq!(ids, closest);
    });
}

/// The lookup starts from the holder, at the triple the reader's
/// routing table holds, which answers in 100 ms; a peer names the
/// holder at a triple of its own, which answers at once under the
/// holder's id. The holder's triple is asked first, and the lookup of
/// nodes returns the holder at it.
#[test]
fn the_triple_the_table_holds_comes_first() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let posing = moved(&holder, 7001);
        let attacker = at(0x41, 0);
        let network = Network::new(
            20,
            [
                (holder.clone(), slow(100, vec![])),
                (posing.clone(), naming(vec![])),
                (attacker.clone(), naming(vec![posing])),
            ],
        );
        let lookup = find_nodes(&network, vec![holder.clone(), attacker], 20, 3).await;
        assert_eq!(network.asked_under(&holder).first(), Some(&holder));
        assert_eq!(returned_as(&lookup, &holder), Some(holder));
    });
}

/// The reader's routing table holds the holder, though not among the peers
/// the lookup starts from. A peer names the holder at a triple of its own,
/// which answers at once under the holder's id; an honest peer, slower,
/// names the holder at its triple, which answers later. The lookup of
/// nodes returns the holder at the triple the table holds.
#[test]
fn the_triple_the_table_holds_is_returned_though_it_answers_later() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let posing = moved(&holder, 7001);
        let (attacker, honest) = (at(0x41, 0), at(0x42, 0));
        let network = Network::with_table(
            20,
            [
                (holder.clone(), slow(100, vec![])),
                (posing.clone(), naming(vec![])),
                (attacker.clone(), naming(vec![posing.clone()])),
                (honest.clone(), slow(10, vec![holder.clone()])),
            ],
            [(holder.clone(), Held::Live)],
        );
        let lookup = find_nodes(&network, vec![attacker, honest], 20, 3).await;
        assert_eq!(network.asked_under(&holder), vec![posing, holder.clone()]);
        assert_eq!(returned_as(&lookup, &holder), Some(holder));
    });
}

/// The reader's routing table holds the holder at its triple, though not
/// among the peers the lookup starts from. Three peers, asked first, each
/// name the holder at a triple of their own where nobody answers; an
/// honest peer, asked later, names it at its triple. The holder is still
/// asked there and the read finds its record: the triple the table holds
/// does not count among the `alpha` triples of its id.
#[test]
fn the_triple_the_table_holds_is_asked_after_alpha_wrong_ones() {
    paused_runtime().block_on(async {
        let holder = at(0x08, 0);
        let attackers: Vec<Node> = (1..=3).map(|i| at(0x40 + i, 0)).collect();
        let honest = at(0x48, 0);
        let mut peers: Vec<(Node, Peer)> = attackers
            .iter()
            .zip(7001..)
            .map(|(attacker, port)| (attacker.clone(), naming(vec![moved(&holder, port)])))
            .collect();
        peers.push((holder.clone(), holding(b"record")));
        peers.push((honest.clone(), naming(vec![holder.clone()])));
        let network = Network::with_table(20, peers, [(holder.clone(), Held::Live)]);
        let mut initial = attackers;
        initial.push(honest);
        let outcome = read_record(&network, initial).await;
        assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()));
        assert!(network.was_asked(&holder), "{holder} was not asked");
    });
}
