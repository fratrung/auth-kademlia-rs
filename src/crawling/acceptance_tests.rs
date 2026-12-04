//! Lookups against peers that report silent made-up nodes closer to the
//! key than the holder (ADR 0008): a read still reaches the holder within
//! its bounds, and a lookup of nodes cut short returns only nodes that
//! answered.

use std::sync::Arc;
use std::time::Duration;

use crate::crawling::test_support::*;
use crate::crawling::{
    NodeSpiderCrawl, SpiderProtocol, ValueSearch, ValueSpiderCrawl, LOOKUP_DEADLINE,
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
                attack.network.peers.contains_key(&node.id),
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
