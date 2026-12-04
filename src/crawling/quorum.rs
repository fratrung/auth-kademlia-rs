//! The quorum read of the Status List: a byte-identical value with a
//! strict majority, asked in rounds (`rounds.rs`).

use std::collections::HashMap;

use crate::utils::ID_LEN;

use super::{RPCFindResponse, SpiderProtocol, ValueSpiderCrawl};

/// Return the unique value that has a strict majority, provided it also meets
/// `minimum_votes`. Values are compared byte-for-byte, so no signature work is
/// performed until the caller verifies the selected winner.
fn strict_quorum_value(values: &[Vec<u8>], minimum_votes: usize) -> Option<Vec<u8>> {
    let mut counts: HashMap<&[u8], usize> = HashMap::new();
    for value in values {
        *counts.entry(value.as_slice()).or_insert(0) += 1;
    }

    let required = minimum_votes.max(values.len() / 2 + 1);
    let highest = counts.values().copied().max()?;
    if highest < required {
        return None;
    }

    let mut winners = counts
        .into_iter()
        .filter(|(_, count)| *count == highest)
        .map(|(value, _)| value.to_vec());
    let winner = winners.next()?;
    if winners.next().is_some() {
        return None;
    }
    Some(winner)
}

impl<P: SpiderProtocol + 'static> ValueSpiderCrawl<P> {
    /// Iteratively discover closer peers and return a byte-identical value only
    /// when it has a strict quorum. At most `maximum_votes` record responses are
    /// collected; peers returning only closer-node lists do not consume a vote.
    /// `initial_values` lets the caller include a local status-list copy. Only
    /// the selected winner is returned for signature checking.
    ///
    /// It asks in rounds, each of at most the votes still missing: without
    /// rounds the answers that come first would be the votes, which is to be
    /// decided with the version of the Status List.
    pub async fn find_quorum(
        mut self,
        initial_values: Vec<Vec<u8>>,
        minimum_votes: usize,
        maximum_votes: usize,
    ) -> Option<Vec<u8>> {
        let mut found_values = initial_values;

        loop {
            if let Some(value) = strict_quorum_value(&found_values, minimum_votes) {
                return Some(value);
            }

            let remaining_votes = maximum_votes.saturating_sub(found_values.len());
            if remaining_votes == 0 || !self.base.more_to_ask() {
                break;
            }

            let responses = self
                .base
                .find_round_limited(remaining_votes, |proto, peer, node| async move {
                    proto.call_find_value(peer, node).await
                })
                .await;

            let mut to_remove: Vec<[u8; ID_LEN]> = vec![];
            for (peer_id, raw) in &responses {
                let response = RPCFindResponse::new(raw.clone());
                if !response.happened() {
                    to_remove.push(*peer_id);
                    continue;
                }
                self.base.answered.insert(*peer_id);
                if let Some(value) = response.get_value() {
                    found_values.push(value);
                } else {
                    self.base.add_reported(response.get_node_list()).await;
                }
            }
            self.base.remove_failed(to_remove);
        }

        if !found_values.is_empty() {
            log::warn!(
                "No strict value quorum for key {:?} after {} record responses",
                self.base.node.long_id,
                found_values.len()
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::strict_quorum_value;

    #[test]
    fn two_of_three_selects_the_majority() {
        let values = vec![b"v1".to_vec(), b"v2".to_vec(), b"v2".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), Some(b"v2".to_vec()));
    }

    #[test]
    fn three_distinct_values_have_no_quorum() {
        let values = vec![b"v1".to_vec(), b"v2".to_vec(), b"v3".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), None);
    }

    #[test]
    fn one_response_cannot_satisfy_two_vote_quorum() {
        let values = vec![b"v1".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), None);
    }

    #[test]
    fn tied_groups_are_not_selected() {
        let values = vec![
            b"v1".to_vec(),
            b"v1".to_vec(),
            b"v2".to_vec(),
            b"v2".to_vec(),
        ];
        assert_eq!(strict_quorum_value(&values, 2), None);
    }
}
