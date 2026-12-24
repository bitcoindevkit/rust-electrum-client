// SPDX-License-Identifier: MIT OR Apache-2.0

//! Utilities helping to handle Electrum-related data.

use crate::types::GetMerkleRes;
use bitcoin::hash_types::TxMerkleNode;
use bitcoin::hashes::sha256d::Hash as Sha256d;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::Txid;

/// Verifies a Merkle inclusion proof as retrieved via [`transaction_get_merkle`] for a transaction with the
/// given `txid` and `merkle_root` as included in the [`BlockHeader`].
///
/// Returns `true` if the transaction is included in the corresponding block at position
/// `merkle_res.pos`, and `false` otherwise.
///
/// [`transaction_get_merkle`]: crate::ElectrumApi::transaction_get_merkle
/// [`BlockHeader`]: bitcoin::block::Header
pub fn validate_merkle_proof(
    txid: &Txid,
    merkle_root: &TxMerkleNode,
    merkle_res: &GetMerkleRes,
) -> bool {
    let mut index = merkle_res.pos;
    let mut cur = txid.to_raw_hash();
    for mut bytes in merkle_res.merkle.iter().cloned() {
        bytes.reverse();
        let next_hash = Sha256d::from_byte_array(bytes);

        // In a level with an odd number of nodes, the last node is paired with a copy of itself.
        // A right-hand node equal to its left sibling is that copy, which is not a real position.
        if index % 2 == 1 && next_hash == cur {
            return false;
        }

        cur = Sha256d::from_engine({
            let mut engine = Sha256d::engine();
            if index % 2 == 0 {
                engine.input(cur.as_ref());
                engine.input(next_hash.as_ref());
            } else {
                engine.input(next_hash.as_ref());
                engine.input(cur.as_ref());
            };
            engine
        });
        index /= 2;
    }

    // Every bit of `pos` must be consumed by the branch, otherwise `pos` is out of range.
    index == 0 && cur == merkle_root.to_raw_hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_pair(left: Sha256d, right: Sha256d) -> Sha256d {
        let mut engine = Sha256d::engine();
        engine.input(left.as_ref());
        engine.input(right.as_ref());
        Sha256d::from_engine(engine)
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    /// Builds the merkle root of `txids` and the electrum `GetMerkleRes` branch for `index`.
    fn proof(txids: &[Txid], index: usize) -> (TxMerkleNode, Vec<[u8; 32]>) {
        let mut level: Vec<Sha256d> = txids.iter().map(|t| t.to_raw_hash()).collect();
        let mut branch = Vec::new();
        let mut i = index;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            let mut bytes = level[i ^ 1].to_byte_array();
            bytes.reverse();
            branch.push(bytes);
            level = level
                .chunks(2)
                .map(|pair| hash_pair(pair[0], pair[1]))
                .collect();
            i /= 2;
        }
        (TxMerkleNode::from_raw_hash(level[0]), branch)
    }

    fn res(merkle: Vec<[u8; 32]>, pos: usize) -> GetMerkleRes {
        GetMerkleRes {
            block_height: 1,
            pos,
            merkle,
        }
    }

    #[test]
    fn valid_positions_are_accepted() {
        for count in 1..=7u8 {
            let txids: Vec<Txid> = (1..=count).map(txid).collect();
            for (index, id) in txids.iter().enumerate() {
                let (root, branch) = proof(&txids, index);
                assert!(
                    validate_merkle_proof(id, &root, &res(branch, index)),
                    "{count} txs, index {index}"
                );
            }
        }
    }

    #[test]
    fn positions_beyond_the_branch_depth_are_rejected() {
        let txids = [txid(1), txid(2)];
        let (root, branch) = proof(&txids, 0);
        for pos in [2, 4, 1 << 20] {
            assert!(
                !validate_merkle_proof(&txids[0], &root, &res(branch.clone(), pos)),
                "pos {pos} accepted"
            );
        }

        // A single-transaction block has an empty branch: only position 0 exists.
        let (root, branch) = proof(&txids[..1], 0);
        assert!(validate_merkle_proof(
            &txids[0],
            &root,
            &res(branch.clone(), 0)
        ));
        assert!(!validate_merkle_proof(&txids[0], &root, &res(branch, 1)));
    }

    #[test]
    fn mirrored_positions_in_odd_levels_are_rejected() {
        // With 3 transactions, the last one is paired with a copy of itself, so its proof for
        // position 2 also hashes to the root with position 3, which does not exist.
        let txids = [txid(1), txid(2), txid(3)];
        let (root, branch) = proof(&txids, 2);
        assert!(validate_merkle_proof(
            &txids[2],
            &root,
            &res(branch.clone(), 2)
        ));
        assert!(!validate_merkle_proof(&txids[2], &root, &res(branch, 3)));

        // Same at a higher level: with 5 transactions, the subtree holding index 4 is copied.
        let txids: Vec<Txid> = (1..=5).map(txid).collect();
        let (root, branch) = proof(&txids, 4);
        assert!(validate_merkle_proof(
            &txids[4],
            &root,
            &res(branch.clone(), 4)
        ));
        for pos in [5, 6, 7] {
            assert!(
                !validate_merkle_proof(&txids[4], &root, &res(branch.clone(), pos)),
                "pos {pos} accepted"
            );
        }
    }
}
