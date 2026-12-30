//! Merkle tree exactly as in RFC 6962 / RFC 9162.
use crate::crypto::{sha256, Hash};

pub fn leaf_hash(data: &[u8]) -> Hash {
    sha256(&[&[0], data])
}
pub fn node_hash(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[1], l, r])
}

/// Largest power of two strictly smaller than n (n >= 2).
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for `leaves[index]`, ordered from the leaf upwards.
pub fn path(leaves: &[Hash], index: usize) -> Vec<Hash> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (mut p, sibling) = if index < k {
        (path(&leaves[..k], index), root(&leaves[k..]))
    } else {
        (path(&leaves[k..], index - k), root(&leaves[..k]))
    };
    p.push(sibling);
    p
}

/// The audit paths of several leaves, hashing the tree only once. Pairing level by level and
/// carrying an odd last node up unchanged gives exactly the RFC 6962 tree.
pub fn paths(leaves: &[Hash], indices: &[usize]) -> Vec<Vec<Hash>> {
    let mut levels = vec![leaves.to_vec()];
    while let Some(level) = levels.last()
        && level.len() > 1
    {
        let next = level.chunks(2).map(|p| if p.len() == 2 { node_hash(&p[0], &p[1]) } else { p[0] }).collect();
        levels.push(next);
    }
    indices
        .iter()
        .map(|&i| {
            levels[..levels.len() - 1].iter().enumerate().filter_map(|(d, l)| l.get((i >> d) ^ 1).copied()).collect()
        })
        .collect()
}

pub fn verify_path(leaf: Hash, index: u64, size: u64, path: &[Hash], expected: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, leaf);
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *expected
}
