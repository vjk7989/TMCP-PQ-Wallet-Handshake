//! Merkle tree, inclusion proofs and consistency proofs (RFC 6962 tree, RFC 9162 verification).

use crate::canon::HASH_LEN;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// A SHA-256 node or leaf hash.
pub type Hash = [u8; HASH_LEN];

/// RFC 6962 leaf hash: `H(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

/// RFC 6962 interior hash: `H(0x01 || l || r)`.
pub fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// Largest power of two strictly less than n (n >= 2).
fn split(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Merkle tree hash of `leaves` (the hash of the empty string for no leaves).
pub fn root(leaves: &[Vec<u8>]) -> Hash {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaf_hash(&leaves[0]),
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `index` in the tree over `leaves`.
///
/// # Errors
/// [`Error::IndexOutOfRange`] if `index >= leaves.len()`.
pub fn prove(leaves: &[Vec<u8>], index: usize) -> Result<Vec<Hash>> {
    if index >= leaves.len() {
        return Err(Error::IndexOutOfRange {
            index,
            size: leaves.len(),
        });
    }
    Ok(path(leaves, index))
}

fn path(leaves: &[Vec<u8>], m: usize) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if m < k {
        let mut p = path(&leaves[..k], m);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = path(&leaves[k..], m - k);
        p.push(root(&leaves[..k]));
        p
    }
}

/// Consistency proof between the tree over the first `m` of `leaves` and the tree over all of
/// them (RFC 9162 section 2.1.4.1, `PROOF(m, D[n])`; `n = leaves.len()`).
///
/// For `m == n` the proof is empty. [`verify_consistency`] checks it against the two roots.
///
/// # Errors
/// [`Error::BadRange`] if `m == 0` or `m > n`.
pub fn consistency_proof(leaves: &[Vec<u8>], m: usize) -> Result<Vec<Hash>> {
    if m == 0 || m > leaves.len() {
        return Err(Error::BadRange);
    }
    Ok(subproof(m, leaves, true))
}

/// RFC 9162 section 2.1.4.1 `SUBPROOF(m, D[n], b)`, with `1 <= m <= n`; `b` is true while the
/// subtree is still on the left edge that starts at the old tree's first leaf.
fn subproof(m: usize, leaves: &[Vec<u8>], b: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if b { Vec::new() } else { vec![root(leaves)] };
    }
    let k = split(n);
    let mut p;
    if m <= k {
        p = subproof(m, &leaves[..k], b);
        p.push(root(&leaves[k..]));
    } else {
        p = subproof(m - k, &leaves[k..], false);
        p.push(root(&leaves[..k]));
    }
    p
}

/// Check that `proof` shows the tree of `n` leaves with root `new_root` to be an append-only
/// extension of the tree of `m` leaves with root `old_root` (RFC 9162 section 2.1.4.2).
///
/// `m == n` needs an empty proof and equal roots. `m == 0` or `m > n` is `false`, and so is
/// any proof of the wrong length. Malformed input never panics.
pub fn verify_consistency(
    m: usize,
    n: usize,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if m == 0 || m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    // Step 1: an empty proof is refused (m < n here).
    if proof.is_empty() {
        return false;
    }
    // Step 2: when m is a power of two, the old root is the first node of the path.
    let mut path: Vec<&Hash> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof);
    let (first, rest) = (path[0], &path[1..]);
    // Steps 3 and 4.
    let (mut fnn, mut sn) = (m - 1, n - 1);
    while fnn & 1 == 1 {
        fnn >>= 1;
        sn >>= 1;
    }
    // Step 5.
    let (mut fr, mut sr) = (*first, *first);
    // Step 6.
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    // Step 7.
    sn == 0 && &fr == old_root && &sr == new_root
}

/// Check that `path` proves `leaf_data` at `index` in a tree of `size` leaves with root `root`
/// (RFC 9162 section 2.1.3.2). Any malformed input yields `false`.
pub fn verify(leaf_data: &[u8], index: usize, size: usize, path: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnn, mut sn) = (index, size - 1);
    let mut r = leaf_hash(leaf_data);
    for p in path {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            r = node_hash(p, &r);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 {
                    fnn >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == root
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    #[test]
    fn empty_root_is_sha256_empty() {
        let expect: Hash = Sha256::digest(b"").into();
        assert_eq!(root(&[]), expect);
        assert_eq!(
            expect[..4],
            [0xe3, 0xb0, 0xc4, 0x42],
            "sha256 of empty string prefix"
        );
    }

    #[test]
    fn one_leaf_root() {
        let d = b"hello".to_vec();
        let mut buf = vec![0u8];
        buf.extend_from_slice(&d);
        let expect: Hash = Sha256::digest(&buf).into();
        assert_eq!(root(&[d]), expect);
    }

    #[test]
    fn small_vectors() {
        let l = leaves(3);
        let (a, b, c) = (leaf_hash(&l[0]), leaf_hash(&l[1]), leaf_hash(&l[2]));
        assert_eq!(root(&l[..2]), node_hash(&a, &b));
        assert_eq!(root(&l), node_hash(&node_hash(&a, &b), &c));
        assert_eq!(prove(&l, 2).unwrap(), vec![node_hash(&a, &b)]);
        assert_eq!(prove(&l, 0).unwrap(), vec![b, c]);
    }

    #[test]
    fn index_out_of_range_errors() {
        let l = leaves(3);
        assert!(prove(&l, 3).is_err());
        assert!(prove(&[], 0).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn every_index_verifies_and_mutations_fail(n in 1usize..200) {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = prove(&l, i).unwrap();
                prop_assert!(verify(&l[i], i, n, &p, &r));
                prop_assert!(!verify(b"mutated", i, n, &p, &r));
                prop_assert!(!verify(&l[i], i + 1, n, &p, &r));
                if n > 1 {
                    prop_assert!(!verify(&l[i], (i + 1) % n, n, &p, &r));
                }
                // A size that changes the path length (or puts index out of range) fails.
                prop_assert!(!verify(&l[i], i, 4 * n + 1, &p, &r));
                prop_assert!(!verify(&l[i], i, i, &p, &r));
                prop_assert!(!verify(&l[i], i, n, &p[..p.len().saturating_sub(1)], &r) || p.is_empty());
                let mut longer = p.clone();
                longer.push([0u8; 32]);
                prop_assert!(!verify(&l[i], i, n, &longer, &r));
                prop_assert!(prove(&l, n + i).is_err());
            }
        }
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn h(s: &str) -> Hash {
        assert_eq!(s.len(), 64);
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 6962 / certificate-transparency reference leaves.
    fn ct_leaves() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0x00],
            vec![0x10],
            vec![0x20, 0x21],
            vec![0x30, 0x31],
            vec![0x40, 0x41, 0x42, 0x43],
            vec![0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
            (0x60..=0x6f).collect(),
        ]
    }

    const CT_ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("e-{i}").into_bytes()).collect()
    }

    #[test]
    fn ct_reference_roots_n1_to_n8() {
        let l = ct_leaves();
        for n in 1..=8 {
            assert_eq!(root(&l[..n]), h(CT_ROOTS[n - 1]), "root of size {n}");
        }
    }

    #[test]
    fn ct_reference_inclusion_paths_size8() {
        let l = ct_leaves();
        let r = h(CT_ROOTS[7]);
        let cases: [(usize, [&str; 3]); 3] = [
            (
                0,
                [
                    "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                    "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                    "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
                ],
            ),
            (
                5,
                [
                    "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
                    "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
                ],
            ),
            (
                7,
                [
                    "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
                    "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
                    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
                ],
            ),
        ];
        for (i, want) in cases {
            let want: Vec<Hash> = want.iter().map(|s| h(s)).collect();
            assert_eq!(prove(&l, i).unwrap(), want, "path for index {i}");
            assert!(verify(&l[i], i, 8, &want, &r));
        }
    }

    #[test]
    fn ct_reference_paths_non_power_of_two() {
        let l = ct_leaves();
        // size 3, index 2 (== size - 1): sibling is MTH of the first two leaves.
        let p = prove(&l[..3], 2).unwrap();
        assert_eq!(p, vec![h(CT_ROOTS[1])]);
        assert!(verify(&l[2], 2, 3, &p, &h(CT_ROOTS[2])));
        // size 5, index 4 (== size - 1): single sibling, MTH of the first four.
        let p = prove(&l[..5], 4).unwrap();
        assert_eq!(p, vec![h(CT_ROOTS[3])]);
        assert!(verify(&l[4], 4, 5, &p, &h(CT_ROOTS[4])));
    }

    #[test]
    fn leaf_and_node_hash_prefixes() {
        assert_eq!(leaf_hash(b""), h(CT_ROOTS[0]));
        let expect: Hash = Sha256::digest([0x00]).into();
        assert_eq!(leaf_hash(b""), expect);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut buf = vec![0x01];
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&b);
        let expect: Hash = Sha256::digest(&buf).into();
        assert_eq!(node_hash(&a, &b), expect);
        assert_ne!(node_hash(&a, &b), node_hash(&b, &a));
    }

    #[test]
    fn hand_built_trees_n2_to_n8() {
        let l = leaves(8);
        let x: Vec<Hash> = l.iter().map(|d| leaf_hash(d)).collect();
        let n = node_hash;
        let (h01, h23, h45, h67) = (
            n(&x[0], &x[1]),
            n(&x[2], &x[3]),
            n(&x[4], &x[5]),
            n(&x[6], &x[7]),
        );
        let h0_3 = n(&h01, &h23);
        let expect = [
            h01,
            n(&h01, &x[2]),
            h0_3,
            n(&h0_3, &x[4]),
            n(&h0_3, &h45),
            n(&h0_3, &n(&h45, &x[6])),
            n(&h0_3, &n(&h45, &h67)),
        ];
        for (k, want) in expect.iter().enumerate() {
            let size = k + 2;
            assert_eq!(&root(&l[..size]), want, "hand-built root size {size}");
        }
        // size 7, index 6: path = [H(4,5), H(0..3)]
        assert_eq!(prove(&l[..7], 6).unwrap(), vec![h45, h0_3]);
        // size 6, index 4: path = [x5, H(0..3)]
        assert_eq!(prove(&l[..6], 4).unwrap(), vec![x[5], h0_3]);
    }

    #[test]
    fn empty_tree_prove_errors_and_verify_size0_rejects() {
        assert_eq!(
            prove(&[], 0),
            Err(Error::IndexOutOfRange { index: 0, size: 0 })
        );
        let empty: Hash = Sha256::digest(b"").into();
        assert!(!verify(b"", 0, 0, &[], &empty));
        assert!(!verify(b"", 0, 0, &[], &leaf_hash(b"")));
    }

    #[test]
    fn prove_error_carries_index_and_size() {
        let l = leaves(5);
        assert_eq!(
            prove(&l, 5),
            Err(Error::IndexOutOfRange { index: 5, size: 5 })
        );
        assert_eq!(
            prove(&l, usize::MAX),
            Err(Error::IndexOutOfRange {
                index: usize::MAX,
                size: 5
            })
        );
        assert!(prove(&l, 4).is_ok());
        assert!(!Error::IndexOutOfRange { index: 5, size: 5 }
            .to_string()
            .is_empty());
    }

    #[test]
    fn verify_index_ge_size_is_false_not_panic() {
        let l = leaves(4);
        let r = root(&l);
        let p = prove(&l, 3).unwrap();
        assert!(verify(&l[3], 3, 4, &p, &r));
        assert!(!verify(&l[3], 4, 4, &p, &r));
        assert!(!verify(&l[3], usize::MAX, 4, &p, &r));
        assert!(!verify(&l[3], usize::MAX, usize::MAX, &p, &r));
    }

    #[test]
    fn single_leaf_proof_is_empty_and_verifies() {
        let l = vec![b"only".to_vec()];
        let p = prove(&l, 0).unwrap();
        assert!(p.is_empty());
        let r = root(&l);
        assert_eq!(r, leaf_hash(b"only"));
        assert!(verify(b"only", 0, 1, &p, &r));
        assert!(!verify(b"only", 0, 1, &[[0u8; 32]], &r));
        assert!(!verify(b"other", 0, 1, &p, &r));
        assert!(!verify(b"only", 1, 1, &p, &r));
        // Empty path with size 2 must fail (path too short).
        assert!(!verify(b"only", 0, 2, &p, &r));
    }

    #[test]
    fn empty_leaf_data_is_valid_leaf() {
        let l = vec![vec![], vec![], b"x".to_vec()];
        let r = root(&l);
        for (i, d) in l.iter().enumerate() {
            let p = prove(&l, i).unwrap();
            assert!(verify(d, i, 3, &p, &r));
        }
        let p = prove(&l, 2).unwrap();
        assert!(!verify(b"", 2, 3, &p, &r));
    }

    #[test]
    fn duplicated_leaves_bind_to_position() {
        let l = vec![b"d".to_vec(); 4];
        let r = root(&l);
        for i in 0..4 {
            let p = prove(&l, i).unwrap();
            assert!(verify(b"d", i, 4, &p, &r));
        }
        // Same payload at 0 and 2 with distinct neighbours: paths differ and do not transfer.
        let l = vec![b"d".to_vec(), b"a".to_vec(), b"d".to_vec(), b"b".to_vec()];
        let r = root(&l);
        let p0 = prove(&l, 0).unwrap();
        let p2 = prove(&l, 2).unwrap();
        assert_ne!(p0, p2);
        assert!(!verify(b"d", 2, 4, &p0, &r));
        assert!(!verify(b"d", 0, 4, &p2, &r));
    }

    #[test]
    fn powers_of_two_and_neighbours() {
        for e in 1..=8u32 {
            let p2 = 1usize << e;
            for n in [p2 - 1, p2, p2 + 1] {
                let l = leaves(n);
                let r = root(&l);
                for i in [0, n / 2, n - 1] {
                    let p = prove(&l, i).unwrap();
                    assert!(verify(&l[i], i, n, &p, &r), "n={n} i={i}");
                }
                // Every index of a full tree has a path of exactly log2 n.
                if n == p2 {
                    for i in 0..n {
                        assert_eq!(prove(&l, i).unwrap().len(), e as usize);
                    }
                }
            }
        }
    }

    #[test]
    fn swapped_sibling_order_fails() {
        let l = leaves(8);
        let r = root(&l);
        for (i, d) in l.iter().enumerate() {
            let p = prove(&l, i).unwrap();
            for (a, b) in [(0, 1), (1, 2), (0, 2)] {
                let mut q = p.clone();
                q.swap(a, b);
                assert!(!verify(d, i, 8, &q, &r), "swap {a}<->{b} accepted at {i}");
            }
        }
    }

    #[test]
    fn each_path_element_mutation_fails() {
        let l = leaves(13);
        let r = root(&l);
        for (i, d) in l.iter().enumerate() {
            let p = prove(&l, i).unwrap();
            for j in 0..p.len() {
                let mut q = p.clone();
                q[j][31] ^= 1;
                assert!(!verify(d, i, 13, &q, &r), "i={i} j={j}");
            }
            let mut bad_root = r;
            bad_root[0] ^= 0x80;
            assert!(!verify(d, i, 13, &p, &bad_root));
        }
    }

    #[test]
    fn wrong_path_length_fails() {
        let l = leaves(6);
        let r = root(&l);
        for (i, d) in l.iter().enumerate() {
            let p = prove(&l, i).unwrap();
            assert!(!verify(d, i, 6, &[], &r));
            assert!(!verify(d, i, 6, &p[1..], &r));
            let mut longer = p.clone();
            longer.insert(0, leaf_hash(b"pad"));
            assert!(!verify(d, i, 6, &longer, &r));
        }
    }

    #[test]
    fn interior_node_as_leaf_is_rejected() {
        // Second preimage: present H(l0)||H(l1) as leaf data of a size-2 tree.
        let l = leaves(4);
        let r = root(&l);
        let (a, b) = (leaf_hash(&l[0]), leaf_hash(&l[1]));
        let mut fake = Vec::with_capacity(64);
        fake.extend_from_slice(&a);
        fake.extend_from_slice(&b);
        let sib = node_hash(&leaf_hash(&l[2]), &leaf_hash(&l[3]));
        assert!(!verify(&fake, 0, 2, &[sib], &r));
        assert_ne!(leaf_hash(&fake), node_hash(&a, &b));
        let mut prefixed = vec![0x01];
        prefixed.extend_from_slice(&fake);
        assert!(!verify(&prefixed, 0, 2, &[sib], &r));
        // Sanity: the real leaf at the real size does verify.
        assert!(verify(&l[0], 0, 4, &prove(&l, 0).unwrap(), &r));
    }

    #[test]
    fn changed_size_with_different_path_shape_fails() {
        let l = leaves(7);
        let r = root(&l);
        let p = prove(&l, 6).unwrap();
        assert!(verify(&l[6], 6, 7, &p, &r));
        assert!(!verify(&l[6], 6, 8, &p, &r));
        assert!(!verify(&l[6], 6, 6, &p, &r));
        assert!(!verify(&l[6], 6, 1, &p, &r));
    }

    #[test]
    fn index_eq_size_minus_one_all_sizes() {
        for n in 1..=64 {
            let l = leaves(n);
            let r = root(&l);
            let p = prove(&l, n - 1).unwrap();
            assert!(verify(&l[n - 1], n - 1, n, &p, &r), "n={n}");
            assert!(prove(&l, n).is_err());
        }
    }

    /// RFC 9162 verification does not bind the tree size into the hash: for some
    /// (index, size) pairs a neighbouring size walks the same path shape. Pinned so
    /// the AC "a changed size fails" is read as "a size that changes the path shape".
    #[test]
    fn rfc9162_size_aliasing_index0_size3_vs_4() {
        let l = leaves(3);
        let r = root(&l);
        let p = prove(&l, 0).unwrap();
        assert!(verify(&l[0], 0, 3, &p, &r));
        assert!(verify(&l[0], 0, 4, &p, &r));
    }
}

/// FW1-01 (core-m6): `prove` out of range is the crate-wide `Error::IndexOutOfRange`.
#[cfg(test)]
mod edge_tests_fw1_01 {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i as u8]).collect()
    }

    #[test]
    fn prove_index_equal_to_size_is_out_of_range() {
        for n in [1usize, 2, 3, 7, 8, 9] {
            assert_eq!(
                prove(&leaves(n), n),
                Err(Error::IndexOutOfRange { index: n, size: n }),
                "size {n}"
            );
            assert!(prove(&leaves(n), n - 1).is_ok(), "size {n} last index");
        }
    }

    #[test]
    fn prove_on_empty_tree_reports_index_and_zero_size() {
        for i in [0usize, 1, 3, usize::MAX] {
            assert_eq!(
                prove(&[], i),
                Err(Error::IndexOutOfRange { index: i, size: 0 })
            );
        }
    }

    #[test]
    fn index_out_of_range_message_names_both_fields() {
        assert_eq!(
            Error::IndexOutOfRange { index: 7, size: 3 }.to_string(),
            "leaf index 7 out of range for tree of size 3"
        );
    }
}

/// R1-C1: RFC 9162 section 2.1.4 consistency proofs.
#[cfg(test)]
mod consistency_tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    fn flip(h: &Hash) -> Hash {
        let mut x = *h;
        x[0] ^= 1;
        x
    }

    #[test]
    fn hand_computed_proofs() {
        let l = leaves(4);
        let h: Vec<Hash> = l.iter().map(|d| leaf_hash(d)).collect();
        // m=1, n=3: SUBPROOF gives [h1, h2]
        assert_eq!(consistency_proof(&l[..3], 1).unwrap(), vec![h[1], h[2]]);
        // m=3, n=4: [h2, h3, MTH(D[0:2])]
        assert_eq!(
            consistency_proof(&l, 3).unwrap(),
            vec![h[2], h[3], node_hash(&h[0], &h[1])]
        );
        // m=2, n=4: [MTH(D[2:4])]
        assert_eq!(
            consistency_proof(&l, 2).unwrap(),
            vec![node_hash(&h[2], &h[3])]
        );
        // m=n: empty
        assert!(consistency_proof(&l, 4).unwrap().is_empty());
    }

    #[test]
    fn round_trip_for_every_pair_up_to_17() {
        for n in 1..=17 {
            let l = leaves(n);
            let new_root = root(&l);
            for m in 1..=n {
                let proof = consistency_proof(&l, m).unwrap();
                let old_root = root(&l[..m]);
                assert!(
                    verify_consistency(m, n, &old_root, &new_root, &proof),
                    "m={m} n={n}"
                );
                if m == n {
                    assert!(proof.is_empty());
                }
            }
        }
    }

    #[test]
    fn prover_rejects_zero_and_too_large_m() {
        let l = leaves(5);
        assert_eq!(consistency_proof(&l, 0), Err(Error::BadRange));
        assert_eq!(consistency_proof(&l, 6), Err(Error::BadRange));
        assert_eq!(consistency_proof(&[], 0), Err(Error::BadRange));
        assert_eq!(consistency_proof(&[], 1), Err(Error::BadRange));
    }

    #[test]
    fn verifier_rejects_zero_and_m_above_n() {
        let l = leaves(6);
        let r = root(&l);
        let p = consistency_proof(&l, 3).unwrap();
        assert!(!verify_consistency(0, 6, &r, &r, &p));
        assert!(!verify_consistency(0, 0, &r, &r, &[]));
        assert!(!verify_consistency(7, 6, &r, &r, &p));
        assert!(!verify_consistency(6, 5, &r, &r, &[]));
    }

    #[test]
    fn equal_sizes_need_empty_proof_and_equal_roots() {
        let l = leaves(5);
        let r = root(&l);
        assert!(verify_consistency(5, 5, &r, &r, &[]));
        assert!(!verify_consistency(5, 5, &r, &flip(&r), &[]));
        assert!(!verify_consistency(5, 5, &r, &r, &[r]));
    }

    #[test]
    fn every_tampered_proof_is_rejected() {
        for n in 2..=17 {
            let l = leaves(n);
            let new_root = root(&l);
            for m in 1..n {
                let old_root = root(&l[..m]);
                let proof = consistency_proof(&l, m).unwrap();
                let ok = |o: &Hash, nr: &Hash, p: &[Hash]| verify_consistency(m, n, o, nr, p);
                // a flipped node, at every position
                for i in 0..proof.len() {
                    let mut bad = proof.clone();
                    bad[i] = flip(&bad[i]);
                    assert!(!ok(&old_root, &new_root, &bad), "flip {i} m={m} n={n}");
                }
                // a missing node, at every position, and an extra node at every position
                for i in 0..proof.len() {
                    let mut bad = proof.clone();
                    bad.remove(i);
                    assert!(!ok(&old_root, &new_root, &bad), "missing {i} m={m} n={n}");
                }
                for i in 0..=proof.len() {
                    let mut bad = proof.clone();
                    bad.insert(i, old_root);
                    assert!(!ok(&old_root, &new_root, &bad), "extra {i} m={m} n={n}");
                }
                // an empty proof for m < n
                assert!(!ok(&old_root, &new_root, &[]), "empty m={m} n={n}");
                // swapped sizes
                assert!(!verify_consistency(n, m, &old_root, &new_root, &proof));
                assert!(!verify_consistency(n, m, &new_root, &old_root, &proof));
                // a wrong old root, a wrong new root
                assert!(!ok(&flip(&old_root), &new_root, &proof));
                assert!(!ok(&old_root, &flip(&new_root), &proof));
                // the roots in the wrong order
                assert!(!ok(&new_root, &old_root, &proof));
            }
        }
    }

    // A forked log: same size m, different content before m. Its old root must not verify
    // against the proof of the real log.
    #[test]
    fn forked_log_of_the_same_size_is_rejected() {
        for n in 2..=17 {
            let l = leaves(n);
            let new_root = root(&l);
            for m in 1..n {
                let proof = consistency_proof(&l, m).unwrap();
                for fork_at in 0..m {
                    let mut f = l[..m].to_vec();
                    f[fork_at] = b"forked".to_vec();
                    let forked_old = root(&f);
                    assert_ne!(forked_old, root(&l[..m]));
                    assert!(
                        !verify_consistency(m, n, &forked_old, &new_root, &proof),
                        "m={m} n={n} fork_at={fork_at}"
                    );
                }
            }
        }
    }

    // m = a power of two: the old root is the first path node (RFC 9162 step 1).
    #[test]
    fn power_of_two_boundaries_with_one_more_leaf() {
        for m in [1usize, 2, 4, 8, 16] {
            let l = leaves(m + 1);
            let new_root = root(&l);
            let old_root = root(&l[..m]);
            let proof = consistency_proof(&l, m).unwrap();
            assert!(verify_consistency(m, m + 1, &old_root, &new_root, &proof));
            // the proof does not repeat the old root (the verifier prepends it)
            assert!(!proof.contains(&old_root));
            assert!(!verify_consistency(m, m + 1, &old_root, &new_root, &[]));
            let mut with_old = vec![old_root];
            with_old.extend(&proof);
            assert!(!verify_consistency(
                m,
                m + 1,
                &old_root,
                &new_root,
                &with_old
            ));
            // the proof for n = m + 1 does not prove the real tree of m + 2 leaves
            let l2 = leaves(m + 2);
            assert!(!verify_consistency(m, m + 2, &old_root, &root(&l2), &proof));
        }
    }

    #[test]
    fn a_proof_for_one_size_does_not_verify_for_another() {
        let l = leaves(17);
        for n in 2..=17usize {
            for m in 1..n {
                let proof = consistency_proof(&l[..n], m).unwrap();
                let old_root = root(&l[..m]);
                for n2 in (m + 1)..=17 {
                    if n2 == n {
                        continue;
                    }
                    let r2 = root(&l[..n2]);
                    assert!(
                        !verify_consistency(m, n2, &old_root, &r2, &proof),
                        "m={m} proved for n={n}, accepted for n={n2}"
                    );
                }
            }
        }
    }
}

/// R1-C1 review: known answers from an independent RFC 9162 SUBPROOF, bounds and malformed input.
#[cfg(test)]
mod consistency_edge_tests_r1_c1 {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    fn hex(h: &Hash) -> String {
        h.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn ceil_log2(n: usize) -> usize {
        (usize::BITS - (n - 1).leading_zeros()) as usize
    }

    // Expected proofs from a separate Python implementation of RFC 9162 section 2.1.4.1
    // (own MTH with H(0x00||d) leaves and H(0x01||l||r) nodes) over leaves "leaf-0".."leaf-7".
    const KAT: &[(usize, usize, &[&str])] = &[
        (
            1,
            2,
            &["3145c409f259b7c53e32036090ff76751025a2498ba9823ef718cac50b4e616f"],
        ),
        (
            3,
            7,
            &[
                "fca89f57c9f8c8eb4047a7ff9d333acf9e0f3384b20b255bceab0f216dcca267",
                "f76836325aec5699d8d71f8e42e9d47c5c29b08059ba296384f7ca40ad3a40ae",
                "60a53eed0de87a90c8e59427c59c46253c33a76a09502a51801300927b7e6bdc",
                "8eae6bd3b3a07f1f75ee72a531629e6eb31e42e62f760e47de52a53c3641ef23",
            ],
        ),
        (
            4,
            8,
            &["f58aaab46122102d66b00c5eb50b13dd763b5f800139b424fda8b1cacae1408a"],
        ),
        (
            5,
            8,
            &[
                "ea9fc1a1b6e191b460d0d6306e3e870c173f39330f13cda1b70cfc72bdc398ba",
                "8f1593cb92f429d9340b9bbc1f0bb122adf8026c42a4a42142e2168931727236",
                "398ebdeb46e179eeffacef4635fd30410954e169b88e22741fa96cffb1022a85",
                "bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3",
            ],
        ),
        (
            6,
            8,
            &[
                "985bb5d36b927800876871da925a7e82abe83a9ddba5882920a007a55ea2b376",
                "398ebdeb46e179eeffacef4635fd30410954e169b88e22741fa96cffb1022a85",
                "bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3",
            ],
        ),
        (
            7,
            8,
            &[
                "676f3782f5b3a5fb4370ed49572cedc523f4a66322269c85f2af0509d17b0a4d",
                "060242692909024231d050c5d4434146ba77da322d450286f577c9f951615d53",
                "985bb5d36b927800876871da925a7e82abe83a9ddba5882920a007a55ea2b376",
                "bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3",
            ],
        ),
    ];

    #[test]
    fn known_answers_from_independent_subproof() {
        let l = leaves(8);
        assert_eq!(
            hex(&root(&l)),
            "ca6b7b3e674ac86c1027b59c87c064fc3bc27b313294c75f83bd05fdd13f0dcf"
        );
        for &(m, n, want) in KAT {
            let proof = consistency_proof(&l[..n], m).unwrap();
            let got: Vec<String> = proof.iter().map(hex).collect();
            assert_eq!(got, want, "m={m} n={n}");
            assert!(verify_consistency(
                m,
                n,
                &root(&l[..m]),
                &root(&l[..n]),
                &proof
            ));
        }
    }

    #[test]
    fn node_hash_is_rfc_interior_hash() {
        let (a, b) = (leaf_hash(b"a"), leaf_hash(b"b"));
        let mut h = Sha256::new();
        h.update([0x01]);
        h.update(a);
        h.update(b);
        let want: Hash = h.finalize().into();
        assert_eq!(node_hash(&a, &b), want);
        assert_ne!(node_hash(&a, &b), node_hash(&b, &a));
    }

    #[test]
    fn proof_length_bound_and_round_trip_up_to_64() {
        let l = leaves(64);
        for n in 1..=64usize {
            let new_root = root(&l[..n]);
            for m in 1..=n {
                let proof = consistency_proof(&l[..n], m).unwrap();
                if m < n {
                    assert!(proof.len() <= ceil_log2(n) + 1, "m={m} n={n}");
                    assert!(!proof.is_empty(), "m={m} n={n}");
                } else {
                    assert!(proof.is_empty());
                }
                assert!(
                    verify_consistency(m, n, &root(&l[..m]), &new_root, &proof),
                    "m={m} n={n}"
                );
            }
        }
    }

    // A proof for (m, n) must not verify as (m2, n) with the real root of the first m2 leaves.
    #[test]
    fn proof_for_one_old_size_never_verifies_for_another() {
        let l = leaves(33);
        let roots: Vec<Hash> = (0..=33).map(|i| root(&l[..i])).collect();
        for n in 2..=33usize {
            for m in 1..n {
                let proof = consistency_proof(&l[..n], m).unwrap();
                for m2 in 1..=n {
                    if m2 == m {
                        continue;
                    }
                    assert!(
                        !verify_consistency(m2, n, &roots[m2], &roots[n], &proof),
                        "proof for m={m} accepted as m={m2} n={n}"
                    );
                }
            }
        }
    }

    // RFC step 1: an empty path fails for every 0 < m < n, whatever the roots.
    #[test]
    fn empty_proof_fails_for_every_m_below_n_up_to_64() {
        let l = leaves(64);
        let roots: Vec<Hash> = (0..=64).map(|i| root(&l[..i])).collect();
        for n in 2..=64usize {
            for m in 1..n {
                assert!(!verify_consistency(m, n, &roots[m], &roots[n], &[]));
                assert!(!verify_consistency(m, n, &roots[m], &roots[m], &[]));
                assert!(!verify_consistency(m, n, &roots[n], &roots[n], &[]));
            }
        }
    }

    #[test]
    fn huge_sizes_do_not_panic_or_overflow() {
        let r = leaf_hash(b"r");
        let junk: Vec<Hash> = (0..64u8).map(|i| leaf_hash(&[i])).collect();
        let max = usize::MAX;
        let top = 1usize << (usize::BITS - 1);
        // m == n: only the empty proof with equal roots passes.
        assert!(verify_consistency(max, max, &r, &r, &[]));
        assert!(!verify_consistency(max, max, &r, &r, &junk));
        assert!(!verify_consistency(max, max, &r, &junk[0], &[]));
        // m > n, m == 0
        assert!(!verify_consistency(max, max - 1, &r, &r, &junk));
        assert!(!verify_consistency(0, max, &r, &r, &junk));
        // 0 < m < n with sizes near the top of usize
        for (m, n) in [
            (1, max),
            (max - 1, max),
            (top, max),
            (top - 1, max),
            (max >> 1, max - 1),
        ] {
            for len in [0, 1, 2, 63, 64] {
                assert!(
                    !verify_consistency(m, n, &r, &r, &junk[..len]),
                    "m={m} n={n} len={len}"
                );
            }
        }
        // the prover rejects an out-of-range m without overflow
        assert_eq!(consistency_proof(&leaves(3), max), Err(Error::BadRange));
        assert_eq!(consistency_proof(&[], max), Err(Error::BadRange));
    }

    #[test]
    fn proofs_longer_than_64_are_rejected() {
        let long: Vec<Hash> = (0..200u8).map(|i| leaf_hash(&[i])).collect();
        let l = leaves(17);
        let new_root = root(&l);
        for m in 1..17usize {
            let old_root = root(&l[..m]);
            let mut proof = consistency_proof(&l, m).unwrap();
            proof.extend_from_slice(&long[..65]);
            assert!(!verify_consistency(m, 17, &old_root, &new_root, &proof));
            assert!(!verify_consistency(m, 17, &old_root, &new_root, &long));
        }
        let r = leaf_hash(b"r");
        assert!(!verify_consistency(1, usize::MAX, &r, &r, &long));
        assert!(!verify_consistency(
            usize::MAX - 1,
            usize::MAX,
            &r,
            &r,
            &long
        ));
    }

    #[test]
    fn single_leaf_and_empty_leaves() {
        let l = leaves(1);
        let r = root(&l);
        assert_eq!(consistency_proof(&l, 1), Ok(Vec::new()));
        assert!(verify_consistency(1, 1, &r, &r, &[]));
        assert!(!verify_consistency(1, 1, &r, &r, &[r]));
        let empty: &[Vec<u8>] = &[];
        assert_eq!(consistency_proof(empty, 0), Err(Error::BadRange));
        assert_eq!(consistency_proof(empty, 1), Err(Error::BadRange));
    }
}
