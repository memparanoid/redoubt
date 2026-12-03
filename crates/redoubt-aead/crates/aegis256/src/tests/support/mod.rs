// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

/// What one Wycheproof vector is, and what the corpus says about itself.
///
/// Written out here rather than in a file of its own because the generated
/// vectors beside it reach these by `super::wycheproof`, and what decides that
/// path is a script that writes more than one crate.
pub(crate) mod wycheproof {
    use std::string::String;
    use std::vec::Vec;

    /// What a vector was built to catch.
    ///
    /// Carried through so a failure names the family it came from: a tag that
    /// should have been rejected and one sealed by a superseded construction
    /// are two different bugs with the same symptom.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Flag {
        /// A vector published by a standard.
        Ktv,
        /// The tag has been modified, which a partial verification would miss.
        ModifiedTag,
        /// Sealed by the AEGIS of the original paper, which is a different
        /// construction under the same name. Every one of these is a vector to
        /// refuse.
        OldVersion,
        /// Pseudorandomly generated, for input sizes nobody thought to write
        /// down.
        Pseudorandom,
        /// Two messages under one tag.
        TagCollision1,
    }

    /// Whether the vector is one to accept or one to refuse.
    pub(crate) enum TestResult {
        Valid,
        Invalid,
    }

    /// One vector, with every field as the corpus publishes it.
    ///
    /// The bytes arrive as hex because that is what the JSON holds and what the
    /// generator writes; the harness is what turns them into the widths this
    /// construction takes.
    pub(crate) struct TestCase {
        /// Which vector this is, as the corpus numbers them.
        pub tc_id: usize,
        /// What the corpus says it is for.
        pub comment: String,
        /// What it was built to catch.
        pub flags: Vec<Flag>,
        /// The key, hex.
        pub key: String,
        /// The nonce, hex. The corpus calls it `iv`.
        pub iv: String,
        /// The associated data, hex.
        pub aad: String,
        /// The plaintext, hex.
        pub msg: String,
        /// The ciphertext without its tag, hex.
        pub ct: String,
        /// The tag, hex.
        pub tag: String,
        /// Accept or refuse.
        pub result: TestResult,
    }
}

pub(crate) mod wycheproof_vectors;

/// The 128-bit tag of a message, from its 256-bit one: the two halves added.
///
/// The construction defines both from the same state, the short one as
/// `S0 ^ .. ^ S5` and the long one as `(S0 ^ S1 ^ S2) || (S3 ^ S4 ^ S5)`.
pub(crate) fn fold(tag: &[u8; 32]) -> [u8; 16] {
    let (low, high) = tag.split_at(16);
    let mut folded = [0_u8; 16];

    for (out, (low, high)) in folded.iter_mut().zip(low.iter().zip(high)) {
        *out = low ^ high;
    }

    folded
}

#[cfg(test)]
mod tests {
    use super::fold;

    // ========================================================================
    // fold
    // ========================================================================

    #[test]
    fn test_fold_returns_each_byte_of_the_low_half_added_to_its_byte_of_the_high_half() {
        let tag = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x0f,
        ];

        assert_eq!(
            fold(&tag),
            [
                0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3,
                0xf2, 0xf1, 0x00,
            ]
        );
    }
}
