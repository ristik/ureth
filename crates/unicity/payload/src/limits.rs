//! Size limits of a built block.
//!
//! Every validator retains a block's body in its execution journal, which takes bodies up to a
//! fixed size. bft-core derives the block and the transaction limit from that size and passes both
//! as flags (`--unicity.max-block-bytes`, `--txpool.max-tx-input-bytes`). The defaults here are the
//! same numbers, so a node started without the flags stays within them too.
//!
//! The limits apply to what this node builds and pools. They are not a rule of block validity.

/// Default largest RLP length of a built block.
///
/// The journal takes 8 MiB. Of these, 2 MiB are reserved for the seal companion and 64 KiB for the
/// other fields; the rest is halved, because the body carries transactions in hexadecimal.
pub const DEFAULT_MAX_BLOCK_BYTES: usize = ((8 << 20) - (2 << 20) - (64 << 10)) / 2;

/// Smallest limit accepted: enough for every block without pool transactions.
pub const MIN_MAX_BLOCK_BYTES: usize = 256 << 10;

/// What a block needs besides one transaction: the builder's allowance for the header (1 KiB), the
/// empty withdrawal list and the transaction's own length prefix, rounded up.
const BLOCK_OVERHEAD_BYTES: usize = 2 << 10;

/// The largest encoded transaction that fits into a block of `max_block_bytes`.
pub const fn max_transaction_bytes(max_block_bytes: usize) -> usize {
    max_block_bytes.saturating_sub(BLOCK_OVERHEAD_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bft-core computes the same two numbers and passes them as flags.
    #[test]
    fn defaults_are_the_numbers_bft_core_passes() {
        assert_eq!(DEFAULT_MAX_BLOCK_BYTES, 3_112_960);
        assert_eq!(max_transaction_bytes(DEFAULT_MAX_BLOCK_BYTES), 3_110_912);
    }
}
