//! A local, builder-only policy over the candidates one payload attempt executes.

use alloy_primitives::{Address, B256};
use reth_evm::InvalidTxError;

/// How a candidate's attempt ended.
#[derive(Debug, Clone, Copy)]
pub enum CandidateOutcome<'a> {
    /// The executor committed it.
    Committed,
    /// The executor refused it before any EVM execution.
    RefusedBeforeExecution,
    /// The executor refused it as an invalid transaction. The policy decides from the error
    /// whether EVM execution ran (a chain rule that checks the result) or not.
    Refused(&'a dyn InvalidTxError),
}

/// Budgets and orders the candidates a payload attempt executes. It is local to the builder:
/// validators evaluate the actual block without it, so it can only change which valid block is
/// built, never whether a block is valid.
pub trait CandidatePolicy: Send + Sync {
    /// Whether selection must stop now (a cutoff or an exhausted budget). The attempt then
    /// finishes the valid prefix.
    fn should_stop(&self) -> bool {
        false
    }

    /// Before execution: reserves the candidate's work, or refuses it with the remaining budget.
    fn admit(&self, _tx_hash: B256, _sender: Address, _gas_limit: u64) -> Result<(), u64> {
        Ok(())
    }

    /// After the attempt: releases or keeps the reservation [`Self::admit`] made.
    fn settle(&self, _tx_hash: B256, _gas_limit: u64, _outcome: CandidateOutcome<'_>) {}
}

/// The stock policy: no budget, no cutoff.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCandidatePolicy;

impl CandidatePolicy for NoCandidatePolicy {}
