use alloy_rpc_types_eth::{Filter, FilterBlockOption};
use jsonrpsee::{
    core::RpcResult,
    types::{ErrorObjectOwned, Params},
};
use reth_storage_api::{BlockBodyIndicesProvider, BlockIdReader};

pub(crate) fn parse_filter(params: Params<'_>) -> RpcResult<Filter> {
    #[derive(serde::Deserialize)]
    struct LogParams {
        filter: Filter,
    }
    Ok(if params.is_object() {
        params.parse::<LogParams>()?.filter
    } else {
        params.sequence().next()?
    })
}

pub(crate) enum LogQuery {
    Direct,
    Installed,
}

/// A checkpoint keeps genesis and the bodies of N-1 and N. The upstream
/// earliest-block check can see genesis even when the intervening bodies are absent.
pub(crate) fn check_history(
    provider: &(impl BlockIdReader + BlockBodyIndicesProvider),
    genesis: u64,
    filter: &Filter,
    query: LogQuery,
) -> RpcResult<()> {
    let first = match filter.block_option {
        FilterBlockOption::AtBlockHash(hash) => provider.block_number(hash).map_err(read_error)?,
        FilterBlockOption::Range { from_block: Some(from), to_block } if !from.is_pending() => {
            // Let the stock filter handle tag errors, including a missing safe or finalized block.
            let Ok(Some(first)) = provider.convert_block_number(from) else {
                return Ok(());
            };
            let head = provider.best_block_number().map_err(read_error)?;
            let Ok(last) = to_block.map(|tag| provider.convert_block_number(tag)).transpose()
            else {
                return Ok(());
            };
            let last = last.flatten().unwrap_or(head);
            let last = match query {
                // A direct query beyond the head is rejected by the stock handler.
                LogQuery::Direct if last > head => return Ok(()),
                LogQuery::Direct => last,
                // Installation can succeed before toBlock arrives. Check the existing prefix.
                LogQuery::Installed => last.min(head),
            };
            if first > last {
                return Ok(());
            }
            Some(if first == genesis && last > genesis { genesis + 1 } else { first })
        }
        _ => None, // current head or pending queries remain stock
    };
    if let Some(first) = first &&
        first >= provider.earliest_block_number().map_err(read_error)? &&
        provider.block_body_indices(first).map_err(read_error)?.is_none()
    {
        return Err(ErrorObjectOwned::owned(
            -32000,
            format!("log history is unavailable at block {first}; query a full archive node"),
            None::<()>,
        ));
    }
    Ok(())
}

fn read_error(error: impl std::fmt::Display) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32603, format!("checking retained log history: {error}"), None::<()>)
}
