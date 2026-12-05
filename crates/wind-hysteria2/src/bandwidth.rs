#[cfg(verus_only)]
use vstd::prelude::*;

/// `None` denotes the server's explicit "auto". A numeric zero is unlimited.
#[rustfmt::skip]
/* Upload negotiation now caps the client's sending rate using the authenticated server response.
 * Origin Rust: <none; new executable code>
 */
#[cfg_attr(verus_only, verus_spec(result =>
	ensures match server_rx {
		None => result == 0,
		Some(rx) => if rx == 0 || local_tx <= rx { result == local_tx } else { result == rx },
	},
))]
pub(crate) fn negotiated_upload(local_tx: u64, server_rx: Option<u64>) -> u64 {
	match server_rx {
		None => 0,
		Some(rx) if rx != 0 && rx < local_tx => rx,
		Some(_) => local_tx,
	}
}
