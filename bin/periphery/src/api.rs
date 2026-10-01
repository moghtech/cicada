//! Transport dispatch for Core requests: each mount rides either
//! the supervised websocket ([cicada_client::device::Link], the
//! default, with pushed change events and fail-fast while
//! disconnected) or plain signed HTTP requests (for deployments
//! whose proxies cannot carry websockets), selected by
//! `default_transport` and the per-mount `transport=` spec
//! parameter.

use serde::{Serialize, de::DeserializeOwned};

use crate::options::Transport;

/// Whether the error means "Core is unreachable over the mount's
/// transport" (the websocket being down, or an HTTP connect /
/// timeout failure) as opposed to a request-level failure.
/// Unreachability keeps serving last-synced contents and is logged
/// quietly; everything else is a real error.
pub use cicada_client::device::core_unreachable;

/// Whether Core refused to send the response because it does not
/// fit in one websocket message (413 in its place, see
/// [MAX_MESSAGE_BYTES]): the content, typically a file's, is too
/// large for the websocket transport, and only a mount with
/// `transport=http` can read it. Core handled the request before
/// refusing its response: for a write over the websocket, the
/// change went through (see [Api::write_discarding]). Over http it
/// is the request body refused before any handler ran: over Core's
/// limit ([MAX_HTTP_BODY_BYTES], read before a signature is
/// verified) or a proxy's lower one. Nothing was handled.
///
/// [MAX_MESSAGE_BYTES]: cicada_client::ws::MAX_MESSAGE_BYTES
/// [MAX_HTTP_BODY_BYTES]: cicada_client::MAX_HTTP_BODY_BYTES
pub fn too_large(e: &anyhow::Error) -> bool {
  e.downcast_ref::<cicada_client::reqwest::StatusCode>()
    == Some(&cicada_client::reqwest::StatusCode::PAYLOAD_TOO_LARGE)
}

/// The outcome of a write over `transport` whose response the
/// caller has no use for (see [Api::write_discarding]).
fn discard_response<R>(
  transport: Transport,
  result: anyhow::Result<R>,
) -> anyhow::Result<()> {
  match result {
    Ok(_) => Ok(()),
    // Core made the change, and only refused to send back its
    // answer: typically the node, with its whole contents.
    Err(e) if transport == Transport::Ws && too_large(&e) => {
      debug!(
        "Write response too large for the websocket, discarded | {e:#}"
      );
      Ok(())
    }
    Err(e) => Err(e),
  }
}

/// A handle dispatching typed reads / writes over one transport.
/// Same generic shape as the underlying clients, so call sites
/// only ever change which handle they hold.
#[derive(Debug, Clone, Copy)]
pub struct Api {
  transport: Transport,
}

impl Api {
  pub fn new(transport: Transport) -> Api {
    Api { transport }
  }

  pub fn read<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + cicada_client::api::read::CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    // One (debug) span per Core request, for the round trip as
    // the device sees it; Core's side of it joins as a child.
    let span = debug_span!(
      "CoreRequest",
      request = T::req_type(),
      transport = ?self.transport
    );
    span.in_scope(|| match self.transport {
      Transport::Ws => crate::device().link().read(request),
      // Through the device: while Core refuses it, its mounts do
      // not each go on asking (every refused request counts against
      // the address they share).
      Transport::Http => {
        crate::device().request(|client| client.read(request))
      }
    })
  }

  pub fn write<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + cicada_client::api::write::CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    let span = debug_span!(
      "CoreRequest",
      request = T::req_type(),
      transport = ?self.transport
    );
    span.in_scope(|| match self.transport {
      Transport::Ws => crate::device().link().write(request),
      Transport::Http => {
        crate::device().request(|client| client.write(request))
      }
    })
  }

  /// [Self::write] for a request whose response the caller has no
  /// use for. Over the websocket, a 413 ([too_large]) counts as
  /// done: Core made the change, and only refused to send back
  /// the response (a node write answers with the node, whole
  /// contents included, which can be over the message limit when
  /// the change itself is not). Over http it stays a failure: the
  /// body was refused (Core's 2 MiB limit or a proxy's), so the
  /// request was never handled.
  pub fn write_discarding<T>(&self, request: T) -> anyhow::Result<()>
  where
    T: Serialize + cicada_client::api::write::CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    discard_response(self.transport, self.write(request))
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::reqwest::StatusCode;

  #[test]
  fn only_a_413_is_too_large() {
    let status = |status: StatusCode| {
      anyhow::anyhow!("Core said no").context(status)
    };
    assert!(super::too_large(&status(StatusCode::PAYLOAD_TOO_LARGE)));
    // Also under more context, as callers add it.
    assert!(super::too_large(
      &status(StatusCode::PAYLOAD_TOO_LARGE)
        .context("Failed to get node")
    ));
    for other in [
      StatusCode::BAD_REQUEST,
      StatusCode::NOT_FOUND,
      StatusCode::INTERNAL_SERVER_ERROR,
    ] {
      assert!(!super::too_large(&status(other)));
    }
    assert!(!super::too_large(&anyhow::anyhow!("no status")));
  }

  #[test]
  fn a_discarded_413_is_done_over_the_websocket_only() {
    use crate::options::Transport;
    let failed = |status: StatusCode| -> anyhow::Result<u8> {
      Err(anyhow::anyhow!("Core said no").context(status))
    };
    let done = |transport, result| {
      super::discard_response(transport, result).is_ok()
    };
    for transport in [Transport::Ws, Transport::Http] {
      assert!(done(transport, Ok(1)));
      assert!(!done(transport, failed(StatusCode::BAD_REQUEST)));
      assert!(!done(transport, Err(anyhow::anyhow!("no status"))));
    }
    // Core committed the write, and replaced its oversized answer.
    assert!(done(
      Transport::Ws,
      failed(StatusCode::PAYLOAD_TOO_LARGE)
    ));
    // A proxy refused the request: nothing reached Core.
    assert!(!done(
      Transport::Http,
      failed(StatusCode::PAYLOAD_TOO_LARGE)
    ));
  }
}
