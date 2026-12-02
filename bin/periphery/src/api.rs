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

/// Whether Core refused what the request asked for, not the
/// device: a `404` (the filesystem, file or environment is gone) or
/// a `403` not granting it. Core's own answer only
/// ([answered_by_core](cicada_client::answered_by_core)): what
/// answers in its place while it restarts (a proxy's `404` page, a
/// firewall's `403`) says nothing of the mount. Never Core refusing
/// the device itself ([device_refused](cicada_client::device::device_refused):
/// disabled, or not taken from its address), nor a device key which
/// expired ([DEVICE_KEY_EXPIRED](cicada_client::entities::device::DEVICE_KEY_EXPIRED),
/// a recovery fixes it): the mounts keep serving through those, as
/// through a Core that is down. The application loader tells its
/// refused entries apart the same way (cicada_loader's cache
/// `refused`), but for the device refusal, on which it drops
/// everything.
pub fn refused(e: &anyhow::Error) -> bool {
  use cicada_client::reqwest::StatusCode;
  if !cicada_client::answered_by_core(e)
    || cicada_client::device::device_refused(e)
  {
    return false;
  }
  match e.downcast_ref::<StatusCode>() {
    Some(&StatusCode::NOT_FOUND) => true,
    Some(&StatusCode::FORBIDDEN) => !format!("{e:#}")
      .contains(cicada_client::entities::device::DEVICE_KEY_EXPIRED),
    _ => false,
  }
}

/// Tells if Core could not read the request: its answer is a `422`.
/// Core gives this answer for a request type that it does not know,
/// and for a request body that it cannot read. The cause is a Core
/// with a different version than this Periphery, for example an
/// older Core that does not have the request. A new try gets the
/// same answer until one of the two has a different version.
///
/// Only the answer of Core itself tells this
/// ([answered_by_core](cicada_client::answered_by_core)). A `422`
/// from a proxy tells nothing of Core.
pub fn not_understood(e: &anyhow::Error) -> bool {
  use cicada_client::reqwest::StatusCode;
  cicada_client::answered_by_core(e)
    && e.downcast_ref::<StatusCode>()
      == Some(&StatusCode::UNPROCESSABLE_ENTITY)
}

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
pub(crate) mod tests {
  use cicada_client::reqwest::StatusCode;

  /// Core's answer of `status` with its error `message`, as the
  /// clients make the error of it.
  pub(crate) fn core_answer(
    status: StatusCode,
    message: &str,
  ) -> anyhow::Error {
    cicada_client::answer_error(
      status,
      serde_json::json!({ "error": message, "trace": [] })
        .to_string()
        .as_bytes(),
    )
    .context("Failed to fetch env file for environments app/prod")
  }

  /// Only Core's own 403 / 404 for what was asked refuses the
  /// mount: not the device refused (disabled, its address), not an
  /// expired key, not a stand-in's answer, not another status.
  #[test]
  fn refused_is_core_refusing_what_the_mount_delivers() {
    use cicada_client::entities::device::{
      DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED, DEVICE_KEY_EXPIRED,
    };
    assert!(super::refused(&core_answer(
      StatusCode::FORBIDDEN,
      "Permission denied: this needs the 'secret:read' capability"
    )));
    assert!(super::refused(&core_answer(
      StatusCode::NOT_FOUND,
      "No environment found"
    )));
    for message in [
      DEVICE_DISABLED,
      DEVICE_ADDRESS_NOT_ALLOWED,
      DEVICE_KEY_EXPIRED,
    ] {
      assert!(
        !super::refused(&core_answer(StatusCode::FORBIDDEN, message)),
        "{message}"
      );
    }
    for status in [
      StatusCode::UNAUTHORIZED,
      StatusCode::BAD_REQUEST,
      StatusCode::INTERNAL_SERVER_ERROR,
    ] {
      assert!(
        !super::refused(&core_answer(status, "no")),
        "{status}"
      );
    }
    // A proxy's page in Core's place, and no answer at all.
    assert!(!super::refused(&cicada_client::answer_error(
      StatusCode::NOT_FOUND,
      b"404 page not found"
    )));
    assert!(!super::refused(&anyhow::anyhow!("unreachable")));
  }

  /// Only the 422 of Core itself tells that Core cannot read the
  /// request: not a different status, and not the 422 of a proxy.
  /// Such an answer is not a refusal of the source of the mount: the
  /// target of the mount stays as it is.
  #[test]
  fn a_422_of_core_is_a_request_that_core_cannot_read() {
    let unread = core_answer(
      StatusCode::UNPROCESSABLE_ENTITY,
      "Unknown request type \"FindNodeMetadataWithPath\"",
    );
    assert!(super::not_understood(&unread));
    assert!(!super::refused(&unread));
    for status in [
      StatusCode::BAD_REQUEST,
      StatusCode::FORBIDDEN,
      StatusCode::NOT_FOUND,
      StatusCode::INTERNAL_SERVER_ERROR,
    ] {
      assert!(
        !super::not_understood(&core_answer(status, "no")),
        "{status}"
      );
    }
    assert!(!super::not_understood(&cicada_client::answer_error(
      StatusCode::UNPROCESSABLE_ENTITY,
      b"unprocessable"
    )));
    assert!(!super::not_understood(&anyhow::anyhow!("unreachable")));
  }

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
