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
      // client() is a cheap slot read after the first call; it
      // only fails while Core is unreachable before the public
      // key could be fetched, which reads as unreachable too.
      Transport::Http => crate::device().client()?.read(request),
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
      Transport::Http => crate::device().client()?.write(request),
    })
  }
}
