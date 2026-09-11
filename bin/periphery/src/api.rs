//! Transport dispatch for Core requests: each mount rides either
//! the supervised websocket ([crate::ws::CoreConnection] — the default,
//! with pushed change events and fail-fast while disconnected) or
//! plain signed HTTP requests (for deployments whose proxies
//! cannot carry websockets), selected by `default_transport` and
//! the per-mount `transport=` spec parameter.

use serde::{Serialize, de::DeserializeOwned};

use crate::options::Transport;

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
      Transport::Ws => crate::ws::link().read(request),
      // try_cicada is a cheap static lookup after the first call;
      // it only fails while Core is unreachable before the public
      // key could be fetched, which reads as unreachable too.
      Transport::Http => crate::onboard::try_cicada()?.read(request),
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
      Transport::Ws => crate::ws::link().write(request),
      Transport::Http => crate::onboard::try_cicada()?.write(request),
    })
  }
}

/// Whether the error means "Core is unreachable over the mount's
/// transport" — the websocket being down, or an HTTP connect /
/// timeout failure — as opposed to a request-level failure.
/// Unreachability keeps serving last-synced contents and is logged
/// quietly; everything else is a real error.
pub fn core_unreachable(e: &anyhow::Error) -> bool {
  e.downcast_ref::<cicada_client::ws::WsDisconnected>()
    .is_some()
    || e
      .downcast_ref::<cicada_client::reqwest::Error>()
      .is_some_and(|e| e.is_connect() || e.is_timeout())
}
