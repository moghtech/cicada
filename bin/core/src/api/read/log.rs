use cicada_client::{
  api::read::{GetActivity, ListLogs},
  entities::{
    capability::Capability,
    environment::EnvironmentId,
    typeid::{ResourceId as _, decode_any},
  },
};
use mogh_auth_server::request_ip::cidr::parse_cidr;
use mogh_error::{AddStatusCodeError as _, StatusCode};
use mogh_resolver::Resolve;
use uuid::Uuid;

use crate::{
  api::read::ReadArgs,
  db::{
    query::{self, log::LogFilters},
    sql::{Page, Sort},
  },
};

/// The database ids for a wire id filter. Malformed ids can't
/// match anything, so they are dropped rather than erroring, but
/// a filter left with no ids must still match nothing (an empty
/// filter means "no filter"), so it keeps the nil uuid.
fn filter_ids(ids: &[String]) -> Vec<Uuid> {
  let decoded = ids
    .iter()
    .filter_map(|id| decode_any(id).map(Uuid::from_u128))
    .collect::<Vec<_>>();
  if decoded.is_empty() && !ids.is_empty() {
    vec![Uuid::nil()]
  } else {
    decoded
  }
}

/// The environment ids among the wire ids of the `targets` /
/// `involving` filters, by their TypeID prefix
/// ([LogFilters::environment_ids]).
fn environment_ids<'a>(
  ids: impl Iterator<Item = &'a String>,
) -> Vec<Uuid> {
  ids
    .filter(|id| {
      id.rsplit_once('_').is_some_and(|(prefix, _)| {
        prefix.eq_ignore_ascii_case(EnvironmentId::PREFIX)
      })
    })
    .filter_map(|id| decode_any(id).map(Uuid::from_u128))
    .collect()
}

/// The networks for the ips filter: CIDR ranges or bare ips
/// (single host networks), IPv4-mapped entries canonicalized to
/// IPv4 like the recorded ips, host bits cleared. Blank entries (a
/// trailing comma in a typed list) are skipped. Unlike a malformed
/// id, a malformed range is refused (400) rather than dropped: the
/// filter would silently widen or match nothing, and either reads
/// like an answer.
fn filter_ips(
  ips: &[String],
) -> mogh_error::Result<Vec<ipnet::IpNet>> {
  ips
    .iter()
    .map(|entry| entry.trim())
    .filter(|entry| !entry.is_empty())
    .map(|entry| {
      parse_cidr(entry).map(|net| net.trunc()).map_err(|_| {
        mogh_error::anyhow::anyhow!(
          "Invalid ips filter entry '{entry}': expected an ip \
          (10.1.2.3) or a CIDR range (10.0.0.0/8)"
        )
        .status_code(StatusCode::BAD_REQUEST)
      })
    })
    .collect()
}

/// The most rows one [ListLogs] answers: the audit log grows
/// without bound, so `limit: 0` (everything) and larger limits are
/// capped to it, and the rest is paged through.
const LIST_LOGS_MAX_LIMIT: u32 = 1000;

impl Resolve<ReadArgs> for ListLogs {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::LogRead).await?;
    query::log::list_logs(
      LogFilters {
        operations: self.operations,
        actors: filter_ids(&self.actors),
        targets: filter_ids(&self.targets),
        involving: filter_ids(&self.involving),
        target_kinds: self.target_kinds,
        target_names: self
          .target_names
          .iter()
          .map(|name| name.trim().to_string())
          .collect(),
        ips: filter_ips(&self.ips)?,
        methods: self
          .methods
          .iter()
          .map(|method| method.trim().to_string())
          .filter(|method| !method.is_empty())
          .collect(),
        failed: self.failed,
        environment_ids: Some(environment_ids(
          self.targets.iter().chain(&self.involving),
        )),
      },
      &self.terms,
      Page::api(self.limit, self.page).capped(LIST_LOGS_MAX_LIMIT),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetActivity {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::LogRead).await?;
    let days = self.days.unwrap_or(7).clamp(1, 90);
    let top = self.top.unwrap_or(10).clamp(1, 100);
    // Postgres takes ' Europe/Berlin' as an unknown zone,
    // and a blank one just means "unset".
    let timezone = self
      .timezone
      .map(|tz| tz.trim().to_string())
      .filter(|tz| !tz.is_empty())
      .unwrap_or_else(|| String::from("UTC"));
    let window = query::dashboard::activity_window(
      chrono::Utc::now(),
      days,
      timezone,
    )
    .await?;
    query::dashboard::activity(window, top).await
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    filesystem::FilesystemId, user::UserId,
  };

  use super::*;

  /// An empty filter means no filter; malformed ids drop out; a
  /// filter left with nothing valid keeps the nil uuid so it still
  /// matches nothing.
  #[test]
  fn filter_ids_drop_garbage_but_never_widen() {
    assert!(filter_ids(&[]).is_empty());
    assert_eq!(
      filter_ids(&[String::from("garbage")]),
      vec![Uuid::nil()]
    );
    assert_eq!(
      filter_ids(&[String::from("user_tooshort"), String::new()]),
      vec![Uuid::nil()]
    );
    let user = UserId::from_u128(7);
    let filesystem = FilesystemId::from_u128(u128::MAX);
    assert_eq!(
      filter_ids(&[
        user.0.clone(),
        String::from("garbage"),
        filesystem.0.clone()
      ]),
      vec![Uuid::from_u128(7), Uuid::from_u128(u128::MAX)]
    );
  }

  /// Ranges and bare ips parse to networks with the host bits
  /// cleared and IPv4-mapped entries canonicalized; blanks are
  /// skipped; anything malformed is a 400.
  #[test]
  fn filter_ips_parse_or_refuse() {
    let ips = |entries: &[&str]| {
      filter_ips(
        &entries.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
      )
    };
    assert!(ips(&[]).unwrap().is_empty());
    assert!(ips(&["", "  "]).unwrap().is_empty());
    let parsed = ips(&[
      " 10.1.2.3/8",
      "192.168.1.7",
      "2001:db8::1/32",
      "::1",
      "::ffff:1.2.3.4",
      "::ffff:10.0.0.0/104",
    ])
    .unwrap()
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    assert_eq!(
      parsed,
      [
        "10.0.0.0/8",
        "192.168.1.7/32",
        "2001:db8::/32",
        "::1/128",
        "1.2.3.4/32",
        "10.0.0.0/8",
      ]
    );
    for bad in ["garbage", "10.0.0.0/33", "10.0.0", "2001:db8::/129"]
    {
      let err = ips(&["10.0.0.0/8", bad]).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bad}");
    }
  }
}
