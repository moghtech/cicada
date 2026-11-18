use cicada_client::api::write::{
  AddDevicePublicKey, BatchDeleteDevices, CreateDevice, DeleteDevice,
  ReportHookRun, RetireOtherDevicePublicKeys,
  RetireOtherDevicePublicKeysResponse, SendDeviceCommand,
  SendDeviceCommandResponse, UpdateDevice,
};
use cicada_client::api::ws::{
  CoreWsFrame, KICK_KEY_REMOVED, WsCommand,
};
use cicada_client::entities::capability::Capability;
use cicada_client::entities::device::DeviceRecord;
use cicada_client::entities::typeid::ResourceId as _;
use mogh_auth_server::middleware::check_cidr_whitelist;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use crate::api::read::redact_unreached;
use crate::{
  api::{
    requirement::device_update,
    write::{WriteArgs, in_request_order},
  },
  auth::{
    middleware::Client,
    normalize_cidr_whitelist, normalize_opt_cidr_whitelist,
    trusted_issuer::{
      ensure_review_device_admin, is_review_device,
      review_device_refusal,
    },
  },
  db::query,
  names::{principal_groups, validate_label},
  permission::{Access, ensure_may_assign_groups},
  ws::registry,
};

impl Resolve<WriteArgs> for CreateDevice {
  #[instrument(
    "CreateDevice",
    skip_all,
    fields(
      operator = %client,
      device = super::span::text(&self.name),
      enabled = self.enabled,
      groups = super::span::joined(&self.groups),
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Only allow onboarding keys (onboarding their device) and the
    // users holding `device:create`.
    client.not_device()?;
    client.not_recovery_key()?;
    let access = match client {
      Client::User(_) => {
        let access = Access::of(client).await?;
        access.require(Capability::DeviceCreate)?;
        Some(access)
      }
      _ => None,
    };
    // Whether the request names a key (blanks are none).
    let keyed =
      self.public_keys.iter().any(|key| !key.trim().is_empty());
    if keyed {
      // The device's public keys are credentials: a workload user
      // sets none, and from a session they take a recent login (D16;
      // an onboarding key has no login).
      client.can_mint_credentials()?;
      args.require_recent_login()?;
    } else if matches!(client, Client::OnboardingKey(_)) {
      // A device onboards with the key it signs with from then on.
      query::device::require_public_key(&self.public_keys)?;
    }
    // Else a user creates the device without a key, to hand it a
    // recovery key later. It mints no credential, so a workload user
    // may (Terraform in CI prepares the devices), and no recent
    // login is asked: the recovery key giving the device its first
    // key is held to both.
    // Also the name a periphery onboarding picks for itself
    // (CICADA_DEVICE_NAME).
    self.name = validate_label("device", &self.name)?;
    // If called by onboarding key, make sure it gets exactly
    // these groups, and if no specific whitelist passed then also the
    // onboarding key's source ip whitelist.
    if let Client::OnboardingKey(key) = client {
      // ⚠️ IMPORTANT: When called with onboarding key,
      // ⚠️ MUST override the groups coming from the client,
      // ⚠️ otherwise client can set arbitrary groups.
      self.groups = key.groups.clone();
      // ⚠️ Same for the key lifetime: a device must not opt its
      // ⚠️ own keys out of expiring, nor out of being deleted once
      // ⚠️ gone.
      self.key_max_age_secs = key.device_key_max_age_secs;
      self.delete_after_disconnect_secs =
        key.device_delete_after_disconnect_secs;
      // If incoming request cidr whitelist is empty,
      // use the onboarding key cidr whitelist.
      if self.cidr_whitelist.is_empty()
        && !key.cidr_whitelist.is_empty()
      {
        self.cidr_whitelist = key.cidr_whitelist.clone();
      }
    }
    self.groups =
      principal_groups("groups", std::mem::take(&mut self.groups))?;
    self.cidr_whitelist = normalize_cidr_whitelist(std::mem::take(
      &mut self.cidr_whitelist,
    ))?;
    // A user creates the device within its managed groups, granted
    // nothing the user does not hold (an onboarding key gives its
    // own groups, which its creator was held to).
    if let Some(access) = &access {
      access
        .ensure_reaches(Capability::DeviceCreate, &self.groups)?;
      ensure_may_assign_groups(access, &self.groups, false).await?;
    }
    // No self-lockout: a periphery onboarding with its own
    // whitelist must be inside it, otherwise the device it creates
    // is refused (403) on its very next request and it waits on a
    // registration that can never work. (Admin-created devices are
    // configured for some other machine, so they are exempt.)
    if matches!(client, Client::OnboardingKey(_))
      && check_cidr_whitelist(*ip, &self.cidr_whitelist).is_err()
    {
      return Err(
        anyhow!(
          "The device whitelist does not include the onboarding ip \
          ({ip}): refusing to register a device that could not \
          connect"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let mut device = query::device::create_device(self).await?;
    // The answer on the reads' tier: the public keys with
    // `device:read` on the device (an onboarding key, which has no
    // grants, keeps the keys it just registered).
    if let Some(access) = &access {
      redact_unreached(access, std::slice::from_mut(&mut device));
    }
    Ok(device)
  }
}

//

impl Resolve<WriteArgs> for UpdateDevice {
  #[instrument(
    "UpdateDevice",
    skip_all,
    fields(
      operator = %client,
      device = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // New public keys take `device:credential`, the other fields
    // `device:update`: the request opens with one (see
    // device_update) and takes each part it sets.
    let access = Access::of(client).await?;
    access.require_any(&device_update(&self))?;
    let settings = self.name.is_some()
      || self.enabled.is_some()
      || self.groups.is_some()
      || self.cidr_whitelist.is_some()
      || self.key_max_age_secs.is_some()
      || self.delete_after_disconnect_secs.is_some();
    // New public keys are credentials (eg. the caller's own key on
    // an existing device): from a session, a recent login (D16).
    if self.public_keys.is_some() {
      access.require(Capability::DeviceCredential)?;
      client.can_mint_credentials()?;
      args.require_recent_login()?;
    }
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("device", name)?);
    }
    self.groups = self
      .groups
      .take()
      .map(|groups| principal_groups("groups", groups))
      .transpose()?;
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    // The device is within the caller's managed groups, before and
    // after; the groups it gains grant nothing the caller does not
    // hold. Checked against the groups read now, which the locked
    // row must still hold (409 otherwise).
    let current = query::device::get_device(&self.id.0).await?;
    let mut needs = Vec::new();
    if settings || self.public_keys.is_none() {
      needs.push(Capability::DeviceUpdate);
    }
    if self.public_keys.is_some() {
      needs.push(Capability::DeviceCredential);
    }
    if let Some(groups) = &self.groups {
      access.ensure_reaches(Capability::DeviceUpdate, groups)?;
    }
    let regroups = self.groups.is_some();
    let check = |groups: &[String]| {
      for capability in &needs {
        access.ensure_reaches_target(*capability, groups)?;
      }
      if regroups && groups != current.groups.as_slice() {
        return Err(super::user::groups_changed());
      }
      Ok(())
    };
    // The device reached first: the subset rule below names what
    // its groups grant, which a caller outside them is not to read.
    check(&current.groups)?;
    // A review device vouches for every rule of its issuer: its
    // keys are an admin's to set, whatever its own groups grant.
    if self.public_keys.is_some() {
      ensure_review_device_admin(
        client,
        &current.id.0,
        "set its public keys",
      )
      .await?;
    }
    // Its delete is an admin's (see DeleteDevice), so is having Core
    // delete it once it is gone a while: a delete by proxy. The
    // value it holds re-sent (Terraform sends every field) changes
    // nothing, and is no delete. Its other settings stay with
    // `device:update`.
    if self.delete_after_disconnect_secs.is_some_and(|secs| {
      secs != current.delete_after_disconnect_secs
    }) {
      ensure_review_device_admin(
        client,
        &current.id.0,
        "set when Core deletes it after a disconnect",
      )
      .await?;
    }
    // New keys hand the caller the device and everything its groups
    // grant it: then all its groups grant nothing the caller does not
    // hold (the subset rule, as at create), not just the ones it
    // gains.
    let groups = self.groups.as_ref().unwrap_or(&current.groups);
    let assigned = if self.public_keys.is_some() {
      groups.clone()
    } else {
      groups
        .iter()
        .filter(|group| !current.groups.contains(group))
        .cloned()
        .collect::<Vec<_>>()
    };
    ensure_may_assign_groups(&access, &assigned, false).await?;
    let device =
      query::device::update_device_checked(self, check).await?;
    // Any update can affect the session (enabled, groups → policy
    // resolution, the key it was signed with): kick the live
    // connection so the reconnect re-authenticates against the
    // fresh row.
    registry::kick(&device.id.0, "device updated");
    Ok(served(&access, device))
  }
}

//

impl Resolve<WriteArgs> for DeleteDevice {
  #[instrument(
    "DeleteDevice",
    skip_all,
    fields(
      operator = %client,
      device = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceDelete)?;
    // A review device is an admin's to delete (see
    // ensure_review_device_admin), refused once the device is
    // reached: a caller outside its groups learns nothing of it.
    let reviewer =
      !client.is_admin_user() && is_review_device(&self.id.0).await?;
    let device =
      query::device::delete_device_checked(self.id.0, |groups| {
        access
          .ensure_reaches_target(Capability::DeviceDelete, groups)?;
        if reviewer {
          return Err(review_device_refusal("delete it"));
        }
        Ok(())
      })
      .await?;
    registry::kick(&device.id.0, "device deleted");
    Ok(served(&access, device))
  }
}

impl Resolve<WriteArgs> for BatchDeleteDevices {
  #[instrument(
    "BatchDeleteDevices",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceDelete)?;
    // The devices outside the caller's managed groups are left out,
    // and so are the review devices for a caller who is not an admin
    // (see ensure_review_device_admin), like the other batch deletes
    // leave out what the caller may not delete.
    let ids = if client.is_admin_user() {
      self.ids.clone()
    } else {
      let reviewers =
        query::trusted_issuer::review_devices(None).await?;
      self
        .ids
        .iter()
        .filter(|id| {
          let review =
            matches!(id.to_u128(), Ok(id) if reviewers.contains(&id));
          if review {
            // The batch leaves it out: its record says why.
            crate::audit::refused_in_batch(*id);
          }
          !review
        })
        .cloned()
        .collect()
    };
    let mut devices = query::device::batch_delete_devices(
      ids,
      access.group_entries(Capability::DeviceDelete),
    )
    .await?;
    for device in &devices {
      registry::kick(&device.id.0, "device deleted");
    }
    in_request_order(&mut devices, &self.ids, |device| &device.id);
    redact_unreached(&access, &mut devices);
    Ok(devices)
  }
}

//

impl Resolve<WriteArgs> for SendDeviceCommand {
  #[instrument(
    "SendDeviceCommand",
    skip_all,
    fields(
      operator = %client,
      device = super::span::id(&self.device),
      command = ?self.command,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceCommand)?;
    // 404 on an unknown device id, distinct from a known device
    // that just is not connected.
    let device = query::device::get_device(&self.device.0).await?;
    access.ensure_reaches_target(
      Capability::DeviceCommand,
      &device.groups,
    )?;
    let delivered = match registry::get(&device.id.0) {
      Some(conn) => conn
        .outbound
        .try_send(CoreWsFrame::Command(WsCommand {
          command: self.command,
        }))
        .is_ok(),
      None => false,
    };
    Ok(SendDeviceCommandResponse { delivered })
  }
}

//

/// The device self-ops act on the device the request authenticated
/// as: no id is taken, so a device (or whoever holds one of its
/// keys) can never touch another device's keys. Admins manage a
/// device's keys through [UpdateDevice]. A review device rotates
/// its own keys too: the caller already connects as it, so they
/// change nothing about who can (see
/// [ensure_review_device_admin]).
fn own_device(client: &Client) -> mogh_error::Result<&DeviceRecord> {
  match client {
    Client::Device(device) => Ok(device),
    _ => Err(
      anyhow!(
        "This method is only for device clients (admins set a \
        device's public keys with UpdateDevice)"
      )
      .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

impl Resolve<WriteArgs> for AddDevicePublicKey {
  #[instrument(
    "AddDevicePublicKey",
    skip_all,
    fields(operator = %client)
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let device = own_device(client)?;
    // Adding a key changes nothing for the live session (it keeps
    // its own key), so no kick: the rotation must not drop the
    // mounts' connection before the new key is even in use.
    query::device::add_device_public_key(&device.id, &self.public_key)
      .await
  }
}

impl Resolve<WriteArgs> for ReportHookRun {
  #[instrument(
    "ReportHookRun",
    skip_all,
    fields(
      operator = %client,
      hook = super::span::text(&self.hook),
      attempt = self.attempt,
      failed = self.error.is_some(),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A device reports its own runs, like the key self-ops: no id
    // is taken, so nothing can write another device's log.
    let Client::Device(device) = client else {
      return Err(
        anyhow!(
          "This method is only for device clients: a device \
          reports its own hook runs"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    };
    // Over-long fields are stored cut (create_hook_run's bounds):
    // telemetry never bounces on its size. The insert prunes the
    // device's log to the configured cap; the retention task
    // backstops it and ages rows out.
    query::hook_run::create_hook_run(
      crate::db::sql::id_uuid(&device.id)?,
      crate::config::core_config().device_log_retention_cap,
      self,
    )
    .await
  }
}

impl Resolve<WriteArgs> for RetireOtherDevicePublicKeys {
  #[instrument(
    "RetireOtherDevicePublicKeys",
    skip_all,
    fields(operator = %client)
  )]
  async fn resolve(
    self,
    WriteArgs {
      client, device_key, ..
    }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let device = own_device(client)?;
    // The key that signed this request is the one kept (for a
    // websocket-tunneled request: the session's key, which is why a
    // rotation sends this over plain http under its new key).
    let keep = &device_key
      .as_ref()
      .context("Device request without its signing key")?
      .public_key;
    let retired = query::device::retire_other_device_public_keys(
      &device.id, keep,
    )
    .await?;
    // Only a session admitted under a retired key: the rotating
    // periphery's own socket (which reconnects under the new key),
    // or one opened with a key someone else added.
    for key in &retired {
      registry::kick_key(
        &device.id.0,
        &key.public_key,
        KICK_KEY_REMOVED,
      );
    }
    Ok(RetireOtherDevicePublicKeysResponse { retired })
  }
}

/// The device record a write answers with, on the tier of the reads
/// ([redact_unreached]): its keys with `device:read` reaching it.
fn served(access: &Access, mut record: DeviceRecord) -> DeviceRecord {
  redact_unreached(access, std::slice::from_mut(&mut record));
  record
}
