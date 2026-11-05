use axum::http::StatusCode;
use cicada_client::api::read::*;
use cicada_client::entities::capability::Capability;
use cicada_client::entities::encryption_key::{
  EncryptionKeyEntity, EncryptionKeyId, EncryptionKeyRecord,
};
use data_encoding::BASE64;
use mogh_encryption::{EnvelopeEncryptedData, Zeroizing, aead};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, redact_unread, served_record},
  clients::cicada::kms,
  db::{
    pool, query,
    sql::{Page, Sort},
  },
  encryption::{
    LoadedKey, convert_encryption_key, encryption_key_entities,
    encryption_keys, is_not_initialized, set_self_loading,
  },
  permission::Access,
};

impl Resolve<ReadArgs> for ListArchivedEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::EncryptionKeyRead)?;
    let keys = query::encryption_key::list_archived_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
      self.provider.as_ref(),
      access
        .granted::<EncryptionKeyId>(Capability::EncryptionKeyRead)
        .as_deref(),
    )
    .await?
    .into_iter()
    // Archived keys never load: `self_loading` stays false.
    .map(convert_encryption_key)
    .collect();
    Ok(keys)
  }
}

impl Resolve<ReadArgs> for ListEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A UI surface, for users. Devices call no key api: WrapKey /
    // UnwrapKey serve another Core, which connects as a user.
    client.users_only()?;
    let access = Access::of(client).await?;
    access.require(Capability::EncryptionKeyList)?;
    let records = query::encryption_key::list_all_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
      access
        .granted::<EncryptionKeyId>(Capability::EncryptionKeyList)
        .as_deref(),
    )
    .await?;
    served_keys(&access, records).await
  }
}

/// The entities of `records` as the client reads them: whole where
/// it holds `encryption_key:read` (the app key's unrotated secrets
/// counted), elsewhere on the redaction tier ([redact_unread]),
/// without the count it would drop. `self_loading` is no secret
/// (the Memory warnings need it): every client gets it.
pub(crate) async fn served_keys(
  access: &Access,
  records: Vec<EncryptionKeyRecord>,
) -> mogh_error::Result<Vec<EncryptionKeyEntity>> {
  let mut keys = if access.holds(Capability::EncryptionKeyRead) {
    encryption_key_entities(records).await?
  } else {
    let mut keys = records
      .into_iter()
      .map(convert_encryption_key)
      .collect::<Vec<_>>();
    set_self_loading(&mut keys).await?;
    keys
  };
  redact_unread(access, &mut keys);
  Ok(keys)
}

//

impl Resolve<ReadArgs> for GetEncryptionKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let access = Access::of(client).await?;
    access.require(Capability::EncryptionKeyList)?;
    let key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    let key = served_keys(&access, vec![key])
      .await?
      .pop()
      .context("No encryption key found with given ID")
      .status_code(StatusCode::NOT_FOUND)?;
    // Archived keys are the archive's: `encryption_key:read` only.
    served_record(
      &access,
      key,
      "No encryption key found with given ID",
    )
  }
}

//

/// What the key holds, each list narrowed to what the client's own
/// listings show it: `encryption_key:read` tells where the key's
/// data rests, never names or configuration outside the client's
/// scopes. `in_use` and `stored_bytes` count everything, as the
/// archive and a cipher change act on everything.
impl Resolve<ReadArgs> for GetEncryptionKeyUsage {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = crate::permission::Access::of(client).await?;
    access.ensure(Capability::EncryptionKeyRead, &self.id)?;
    // Ensure 404 on a bad id rather than empty usage.
    query::encryption_key::get_encryption_key(&self.id.0).await?;
    let (
      in_use,
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      providers,
      login_providers,
      users,
      supporter_key,
      stored_bytes,
      split_keys,
    ) = tokio::try_join!(
      query::encryption_key::encryption_key_in_use(pool(), &self.id),
      query::encryption_key::list_filesystems_by_encryption_key(
        &self.id
      ),
      query::environment::list_environments_by_encryption_key(
        &self.id
      ),
      query::encryption_key::list_nodes_by_encryption_key(&self.id),
      query::encryption_key::list_secrets_by_encryption_key(&self.id),
      query::encryption_key::list_checkpoints_by_encryption_key(
        &self.id
      ),
      query::provider::list_providers_by_encryption_key(&self.id),
      query::login_provider::list_login_providers_by_encryption_key(
        &self.id
      ),
      query::user::list_users_by_totp_encryption_key(&self.id),
      query::supporter_key::supporter_key_by_encryption_key(&self.id),
      query::conversion::stored_bytes(&self.id),
      query::encryption_key_part::split_keys_using(&self.id),
    )?;
    // The configuration is the admins' (ListLoginProviders is
    // theirs); `encryption_key:read` alone sees where the secret
    // rests, nothing else.
    let login_providers = if client.is_admin_user() {
      login_providers
    } else {
      login_providers
        .into_iter()
        .map(|mut record| {
          record.config = None;
          record
        })
        .collect()
    };
    // The issuers are the admins' too (ListTrustedIssuers), and
    // their record is the configuration: for anyone else only
    // `in_use` tells.
    let trusted_issuers = if client.is_admin_user() {
      query::trusted_issuer::list_trusted_issuer_records_by_encryption_key(
        &self.id,
      )
      .await?
    } else {
      Vec::new()
    };
    let mut filesystems = filesystems
      .into_iter()
      .filter(|filesystem| {
        access.allows(Capability::FilesystemList, &filesystem.id)
      })
      .collect::<Vec<_>>();
    let mut environments = environments
      .into_iter()
      .filter(|environment| {
        access.allows(Capability::EnvironmentList, &environment.id)
      })
      .collect::<Vec<_>>();
    // The per-client capabilities every serving read fills (see
    // FilesystemRecord::capabilities and
    // EnvironmentRecord::capabilities).
    access.mark_filesystems(&mut filesystems);
    access.mark_environments(&mut environments);
    // The nodes the client lists: on a filesystem held whole, or
    // covered by a path entry (their paths looked up for those).
    let files = access.file_scope(Capability::FileList);
    let partial = nodes
      .iter()
      .filter(|node| !files.whole(&node.filesystem))
      .map(|node| crate::db::sql::id_uuid(&node.id))
      .collect::<mogh_error::Result<Vec<_>>>()?;
    let paths = query::node::node_paths(&partial).await?;
    let nodes = nodes
      .into_iter()
      .filter(|node| {
        files.whole(&node.filesystem)
          || crate::db::sql::id_uuid(&node.id).is_ok_and(|id| {
            paths.get(&id).is_some_and(|path| {
              files.covers(&node.filesystem, path)
            })
          })
      })
      .collect();
    let secrets = secrets
      .into_iter()
      .filter(|secret| {
        access.allows(Capability::SecretList, &secret.environment)
      })
      .collect();
    let containers = query::checkpoint::checkpoint_containers(
      &checkpoints
        .iter()
        .map(|checkpoint| checkpoint.id.clone())
        .collect::<Vec<_>>(),
    )
    .await?;
    let checkpoints = checkpoints
      .into_iter()
      .filter(|checkpoint| {
        use query::checkpoint::CheckpointContainer::*;
        match containers.get(&checkpoint.id.0) {
          Some(Filesystem(filesystem)) => {
            access.allows(Capability::FileList, filesystem)
          }
          Some(Environment(environment)) => {
            access.allows(Capability::SecretList, environment)
          }
          None => false,
        }
      })
      .collect();
    let mut providers = providers
      .into_iter()
      .filter(|provider| {
        access.allows(Capability::ProviderList, &provider.id)
      })
      .collect::<Vec<_>>();
    super::redact_unread(&access, &mut providers);
    // The users `user:read` shows: an admin's to an admin alone.
    let users = users
      .into_iter()
      .filter(|user| {
        matches!(access, crate::permission::Access::Admin)
          || (!user.admin
            && access.reaches(Capability::UserRead, &user.groups))
      })
      .collect();
    // The Split keys holding a share under the key, among those the
    // client lists.
    let split_keys = served_keys(
      &access,
      split_keys
        .into_iter()
        .filter(|key| {
          access.allows(Capability::EncryptionKeyList, &key.id)
        })
        .collect(),
    )
    .await?;
    Ok(GetEncryptionKeyUsageResponse {
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      providers,
      login_providers,
      trusted_issuers,
      users,
      supporter_key: supporter_key.is_some(),
      in_use,
      stored_bytes,
      split_keys,
    })
  }
}

// ================
//  WRAP / UNWRAP (Cicada as a KMS)
// ================

/// The key of a wrap / unwrap call: found by id or (active) name
/// among the keys the client is granted (403 otherwise, the same
/// for a key that does not exist, so a client scoped to specific
/// keys learns nothing about the others — see
/// [crate::permission::usable_kms_key]), holding the kms flag (403
/// otherwise), active (409: wrap / unwrap resume when it is
/// restored), and loaded — so a failure of the key's own chain
/// surfaces as what it is, never as a blob that "does not unwrap".
/// The loaded material is returned and used directly, so a
/// concurrent uninitialize / archive between this and the crypto
/// call cannot reload (and mislabel a chain failure as a bad blob).
async fn kms_key(
  client: &crate::auth::middleware::Client,
  reference: &str,
) -> mogh_error::Result<(EncryptionKeyRecord, LoadedKey)> {
  let access = crate::permission::Access::of(client).await?;
  let key =
    crate::permission::usable_kms_key(&access, reference).await?;
  if !key.kms {
    return Err(
      anyhow!(
        "Encryption key '{}' does not serve the WrapKey / \
        UnwrapKey api (an admin sets the kms flag with \
        UpdateEncryptionKey)",
        key.name
      )
      .status_code(StatusCode::FORBIDDEN),
    );
  }
  if key.archived.is_some() {
    return Err(
      anyhow!(
        "Encryption key '{}' is archived; wrap / unwrap resume \
        when it is restored",
        key.name
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  let loaded = match encryption_keys().get_or_insert(&key.id.0).await
  {
    Ok(loaded) => loaded,
    Err(e) => {
      return Err(if is_not_initialized(&e) {
        e.error
          .context(format!(
            "Encryption key '{}' awaits initialization",
            key.name
          ))
          .status_code(StatusCode::CONFLICT)
      } else {
        e
      });
    }
  };
  Ok((key, loaded))
}

/// 400 when `context` (the associated data a wrap binds) exceeds
/// the cap.
fn validate_context(context: &str) -> mogh_error::Result<()> {
  if context.len() > kms::MAX_CONTEXT_BYTES {
    return Err(
      anyhow!(
        "'context' is at most {} bytes",
        kms::MAX_CONTEXT_BYTES
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

impl Resolve<ReadArgs> for WrapKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // The cheap input checks come before the key is looked up or
    // loaded (a remote key loads through its own provider chain).
    validate_context(&self.context)?;
    let plaintext = Zeroizing::new(
      BASE64
        .decode(self.plaintext.trim().as_bytes())
        .context("'plaintext' must be standard base64")
        .status_code(StatusCode::BAD_REQUEST)?,
    );
    if plaintext.is_empty() || plaintext.len() > kms::MAX_WRAP_BYTES {
      return Err(
        anyhow!(
          "'plaintext' must decode to 1..={} bytes: WrapKey wraps \
          key material, not bulk data",
          kms::MAX_WRAP_BYTES
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let (_key, loaded) = kms_key(client, &self.key).await?;
    // The associated data is the context behind the kms domain
    // prefix, never the bare context: blobs and this Core's row
    // envelopes must stay cryptographically disjoint (see
    // [kms::wrap_aad]).
    let EnvelopeEncryptedData { key, data } = aead::envelope_encrypt(
      &plaintext,
      &loaded.key,
      &kms::wrap_aad(&self.context),
      loaded.cipher,
    )?;
    Ok(WrapKeyResponse {
      blob: kms::encode_blob(
        &cicada_client::entities::EncryptedData {
          key: key.data,
          key_nonce: key.nonce,
          data: data.data,
          data_nonce: data.nonce,
        },
      )?,
    })
  }
}

impl Resolve<ReadArgs> for UnwrapKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    validate_context(&self.context)?;
    let data = kms::decode_blob(&self.blob)
      .status_code(StatusCode::BAD_REQUEST)?;
    let (key, loaded) = kms_key(client, &self.key).await?;
    let envelope = EnvelopeEncryptedData {
      key: mogh_encryption::EncryptedData {
        data: data.key,
        nonce: data.key_nonce,
      },
      data: mogh_encryption::EncryptedData {
        data: data.data,
        nonce: data.data_nonce,
      },
    };
    // Decrypted with the material loaded above (never a reload),
    // so a failure here is the blob's alone — and never echoed:
    // the blob simply does not unwrap under this key.
    let plaintext = match aead::envelope_decrypt(
      &envelope,
      &loaded.key,
      &kms::wrap_aad(&self.context),
    ) {
      Ok(plaintext) => plaintext,
      Err(_) => {
        return Err(
          anyhow!(
            "The blob does not unwrap under encryption key '{}' \
            (wrong key, blob or context)",
            key.name
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    };
    Ok(UnwrapKeyResponse {
      plaintext: BASE64.encode(&plaintext),
    })
  }
}
