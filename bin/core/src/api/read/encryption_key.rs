use axum::http::StatusCode;
use cicada_client::api::read::*;
use cicada_client::entities::encryption_key::{
  EncryptionKeyEntity, EncryptionKeyRecord,
};
use data_encoding::BASE64;
use mogh_encryption::{EnvelopeEncryptedData, Zeroizing, aead};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, redact_for_client},
  auth::middleware::Client,
  clients::cicada::kms,
  db::{
    pool, query,
    sql::{Page, Sort},
  },
  encryption::{
    LoadedKey, convert_encryption_key, encryption_key_entities,
    encryption_keys, is_not_initialized, set_self_loading,
  },
  permission::hide_archived,
};

impl Resolve<ReadArgs> for ListArchivedEncryptionKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let keys = query::encryption_key::list_archived_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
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
    client.users_only()?;
    let records = query::encryption_key::list_all_encryption_keys(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
    )
    .await?;
    served_keys(client, records).await
  }
}

/// The entities of `records` as `client` reads them: an admin's
/// whole (the app key's unrotated secrets counted), everyone
/// else's on the redaction tier ([redact_for_client]), without the
/// count it would drop. `self_loading` is no secret (the Memory
/// warnings need it): every client gets it.
async fn served_keys(
  client: &Client,
  records: Vec<EncryptionKeyRecord>,
) -> mogh_error::Result<Vec<EncryptionKeyEntity>> {
  let mut keys = if client.is_admin_user() {
    encryption_key_entities(records).await?
  } else {
    let mut keys = records
      .into_iter()
      .map(convert_encryption_key)
      .collect::<Vec<_>>();
    set_self_loading(&mut keys).await?;
    keys
  };
  redact_for_client(client, &mut keys);
  Ok(keys)
}

//

impl Resolve<ReadArgs> for GetEncryptionKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    // Archived keys are the archive's: admins only.
    hide_archived(
      client,
      key.archived.is_some(),
      "No encryption key found with given ID",
    )?;
    served_keys(client, vec![key])
      .await?
      .pop()
      .context("No encryption key found with given ID")
      .status_code(StatusCode::NOT_FOUND)
  }
}

//

impl Resolve<ReadArgs> for GetEncryptionKeyUsage {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // Ensure 404 on a bad id rather than empty usage.
    query::encryption_key::get_encryption_key(&self.id.0).await?;
    let (
      in_use,
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      key_providers,
      login_providers,
      users,
      supporter_key,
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
      query::encryption_key::list_secret_providers_by_encryption_key(
        &self.id
      ),
      query::filesystem_provider::list_filesystem_providers_by_encryption_key(
        &self.id
      ),
      query::key_provider::list_key_providers_by_encryption_key(
        &self.id
      ),
      query::login_provider::list_login_providers_by_encryption_key(
        &self.id
      ),
      query::user::list_users_by_totp_encryption_key(&self.id),
      query::supporter_key::supporter_key_by_encryption_key(&self.id),
    )?;
    // The configuration is the super admins' (ListLoginProviders is
    // theirs); an admin sees where the secret rests, nothing else.
    let login_providers = if client.as_user()?.super_admin {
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
    // Admin only: every filesystem is writable to the caller, and
    // every environment readable and writable (the per client
    // flags every serving read fills, see FilesystemRecord::write
    // and EnvironmentRecord::read / write).
    let filesystems = filesystems
      .into_iter()
      .map(|mut filesystem| {
        filesystem.write = true;
        filesystem
      })
      .collect();
    let environments = environments
      .into_iter()
      .map(|mut environment| {
        environment.read = true;
        environment.write = true;
        environment
      })
      .collect();
    Ok(GetEncryptionKeyUsageResponse {
      filesystems,
      environments,
      nodes,
      secrets,
      checkpoints,
      secret_providers,
      filesystem_providers,
      key_providers,
      login_providers,
      users,
      supporter_key: supporter_key.is_some(),
      in_use,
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
  let access = crate::permission::client_kms_access(client).await?;
  let key =
    crate::permission::usable_kms_key(&access, reference).await?;
  if !key.kms {
    return Err(
      anyhow!(
        "Encryption key '{}' does not serve the WrapKey / \
        UnwrapKey api (a super admin sets the kms flag with \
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
