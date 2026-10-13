use utoipa::OpenApi;

use crate::api::read;

#[derive(OpenApi)]
#[openapi(
  paths(
    read::get_version,
    read::get_core_info,
    read::get_username,
    read::search,
    read::get_counts,
    // ARCHIVE
    read::list_archive,
    // DEVICE
    read::list_devices,
    read::get_device,
    read::get_device_public_key_info,
    // ONBOARDING KEY
    read::list_onboarding_keys,
    read::get_onboarding_key,
    // RECOVERY KEY
    read::list_recovery_keys,
    // FILESYSTEM
    read::list_filesystems,
    read::get_filesystem,
    read::list_archived_filesystems,
    // FILESYSTEM PROVIDER
    read::list_filesystem_providers,
    read::list_archived_filesystem_providers,
    read::get_filesystem_provider,
    // NODE
    read::list_nodes,
    read::get_node,
    read::get_node_info,
    read::find_node,
    read::find_node_metadata,
    read::find_node_with_path,
    read::list_archived_nodes,
    read::get_filesystem_files,
    // CHECKPOINT
    read::list_checkpoints,
    read::get_checkpoint,
    read::get_checkpoint_info,
    // ENVIRONMENT
    read::list_environments,
    read::get_environment,
    read::list_archived_environments,
    // SECRET
    read::list_secrets,
    read::get_secret,
    read::get_secret_info,
    read::find_secret,
    read::get_environment_env_file,
    read::get_environment_secrets,
    read::get_environments_fingerprint,
    read::list_archived_secrets,
    // SECRET MAPPING
    read::list_secret_mappings,
    read::get_secret_mapping,
    // SECRET PROVIDER
    read::list_secret_providers,
    read::list_archived_secret_providers,
    read::get_secret_provider,
    // KEY PROVIDER
    read::list_key_providers,
    read::list_archived_key_providers,
    read::get_key_provider,
    // LOGIN PROVIDER
    read::list_login_providers,
    read::list_trusted_issuers,
    read::list_trusted_issuer_rules,
    // ENCRYPTION KEY
    read::list_encryption_keys,
    read::list_archived_encryption_keys,
    read::get_encryption_key,
    read::get_encryption_key_usage,
    read::wrap_key,
    read::unwrap_key,
    // POLICY
    read::list_policies,
    read::get_policy,
    // GROUP
    read::list_groups,
    // API KEY
    read::list_api_keys,
    read::list_signing_keys,
    // API TOKEN
    read::list_api_tokens,
    read::get_api_token_info,
    // USER
    read::list_users,
    read::get_user,
    // LOG
    read::list_logs,
    read::get_activity,
  ),
)]
pub struct CicadaReadApi;
