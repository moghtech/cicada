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
    read::get_health,
    read::get_my_access,
    read::get_effective_access,
    read::explain_access,
    // ARCHIVE
    read::list_archive,
    // DEVICE
    read::list_devices,
    read::get_device,
    read::get_device_public_key_info,
    read::list_hook_runs,
    // ONBOARDING KEY
    read::list_onboarding_keys,
    read::get_onboarding_key,
    // RECOVERY KEY
    read::list_recovery_keys,
    // FILESYSTEM
    read::list_filesystems,
    read::get_filesystem,
    read::list_archived_filesystems,
    // NODE
    read::list_nodes,
    read::get_node,
    read::get_node_info,
    read::find_node,
    read::find_node_metadata,
    read::find_node_with_path,
    read::find_node_metadata_with_path,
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
    // PROVIDER
    read::list_providers,
    read::list_archived_providers,
    read::get_provider,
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
    // ROLE
    read::list_roles,
    read::get_role,
    read::list_capabilities,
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
    read::list_group_members,
    read::get_user,
    // LOG
    read::list_logs,
    read::get_activity,
  ),
)]
pub struct CicadaReadApi;
