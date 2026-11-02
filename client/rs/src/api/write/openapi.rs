use utoipa::OpenApi;

use crate::api::write;

#[derive(OpenApi)]
#[openapi(
  paths(
    // USER
    write::create_user,
    write::update_user,
    write::assign_user_groups,
    write::delete_user,
    write::batch_delete_users,
    write::end_user_sessions,
    // DEVICE
    write::create_device,
    write::update_device,
    write::add_device_public_key,
    write::retire_other_device_public_keys,
    write::delete_device,
    write::batch_delete_devices,
    write::send_device_command,
    write::report_hook_run,
    // ONBOARDING KEY
    write::create_onboarding_key,
    write::update_onboarding_key,
    write::delete_onboarding_key,
    write::batch_delete_onboarding_keys,
    // RECOVERY KEY
    write::create_recovery_key,
    write::delete_recovery_key,
    write::batch_delete_recovery_keys,
    write::recover_device,
    // FILESYSTEM
    write::create_filesystem,
    write::update_filesystem,
    write::delete_filesystem,
    write::batch_delete_filesystems,
    write::restore_filesystem,
    write::batch_restore_filesystems,
    write::refresh_filesystem,
    // NODE
    write::create_node,
    write::update_node,
    write::update_node_data,
    write::update_node_data_bytes,
    write::rotate_node_envelope_key,
    write::move_node,
    write::copy_node,
    write::delete_node,
    write::batch_delete_nodes,
    write::restore_node,
    write::batch_restore_nodes,
    write::sync_filesystem_files,
    // CHECKPOINT
    write::update_checkpoint,
    write::update_checkpoint_encryption_key,
    write::rotate_checkpoint_envelope_key,
    write::delete_checkpoint,
    write::batch_delete_checkpoints,
    // ENVIRONMENT
    write::create_environment,
    write::update_environment,
    write::delete_environment,
    write::batch_delete_environments,
    write::restore_environment,
    write::batch_restore_environments,
    // SECRET
    write::create_secret,
    write::update_secret,
    write::update_secret_data,
    write::update_environment_env_file,
    write::rotate_secret_envelope_key,
    write::delete_secret,
    write::batch_delete_secrets,
    write::restore_secret,
    write::batch_restore_secrets,
    // SECRET MAPPING
    write::create_secret_mapping,
    write::update_secret_mapping,
    write::test_secret_mapping,
    write::delete_secret_mapping,
    write::batch_delete_secret_mappings,
    // PROVIDER
    write::create_provider,
    write::update_provider,
    write::update_provider_encryption_key,
    write::rotate_provider_envelope_key,
    write::test_provider,
    write::test_repository,
    write::refresh_provider,
    write::delete_provider,
    write::batch_delete_providers,
    write::restore_provider,
    write::batch_restore_providers,
    // LOGIN PROVIDER
    write::rotate_login_provider_envelope_key,
    // TRUSTED ISSUER
    write::rotate_trusted_issuer_envelope_key,
    // ENCRYPTION KEY
    write::create_encryption_key,
    write::update_encryption_key,
    write::initialize_encryption_key,
    write::uninitialize_encryption_key,
    write::rotate_encryption_key,
    write::delete_encryption_key,
    write::batch_delete_encryption_keys,
    write::restore_encryption_key,
    write::batch_restore_encryption_keys,
    // POLICY
    write::create_policy,
    write::update_policy,
    write::delete_policy,
    write::batch_delete_policies,
    // ROLE
    write::create_role,
    write::update_role,
    write::reset_role,
    write::delete_role,
    write::batch_delete_roles,
    // API KEY
    write::update_api_key,
    write::batch_delete_api_keys,
    write::update_signing_key,
    write::batch_delete_signing_keys,
    // API TOKEN
    write::create_api_token,
    write::renew_api_token,
    write::revoke_api_token,
  ),
)]
pub struct CicadaWriteApi;
