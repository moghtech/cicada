use utoipa::OpenApi;

use crate::api::write;

#[derive(OpenApi)]
#[openapi(
  paths(
    // USER
    write::create_user,
    write::update_user,
    write::delete_user,
    write::batch_delete_users,
    // DEVICE
    write::create_device,
    write::update_device,
    write::delete_device,
    write::batch_delete_devices,
    write::send_device_command,
    // ONBOARDING KEY
    write::create_onboarding_key,
    write::update_onboarding_key,
    write::delete_onboarding_key,
    write::batch_delete_onboarding_keys,
    // FILESYSTEM
    write::create_filesystem,
    write::update_filesystem,
    write::delete_filesystem,
    write::batch_delete_filesystems,
    write::restore_filesystem,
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
    // SECRET
    write::create_secret,
    write::update_secret,
    write::update_secret_data,
    write::update_environment_env_file,
    write::rotate_secret_envelope_key,
    write::delete_secret,
    write::batch_delete_secrets,
    write::restore_secret,
    // FILESYSTEM PROVIDER
    write::create_filesystem_provider,
    write::update_filesystem_provider,
    write::update_filesystem_provider_encryption_key,
    write::rotate_filesystem_provider_envelope_key,
    write::refresh_filesystem_provider,
    write::test_filesystem_provider,
    write::delete_filesystem_provider,
    write::batch_delete_filesystem_providers,
    write::restore_filesystem_provider,
    // SECRET PROVIDER
    write::create_secret_mapping,
    write::update_secret_mapping,
    write::test_secret_mapping,
    write::delete_secret_mapping,
    write::batch_delete_secret_mappings,
    write::create_secret_provider,
    write::update_secret_provider,
    write::update_secret_provider_encryption_key,
    write::rotate_secret_provider_envelope_key,
    write::test_secret_provider,
    write::delete_secret_provider,
    write::batch_delete_secret_providers,
    write::restore_secret_provider,
    // KEY PROVIDER
    write::create_key_provider,
    write::update_key_provider,
    write::update_key_provider_encryption_key,
    write::rotate_key_provider_envelope_key,
    write::test_key_provider,
    write::delete_key_provider,
    write::batch_delete_key_providers,
    write::restore_key_provider,
    // ENCRYPTION KEY
    write::create_encryption_key,
    write::update_encryption_key,
    write::initialize_encryption_key,
    write::uninitialize_encryption_key,
    write::rotate_encryption_key,
    write::delete_encryption_key,
    write::batch_delete_encryption_keys,
    write::restore_encryption_key,
    // POLICY
    write::create_policy,
    write::update_policy,
    write::delete_policy,
    write::batch_delete_policies,
    // API KEY
    write::update_api_key,
    write::batch_delete_api_keys,
    // API TOKEN
    write::create_api_token,
    write::renew_api_token,
    write::revoke_api_token,
  ),
)]
pub struct CicadaWriteApi;
