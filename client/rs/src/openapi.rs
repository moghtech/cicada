use mogh_auth_client::openapi::MoghAuthApi;
use utoipa::OpenApi;

mod read {
  pub use crate::api::read::*;
}

mod write {
  pub use crate::api::write::*;
}

#[derive(OpenApi)]
#[openapi(
  nest(
    (path = "/auth", api = MoghAuthApi)
  ),
  paths(
    // ======
    //  READ
    // ======
    read::get_version,
    read::get_core_info,
    read::get_username,
    read::search,
    read::get_counts,
    // DEVICE
    read::list_devices,
    read::get_device,
    // ONBOARDING KEY
    read::list_onboarding_keys,
    read::get_onboarding_key,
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
    read::find_node,
    read::find_node_with_path,
    read::list_archived_nodes,
    // CHECKPOINT
    read::list_checkpoints,
    read::get_checkpoint,
    read::get_checkpoint_info,
    // SECRET
    read::list_secrets,
    read::get_secret,
    read::get_secret_info,
    read::find_secret,
    read::list_environments,
    read::get_environment,
    read::list_archived_secrets,
    // SECRET PROVIDER
    read::list_secret_mappings,
    read::get_secret_mapping,
    read::list_secret_providers,
    read::list_archived_secret_providers,
    read::get_secret_provider,
    // ENCRYPTION KEY
    read::list_encryption_keys,
    read::list_archived_encryption_keys,
    read::get_encryption_key,
    read::get_encryption_key_usage,
    // POLICY
    read::list_policies,
    read::get_policy,
    // GROUP
    read::list_groups,
    // API KEY
    read::list_api_keys,
    // USER
    read::list_users,
    read::get_user,
    // LOG
    read::list_logs,
    // =======
    //  WRITE
    // =======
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
    write::update_node_encryption_key,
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
    // SECRET
    write::create_secret,
    write::update_secret,
    write::update_secret_data,
    write::update_secret_encryption_key,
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
    // ENCRYPTION KEY
    write::create_encryption_key,
    write::update_encryption_key,
    write::update_encryption_key_credential_key,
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
  ),
)]
pub struct CicadaApi;
