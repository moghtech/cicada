import * as Types from "./types.js";

export type ReadResponses = {
  GetVersion: Types.GetVersionResponse;
  GetCoreInfo: Types.GetCoreInfoResponse;
  GetUsername: Types.GetUsernameResponse;
  Search: Types.SearchResponse;
  GetCounts: Types.GetCountsResponse;
  ListArchive: Types.ListArchiveResponse;

  // ==== GROUP ====
  ListGroups: Types.ListGroupsResponse;

  // ==== USER ====
  ListUsers: Types.ListUsersResponse;
  GetUser: Types.GetUserResponse;

  // ==== DEVICE ====
  ListDevices: Types.ListDevicesResponse;
  GetDevice: Types.GetDeviceResponse;
  GetDevicePublicKeyInfo: Types.GetDevicePublicKeyInfoResponse;

  // ==== ONBOARDING KEY ====
  ListOnboardingKeys: Types.ListOnboardingKeysResponse;
  GetOnboardingKey: Types.GetOnboardingKeyResponse;

  // ==== RECOVERY KEY ====
  ListRecoveryKeys: Types.ListRecoveryKeysResponse;

  // ==== POLICY ====
  ListPolicies: Types.ListPoliciesResponse;
  GetPolicy: Types.GetPolicyResponse;

  // ==== FILESYSTEM ====
  ListFilesystems: Types.ListFilesystemsResponse;
  GetFilesystem: Types.GetFilesystemResponse;
  ListArchivedFilesystems: Types.ListArchivedFilesystemsResponse;

  // ==== NODE ====
  ListNodes: Types.ListNodesResponse;
  GetNode: Types.GetNodeResponse;
  GetNodeInfo: Types.GetNodeInfoResponse;
  FindNode: Types.FindNodeResponse;
  FindNodeMetadata: Types.FindNodeMetadataResponse;
  FindNodeWithPath: Types.FindNodeWithPathResponse;
  GetFilesystemFiles: Types.GetFilesystemFilesResponse;
  ListArchivedNodes: Types.ListArchivedNodesResponse;

  // ==== CHECKPOINT ====
  ListCheckpoints: Types.ListCheckpointsResponse;
  GetCheckpoint: Types.GetCheckpointResponse;
  GetCheckpointInfo: Types.GetCheckpointInfoResponse;

  // ==== ENVIRONMENT ====
  ListEnvironments: Types.ListEnvironmentsResponse;
  GetEnvironment: Types.GetEnvironmentResponse;
  ListArchivedEnvironments: Types.ListArchivedEnvironmentsResponse;

  // ==== SECRET ====
  ListSecrets: Types.ListSecretsResponse;
  GetSecret: Types.GetSecretResponse;
  GetSecretInfo: Types.GetSecretInfoResponse;
  FindSecret: Types.FindSecretResponse;
  GetEnvironmentEnvFile: Types.GetEnvironmentEnvFileResponse;
  GetEnvironmentSecrets: Types.GetEnvironmentSecretsResponse;
  GetEnvironmentsFingerprint: Types.GetEnvironmentsFingerprintResponse;
  ListArchivedSecrets: Types.ListArchivedSecretsResponse;

  // ==== SECRET PROVIDER ====
  ListSecretProviders: Types.ListSecretProvidersResponse;
  ListArchivedSecretProviders: Types.ListArchivedSecretProvidersResponse;
  GetSecretProvider: Types.GetSecretProviderResponse;

  // ==== SECRET MAPPING ====
  ListSecretMappings: Types.ListSecretMappingsResponse;
  GetSecretMapping: Types.GetSecretMappingResponse;

  // ==== FILESYSTEM PROVIDER ====
  ListFilesystemProviders: Types.ListFilesystemProvidersResponse;
  ListArchivedFilesystemProviders: Types.ListArchivedFilesystemProvidersResponse;
  GetFilesystemProvider: Types.GetFilesystemProviderResponse;

  // ==== KEY PROVIDER ====
  ListKeyProviders: Types.ListKeyProvidersResponse;
  ListArchivedKeyProviders: Types.ListArchivedKeyProvidersResponse;
  GetKeyProvider: Types.GetKeyProviderResponse;

  // ==== LOGIN PROVIDER ====
  ListLoginProviders: Types.ListLoginProvidersResponse;
  ListTrustedIssuers: Types.ListTrustedIssuersResponse;
  ListTrustedIssuerRules: Types.ListTrustedIssuerRulesResponse;

  // ==== ENCRYPTION KEY ====
  ListEncryptionKeys: Types.ListEncryptionKeysResponse;
  ListArchivedEncryptionKeys: Types.ListArchivedEncryptionKeysResponse;
  GetEncryptionKey: Types.GetEncryptionKeyResponse;
  GetEncryptionKeyUsage: Types.GetEncryptionKeyUsageResponse;
  WrapKey: Types.WrapKeyResponse;
  UnwrapKey: Types.UnwrapKeyResponse;

  // ==== API KEY ====
  ListApiKeys: Types.ListApiKeysResponse;
  ListSigningKeys: Types.ListSigningKeysResponse;

  // ==== API TOKEN ====
  ListApiTokens: Types.ListApiTokensResponse;
  GetApiTokenInfo: Types.GetApiTokenInfoResponse;

  // ==== LOG ====
  ListLogs: Types.ListLogsResponse;
  GetActivity: Types.GetActivityResponse;
};

export type WriteResponses = {
  // ==== USER ====
  CreateUser: Types.CreateUserResponse;
  UpdateUser: Types.UpdateUserResponse;
  DeleteUser: Types.DeleteUserResponse;
  BatchDeleteUsers: Types.BatchDeleteUsersResponse;
  EndUserSessions: Types.EndUserSessionsResponse;

  // ==== DEVICE ====
  CreateDevice: Types.CreateDeviceResponse;
  UpdateDevice: Types.UpdateDeviceResponse;
  AddDevicePublicKey: Types.AddDevicePublicKeyResponse;
  RetireOtherDevicePublicKeys: Types.RetireOtherDevicePublicKeysResponse;
  DeleteDevice: Types.DeleteDeviceResponse;
  BatchDeleteDevices: Types.BatchDeleteDevicesResponse;
  SendDeviceCommand: Types.SendDeviceCommandResponse;

  // ==== ONBOARDING KEY ====
  CreateOnboardingKey: Types.CreateOnboardingKeyResponse;
  UpdateOnboardingKey: Types.UpdateOnboardingKeyResponse;
  DeleteOnboardingKey: Types.DeleteOnboardingKeyResponse;
  BatchDeleteOnboardingKeys: Types.BatchDeleteOnboardingKeysResponse;

  // ==== RECOVERY KEY ====
  CreateRecoveryKey: Types.CreateRecoveryKeyResponse;
  DeleteRecoveryKey: Types.DeleteRecoveryKeyResponse;
  BatchDeleteRecoveryKeys: Types.BatchDeleteRecoveryKeysResponse;
  RecoverDevice: Types.RecoverDeviceResponse;

  // ==== FILESYSTEM ====
  CreateFilesystem: Types.CreateFilesystemResponse;
  UpdateFilesystem: Types.UpdateFilesystemResponse;
  DeleteFilesystem: Types.DeleteFilesystemResponse;
  BatchDeleteFilesystems: Types.BatchDeleteFilesystemsResponse;
  RestoreFilesystem: Types.RestoreFilesystemResponse;
  BatchRestoreFilesystems: Types.BatchRestoreFilesystemsResponse;
  RefreshFilesystem: Types.RefreshFilesystemResponse;

  // ==== NODE ====
  CreateNode: Types.CreateNodeResponse;
  UpdateNode: Types.UpdateNodeResponse;
  UpdateNodeData: Types.UpdateNodeDataResponse;
  UpdateNodeDataBytes: Types.UpdateNodeDataBytesResponse;
  SyncFilesystemFiles: Types.SyncFilesystemFilesResponse;
  RotateNodeEnvelopeKey: Types.RotateNodeEnvelopeKeyResponse;
  MoveNode: Types.MoveNodeResponse;
  CopyNode: Types.CopyNodeResponse;
  DeleteNode: Types.DeleteNodeResponse;
  BatchDeleteNodes: Types.BatchDeleteNodesResponse;
  RestoreNode: Types.RestoreNodeResponse;
  BatchRestoreNodes: Types.BatchRestoreNodesResponse;

  // ==== CHECKPOINT ====
  UpdateCheckpoint: Types.UpdateCheckpointResponse;
  UpdateCheckpointEncryptionKey: Types.UpdateCheckpointEncryptionKeyResponse;
  RotateCheckpointEnvelopeKey: Types.RotateCheckpointEnvelopeKeyResponse;
  DeleteCheckpoint: Types.DeleteCheckpointResponse;
  BatchDeleteCheckpoints: Types.BatchDeleteCheckpointsResponse;

  // ==== SECRET ====
  CreateEnvironment: Types.CreateEnvironmentResponse;
  UpdateEnvironment: Types.UpdateEnvironmentResponse;
  DeleteEnvironment: Types.DeleteEnvironmentResponse;
  BatchDeleteEnvironments: Types.BatchDeleteEnvironmentsResponse;
  RestoreEnvironment: Types.RestoreEnvironmentResponse;
  BatchRestoreEnvironments: Types.BatchRestoreEnvironmentsResponse;

  CreateSecret: Types.CreateSecretResponse;
  UpdateSecret: Types.UpdateSecretResponse;
  UpdateSecretData: Types.UpdateSecretDataResponse;
  UpdateEnvironmentEnvFile: Types.UpdateEnvironmentEnvFileResponse;
  RotateSecretEnvelopeKey: Types.RotateSecretEnvelopeKeyResponse;
  DeleteSecret: Types.DeleteSecretResponse;
  BatchDeleteSecrets: Types.BatchDeleteSecretsResponse;
  RestoreSecret: Types.RestoreSecretResponse;
  BatchRestoreSecrets: Types.BatchRestoreSecretsResponse;

  // ==== SECRET MAPPING ====
  CreateSecretMapping: Types.CreateSecretMappingResponse;
  UpdateSecretMapping: Types.UpdateSecretMappingResponse;
  TestSecretMapping: Types.TestSecretMappingResponse;
  DeleteSecretMapping: Types.DeleteSecretMappingResponse;
  BatchDeleteSecretMappings: Types.BatchDeleteSecretMappingsResponse;

  // ==== SECRET PROVIDER ====
  CreateSecretProvider: Types.CreateSecretProviderResponse;
  UpdateSecretProvider: Types.UpdateSecretProviderResponse;
  UpdateSecretProviderEncryptionKey: Types.UpdateSecretProviderEncryptionKeyResponse;
  RotateSecretProviderEnvelopeKey: Types.RotateSecretProviderEnvelopeKeyResponse;
  TestSecretProvider: Types.TestSecretProviderResponse;
  DeleteSecretProvider: Types.DeleteSecretProviderResponse;
  BatchDeleteSecretProviders: Types.BatchDeleteSecretProvidersResponse;
  RestoreSecretProvider: Types.RestoreSecretProviderResponse;
  BatchRestoreSecretProviders: Types.BatchRestoreSecretProvidersResponse;

  // ==== FILESYSTEM PROVIDER ====
  CreateFilesystemProvider: Types.CreateFilesystemProviderResponse;
  UpdateFilesystemProvider: Types.UpdateFilesystemProviderResponse;
  UpdateFilesystemProviderEncryptionKey: Types.UpdateFilesystemProviderEncryptionKeyResponse;
  RotateFilesystemProviderEnvelopeKey: Types.RotateFilesystemProviderEnvelopeKeyResponse;
  RefreshFilesystemProvider: Types.RefreshFilesystemProviderResponse;
  TestFilesystemProvider: Types.TestFilesystemProviderResponse;
  DeleteFilesystemProvider: Types.DeleteFilesystemProviderResponse;
  BatchDeleteFilesystemProviders: Types.BatchDeleteFilesystemProvidersResponse;
  RestoreFilesystemProvider: Types.RestoreFilesystemProviderResponse;
  BatchRestoreFilesystemProviders: Types.BatchRestoreFilesystemProvidersResponse;

  // ==== KEY PROVIDER ====
  CreateKeyProvider: Types.CreateKeyProviderResponse;
  UpdateKeyProvider: Types.UpdateKeyProviderResponse;
  UpdateKeyProviderEncryptionKey: Types.UpdateKeyProviderEncryptionKeyResponse;
  RotateKeyProviderEnvelopeKey: Types.RotateKeyProviderEnvelopeKeyResponse;
  TestKeyProvider: Types.TestKeyProviderResponse;
  DeleteKeyProvider: Types.DeleteKeyProviderResponse;
  BatchDeleteKeyProviders: Types.BatchDeleteKeyProvidersResponse;
  RestoreKeyProvider: Types.RestoreKeyProviderResponse;
  BatchRestoreKeyProviders: Types.BatchRestoreKeyProvidersResponse;

  // ==== LOGIN PROVIDER ====
  RotateLoginProviderEnvelopeKey: Types.RotateLoginProviderEnvelopeKeyResponse;

  // ==== ENCRYPTION KEY ====
  CreateEncryptionKey: Types.CreateEncryptionKeyResponse;
  UpdateEncryptionKey: Types.UpdateEncryptionKeyResponse;
  InitializeEncryptionKey: Types.InitializeEncryptionKeyResponse;
  UninitializeEncryptionKey: Types.UninitializeEncryptionKeyResponse;
  RotateEncryptionKey: Types.RotateEncryptionKeyResponse;
  DeleteEncryptionKey: Types.DeleteEncryptionKeyResponse;
  BatchDeleteEncryptionKeys: Types.BatchDeleteEncryptionKeysResponse;
  RestoreEncryptionKey: Types.RestoreEncryptionKeyResponse;
  BatchRestoreEncryptionKeys: Types.BatchRestoreEncryptionKeysResponse;

  // ==== POLICY ====
  CreatePolicy: Types.CreatePolicyResponse;
  UpdatePolicy: Types.UpdatePolicyResponse;
  DeletePolicy: Types.DeletePolicyResponse;
  BatchDeletePolicies: Types.BatchDeletePoliciesResponse;

  // ==== API KEY ====
  UpdateApiKey: Types.UpdateApiKeyResponse;
  BatchDeleteApiKeys: Types.BatchDeleteApiKeysResponse;
  UpdateSigningKey: Types.UpdateSigningKeyResponse;
  BatchDeleteSigningKeys: Types.BatchDeleteSigningKeysResponse;

  // ==== API TOKEN ====
  CreateApiToken: Types.CreateApiTokenResponse;
  RenewApiToken: Types.RenewApiTokenResponse;
  RevokeApiToken: Types.RevokeApiTokenResponse;
};
