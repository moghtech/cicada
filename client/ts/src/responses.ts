import * as Types from "./types.js";

export type ReadResponses = {
  GetVersion: Types.GetVersionResponse;
  GetCoreInfo: Types.GetCoreInfoResponse;
  GetUsername: Types.GetUsernameResponse;
  Search: Types.SearchResponse;
  GetCounts: Types.GetCountsResponse;
  GetHealth: Types.GetHealthResponse;
  ListArchive: Types.ListArchiveResponse;
  GetMyAccess: Types.GetMyAccessResponse;
  GetEffectiveAccess: Types.GetEffectiveAccessResponse;
  ExplainAccess: Types.ExplainAccessResponse;

  // ==== GROUP ====
  ListGroups: Types.ListGroupsResponse;

  // ==== USER ====
  ListUsers: Types.ListUsersResponse;
  GetUser: Types.GetUserResponse;
  ListGroupMembers: Types.ListGroupMembersResponse;

  // ==== DEVICE ====
  ListDevices: Types.ListDevicesResponse;
  GetDevice: Types.GetDeviceResponse;
  GetDevicePublicKeyInfo: Types.GetDevicePublicKeyInfoResponse;
  ListHookRuns: Types.ListHookRunsResponse;

  // ==== ONBOARDING KEY ====
  ListOnboardingKeys: Types.ListOnboardingKeysResponse;
  GetOnboardingKey: Types.GetOnboardingKeyResponse;

  // ==== RECOVERY KEY ====
  ListRecoveryKeys: Types.ListRecoveryKeysResponse;

  // ==== POLICY ====
  ListPolicies: Types.ListPoliciesResponse;
  GetPolicy: Types.GetPolicyResponse;

  // ==== ROLE ====
  ListRoles: Types.ListRolesResponse;
  GetRole: Types.GetRoleResponse;
  ListCapabilities: Types.ListCapabilitiesResponse;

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
  FindNodeMetadataWithPath: Types.FindNodeMetadataWithPathResponse;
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

  // ==== PROVIDER ====
  ListProviders: Types.ListProvidersResponse;
  ListArchivedProviders: Types.ListArchivedProvidersResponse;
  GetProvider: Types.GetProviderResponse;

  // ==== SECRET MAPPING ====
  ListSecretMappings: Types.ListSecretMappingsResponse;
  GetSecretMapping: Types.GetSecretMappingResponse;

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
  AssignUserGroups: Types.AssignUserGroupsResponse;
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
  ReportHookRun: Types.ReportHookRunResponse;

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

  // ==== PROVIDER ====
  CreateProvider: Types.CreateProviderResponse;
  UpdateProvider: Types.UpdateProviderResponse;
  UpdateProviderEncryptionKey: Types.UpdateProviderEncryptionKeyResponse;
  RotateProviderEnvelopeKey: Types.RotateProviderEnvelopeKeyResponse;
  TestProvider: Types.TestProviderResponse;
  TestRepository: Types.TestRepositoryResponse;
  RefreshProvider: Types.RefreshProviderResponse;
  DeleteProvider: Types.DeleteProviderResponse;
  BatchDeleteProviders: Types.BatchDeleteProvidersResponse;
  RestoreProvider: Types.RestoreProviderResponse;
  BatchRestoreProviders: Types.BatchRestoreProvidersResponse;

  // ==== LOGIN PROVIDER ====
  RotateLoginProviderEnvelopeKey: Types.RotateLoginProviderEnvelopeKeyResponse;

  // ==== TRUSTED ISSUER ====
  RotateTrustedIssuerEnvelopeKey: Types.RotateTrustedIssuerEnvelopeKeyResponse;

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

  // ==== ROLE ====
  CreateRole: Types.CreateRoleResponse;
  UpdateRole: Types.UpdateRoleResponse;
  ResetRole: Types.ResetRoleResponse;
  DeleteRole: Types.DeleteRoleResponse;
  BatchDeleteRoles: Types.BatchDeleteRolesResponse;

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

// Compile-time completeness: every request variant must have an
// entry above. A missing key fails these mapped types right here
// (instead of deep in the `read` / `write` generics of lib.ts).
type _EveryReadMapped = {
  [T in Types.ReadRequest["type"]]: ReadResponses[T];
};
type _EveryWriteMapped = {
  [T in Types.WriteRequest["type"]]: WriteResponses[T];
};
