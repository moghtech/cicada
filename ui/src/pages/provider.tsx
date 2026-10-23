import { providerConnectionFields } from "@/components/provider-config";
import {
  credentialFields,
  identityFields,
  ProviderDetails,
  ProviderPageHeader,
  useProviderPage,
} from "@/components/provider-page";
import ServesBadges from "@/components/provider-serves";
import {
  KIND_MODULES,
  kindDescription,
  type RepositoryTest,
} from "@/kinds/provider";
import { gitEndpointDescription } from "@/kinds/provider/git";
import { OVH_TOKEN_ENDPOINT, ovhKmsLabels } from "@/kinds/provider/ovh";
import { OVH_CERTIFICATE_HIDDEN } from "@/lib/ovh-kms";
import { KEYSTONE_AUTH_ENDPOINT } from "@/kinds/shared/connections";
import {
  forbiddenMessage,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { hostPathDescription } from "@/lib/host-paths";
import { allows, useMyAccess } from "@/lib/access";
import {
  appKeyLoadChain,
  KEYS_LIVE_ON_CUSTODY,
  keysLiveOn,
  planProviderSave,
  providerHttpWarning,
  providerServes,
  type ProviderConfig,
} from "@/lib/provider";
import {
  Alert,
  Button,
  Group,
  Popover,
  Stack,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  CopyText,
  EntityPage,
  PageGuard,
  Section,
  InfoRow,
} from "mogh_ui";
import { useState } from "react";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import { EncryptionKeysTable } from "@/pages/encryption/keys";
import SecretMappingsTable from "@/pages/environments/mappings";
import { FilesystemsTable } from "@/pages/filesystems/filesystems";
import { credentialModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError } from "@/lib/cicada";
import { keyedByParam } from "@/lib/keyed-page";
import { planIdentity } from "@/lib/provider-save";
import { vaultSettingErrors } from "@/lib/vault";

const { OvhKms, Barbican, Vault, Git } = Types.ProviderKind;

/** Why the connection and credential inputs are disabled without
 * `provider:connect`. */
const CONNECT_NEEDED =
  "Changing the connection or the credential takes provider:connect.";

/** Why the bootstrap key is disabled without `provider:update`. */
const BOOTSTRAP_KEY_NEEDS_UPDATE =
  "Moving the stored credential to another bootstrap key takes provider:update.";
const { EncryptionKeys, Secrets, Filesystems } = Types.ProviderResource;

/** Keyed by the provider id ([keyedByParam]): the config draft (a
 * typed credential included), a 403 lock, the tested repository and
 * its refs, and the tables' selections belong to one provider. */
export default keyedByParam("provider", ProviderPage);

/** What the provider's writes (and a refresh) change: its own reads,
 * and what is served through it: the keys on it, the mappings and
 * their environments, the filesystems sourced from it with their
 * files. */
const INVALIDATE = [
  "ListProviders",
  "GetProvider",
  "ListEncryptionKeys",
  "ListSecretMappings",
  "GetSecretMapping",
  "ListEnvironments",
  "ListFilesystems",
  "GetFilesystem",
  "ListNodes",
  "FindNode",
  "FindNodeMetadata",
] as const;

function ProviderPage() {
  const { provider: _provider } = useParams() as { provider: string };

  const { data: provider, isPending } = useRead("GetProvider", {
    id: _provider,
  });

  useSetTitle(provider ? provider.name + " | Providers" : undefined);

  // Why the connection and credential can't be changed: a 403 the
  // lists could not foresee, kept until the page reloads.
  const [forbidden, setForbidden] = useState<string>();
  const page = useProviderPage({
    provider,
    invalidate: INVALIDATE,
    /** A 403 on the connection / credential: say why, drop the draft
     * (it cannot be saved) and lock the config. */
    onError: (e, dropDraft) => {
      const message = forbiddenMessage(e);
      if (!message) return;
      setForbidden(message);
      dropDraft();
    },
  });
  const { admin, archived, canRead, canUpdate, canConnect } = page;
  const inv = useInvalidate();
  const serves = provider ? providerServes(provider) : [];
  const servesKeys = serves.includes(EncryptionKeys);
  const servesSecrets = serves.includes(Secrets);
  const servesFilesystems = serves.includes(Filesystems);
  const module = provider && KIND_MODULES[provider.kind];

  // The active keys living on the provider: the delete guard, and
  // the custody changing its connection takes. Archived keys still
  // pin it, surfaced by the server.
  const { data: keys } = useRead(
    "ListEncryptionKeys",
    { limit: 0, provider: _provider },
    { enabled: !!provider && servesKeys },
  );

  // Only an admin changes the connection or credential of a
  // provider the app secrets (TOTP, login provider client secrets)
  // load through. The app key's chain shows in the lists; the rest
  // (keys a client secret still rests under, archived rows) only in
  // the server's 403, kept here to say so until the page reloads.
  // It concerns whoever else may change the connection.
  const walkChain = canConnect && !admin && servesKeys;
  const { data: allKeys } = useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: walkChain },
  );
  const { data: allProviders } = useRead(
    "ListProviders",
    { limit: 0 },
    { enabled: walkChain },
  );
  const chain = appKeyLoadChain(allKeys, allProviders);
  const guardedBy =
    walkChain && provider && chain.providers.has(provider.id)
      ? chain.appKey?.name
      : undefined;
  // The connection or credential of a provider encryption keys live
  // on, archived ones included, takes `encryption_key:custody` on
  // each of them (an admin holds it on all): every load of them goes
  // through its endpoint. Renaming it, its intervals and moving its
  // stored credential to another bootstrap key take
  // `provider:update` alone.
  const access = useMyAccess();
  const { data: archivedKeys } = useRead(
    "ListArchivedEncryptionKeys",
    { limit: 0, provider: _provider },
    { enabled: !!provider && walkChain },
  );
  const custody =
    !!provider &&
    [...(keys ?? []), ...(archivedKeys ?? [])].every((key) =>
      allows(access, "encryption_key:custody", key.id),
    );
  const connectionLocked =
    walkChain &&
    !!provider &&
    keysLiveOn(provider, keys, archivedKeys) &&
    !custody;
  const adminOnly = guardedBy
    ? `The app key '${guardedBy}' loads through this provider: only an admin can change its connection or credential, or move its credential to another bootstrap key. Renaming, testing it and its cache / poll intervals stay open to provider:update.`
    : forbidden;
  // Why the viewer may not change the connection or credential: no
  // `provider:connect`, the app key loads through the provider (the
  // bootstrap key move is an admin's then too), a 403 the
  // lists could not foresee, or keys living on it (the bootstrap key
  // stays open). The name and the cache / poll intervals follow
  // `provider:update` in every case.
  const locked = !canConnect
    ? CONNECT_NEEDED
    : (adminOnly ?? (connectionLocked ? KEYS_LIVE_ON_CUSTODY : undefined));
  // Why the viewer may not move the stored credential to another
  // bootstrap key: no `provider:update`, or the app key loads
  // through the provider.
  const keyLocked = !canUpdate
    ? BOOTSTRAP_KEY_NEEDS_UPDATE
    : adminOnly
      ? locked
      : undefined;

  const { mutate: test, isPending: testPending } = useWrite("TestProvider", {
    onSuccess: () => {
      notifications.show({
        message: "Provider is reachable, credentials verified.",
        color: "green",
      });
    },
  });

  const { mutate: refresh, isPending: refreshPending } = useWrite(
    "RefreshProvider",
    {
      onSuccess: () => {
        inv(...INVALIDATE.map((type) => [type] as [typeof type]));
        notifications.show({
          message: "Synced the sourced filesystems from their sources.",
          color: "green",
        });
      },
    },
  );

  // What archiving / purging the provider does to what it serves.
  const archiveNote = [
    servesSecrets &&
      "Its mappings stop resolving but stay configured until the provider is permanently deleted.",
    servesFilesystems &&
      "Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted.",
  ]
    .filter(Boolean)
    .join(" ");
  const purgeNote = [
    servesSecrets &&
      "The provider's mappings are deleted with it; their environments fall back to the remaining chain.",
    servesFilesystems &&
      "The sourced filesystems are released and become editable through the API again. Their files remain.",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Provider could not be found." : undefined}
    >
      {provider && module && (
        <EntityPage title={provider.name} backTo="/providers">
          <ProviderPageHeader
            page={page}
            provider={provider}
            notes={{
              archive: archiveNote || undefined,
              purge: purgeNote || undefined,
            }}
            deleteDisabled={(keys?.length ?? 0) > 0}
          />

          <ProviderDetails
            page={page}
            provider={provider}
            description={kindDescription(provider.kind)}
            alert={
              canConnect &&
              !archived &&
              adminOnly && (
                <Alert color="yellow" title="Admin only">
                  {adminOnly}
                </Alert>
              )
            }
            actions={
              // Testing and refreshing take `provider:update`.
              canUpdate && (
                <>
                  {/* A git host names no repository to reach: its test
                    names one (TestRepository). */}
                  {provider.kind !== Git && (
                    <Button
                      leftSection={<ICONS.Search size="1rem" />}
                      onClick={() => test({ id: provider.id })}
                      loading={testPending}
                      variant="light"
                    >
                      Test Provider
                    </Button>
                  )}
                  {module.repositoryTest && (
                    <TestRepository
                      provider={provider}
                      test={module.repositoryTest}
                    />
                  )}
                  {servesFilesystems && (
                    <Button
                      leftSection={<ICONS.Restore size="1rem" />}
                      onClick={() => refresh({ id: provider.id })}
                      loading={refreshPending}
                      variant="light"
                    >
                      Refresh
                    </Button>
                  )}
                </>
              )
            }
            rows={
              <>
                <InfoRow label="Serves" align="center">
                  <ServesBadges serves={serves} />
                </InfoRow>
                {canRead && provider.kms_id && (
                  <InfoRow label="KMS ID">
                    <CopyText content={provider.kms_id} />
                  </InfoRow>
                )}
              </>
            }
            auth={!!module.auth}
            credentialPaths={[
              provider.token_path,
              provider.certificate_path,
              provider.certificate_key_path,
            ]}
            identity={provider.jwt_path}
            credentialNone={
              module.anonymous ? "None (public repositories)" : undefined
            }
            moreRows={
              servesFilesystems &&
              provider.last_sync && (
                <InfoRow label="Last Sync">
                  {new Date(provider.last_sync).toLocaleString()}
                </InfoRow>
              )
            }
          />

          {servesKeys && (
            <Section
              title="Encryption Keys"
              icon={<ICONS.EncryptionKey size="1.3rem" />}
              description="The keys reached through this provider. A provider cannot be deleted while active keys live on it; archived keys block its permanent deletion and cannot be restored while it is archived."
            >
              <EncryptionKeysTable provider={provider} />
            </Section>
          )}

          {servesSecrets && (
            <Section
              title="Mappings"
              icon={<ICONS.SecretMapping size="1.3rem" />}
              description={
                archived
                  ? "The provider is archived: its mappings stop resolving until it is restored (a permanent delete removes them)."
                  : "The resolution rules on this provider: which remote location serves which environment. Each mapping is configured on its own page."
              }
            >
              <SecretMappingsTable provider={provider.id} />
            </Section>
          )}

          {servesFilesystems && (
            <Section
              title="Filesystems"
              icon={<ICONS.Filesystem size="1.3rem" />}
              description="The filesystems populated from this provider's sources. Each filesystem configures its source on its own page; while sourced, its files change at the source, not through the API."
            >
              <FilesystemsTable provider={provider.id} />
            </Section>
          )}

          {/* The settings show with the full record, or to whoever
              may change them. */}
          {(canRead || canUpdate || canConnect) && (
            <ProviderConfig
              provider={provider}
              serves={serves}
              update={page.update}
              setUpdate={page.setUpdate}
              disabled={!(canUpdate || canConnect) || archived}
              updatable={canUpdate}
              locked={locked}
              keyLocked={keyLocked}
              fullRecord={canRead}
              admin={admin}
              onSave={page.save}
            />
          )}

          <LogsSection lock={{ target: provider.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The connection, credential, cache and sync settings, with the
 * kind specific labels of the create form. */
function ProviderConfig({
  provider,
  serves,
  update,
  setUpdate,
  disabled,
  updatable,
  locked,
  keyLocked,
  fullRecord,
  admin,
  onSave,
}: {
  provider: Types.ProviderRecord;
  serves: Types.ProviderResource[];
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** `provider:update`: the cache and poll intervals (and, unless
   * `keyLocked`, the bootstrap key). */
  updatable: boolean;
  /** Why the viewer may not change the connection or credential. */
  locked?: string;
  /** Why the bootstrap key move is locked: no `provider:update`, or
   * the app key loads through the provider (an admin's). It
   * stays open while the lock is only the keys living on the
   * provider. */
  keyLocked?: string;
  /** The auth mode (Cicada) is only known from the unredacted record
   * (`provider:read`). */
  fullRecord: boolean;
  /** Only an admin sets the credential file paths (and the
   * workload identity token file path), or a local path endpoint. */
  admin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const kind = provider.kind;
  const ovh = kind === OvhKms;
  const barbican = kind === Barbican;
  const vault = kind === Vault;
  const git = kind === Git;
  const module = KIND_MODULES[kind];
  const auth = module.auth;
  const storedMode = credentialModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  // Git: no credential at all is valid (public repositories).
  const clearable = !!module.anonymous;
  // An OVH KMS service account (its client id, draft or stored): the
  // credential is then its client secret, and no certificate goes
  // with it.
  const clientId = ovh
    ? (update.credential_id ?? provider.credential_id)?.trim()
    : undefined;
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    namespace: provider.namespace ?? "",
    kv_mount: provider.kv_mount ?? "",
    auth_mount: provider.auth_mount ?? "",
    role: provider.role ?? "",
    token_path: provider.token_path ?? "",
    certificate_path: provider.certificate_path ?? "",
    certificate_key_path: provider.certificate_key_path ?? "",
    federation_idp: provider.federation_idp ?? "",
    federation_protocol: provider.federation_protocol ?? "",
    project_id: provider.project_id ?? "",
    jwt_path: provider.jwt_path ?? "",
    credential: "",
    certificate: "",
    certificate_key: "",
    clear_credential: false,
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so (and which stored file
  // paths new ones leave behind), and resending the stored file
  // paths (or the identity token file path) counts as files below.
  const plan = planProviderSave(provider, update, admin);
  const { reentry } = plan;
  const resend = reentry.required && !!update.resend_credential_files;
  // The inline, file, identity and clearing inputs are exclusive:
  // typing into one side greys the others out.
  const clearing = !!update.clear_credential;
  const inline = !!(
    update.credential ||
    update.certificate ||
    update.certificate_key
  );
  const storedFiles = !!(
    provider.token_path ||
    provider.certificate_path ||
    provider.certificate_key_path
  );
  const files = !!(
    update.token_path ||
    update.certificate_path ||
    update.certificate_key_path ||
    (resend && storedFiles)
  );
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: update.jwt_path,
    credentialSent: inline || files || clearing,
    resend,
    admin,
  });
  const identityEntered =
    !!update.jwt_path?.trim() || (resend && !!provider.jwt_path);
  // The credential inputs follow the draft auth mode (Cicada; neutral
  // while on the workload identity), or the OVH KMS service account.
  const labels = ovh
    ? ovhKmsLabels(clientId)
    : labelsFor(module, auth ? mode : undefined, identity.on);
  const httpWarning = providerHttpWarning(
    kind,
    update.endpoint ?? provider.endpoint,
    update.auth_endpoint ?? provider.auth_endpoint,
    identity.on ? "Identity" : mode,
  );
  const credentialError =
    auth && update.credential
      ? cicadaCredentialError(update.credential, mode)
      : null;
  /** A credential input's description, with why it is disabled. */
  const withLock = (description: string) =>
    locked ? `${description} ${locked}` : description;
  const pem = (
    key: "certificate" | "certificate_key",
    set: (value: Partial<ProviderConfig>) => void,
    label: string,
    description: string,
    placeholder: string,
  ) => (
    <ConfigItem label={label} description={withLock(description)}>
      <Textarea
        value={update[key] ?? ""}
        onChange={(e) => set({ [key]: e.currentTarget.value })}
        placeholder={placeholder}
        autosize
        minRows={2}
        maxRows={6}
        disabled={disabled || files || identityEntered || !!locked}
        w={{ base: "100%", sm: 400 }}
      />
    </ConfigItem>
  );
  // The certificate inputs make no sense next to a service account.
  const certificateHidden = !ovh || !!clientId;
  const credentialDescription = ovh
    ? "The credential is write-only: it is never returned by the API. Store a bearer token (or a service account's client secret) and / or an mTLS certificate encrypted on the database, or point the provider at files on the Core host. Setting one side clears the other."
    : clearable
      ? "The https token is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a token file on the Core host, or clear the credential for public repositories. Setting one clears the others."
      : module.identity
        ? "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a file on the Core host, or switch it to a workload identity (a token file the platform issues: nothing is stored). Setting one clears the others."
        : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.";
  return (
    <Config
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      secretKeys={["credential", "certificate", "certificate_key"]}
      groups={{
        "": [
          {
            label: "Connection",
            fields: providerConnectionFields<ProviderConfig>({
              labels,
              endpointDescription: git
                ? gitEndpointDescription(admin)
                : labels.endpointDescription,
              httpWarning,
              authEndpoint: barbican
                ? KEYSTONE_AUTH_ENDPOINT
                : ovh && clientId
                  ? OVH_TOKEN_ENDPOINT
                  : false,
              auth,
              mode,
              identity: identity.on,
              fullRecord,
              vault: vault
                ? {
                    errors: vaultSettingErrors(update),
                    moves:
                      "Every key and mapping on the provider is read under the new value: their stored paths are not rewritten.",
                  }
                : undefined,
              locked,
            }),
          },
          {
            label: "Credential",
            description: credentialDescription,
            fields: {
              ...credentialFields<ProviderConfig>({
                provider,
                update,
                labels,
                reentry,
                resend,
                admin,
                notice: {
                  credential: ovh
                    ? clientId
                      ? "client secret"
                      : "bearer token and / or certificate"
                    : (module.credentialNoun ?? labels.credential),
                  storedFiles: !provider.credential_set && storedFiles,
                  identity: !!provider.jwt_path,
                  resendDisabled:
                    disabled ||
                    clearing ||
                    inline ||
                    !!(
                      update.token_path ||
                      update.certificate_path ||
                      update.certificate_key_path ||
                      update.jwt_path?.trim()
                    ),
                  hint: plan.missingPaths
                    ? plan.error
                    : clearable
                      ? "Or clear the credential, if the repositories there are public."
                      : undefined,
                  note:
                    ovh && !resend
                      ? "The new endpoint gets only the parts entered below: a stored token or certificate left empty is dropped, not sent on."
                      : undefined,
                },
                key: {
                  shown: clearable || inline || provider.credential_set,
                  inline,
                  disabled:
                    disabled ||
                    clearing ||
                    files ||
                    identityEntered ||
                    !!keyLocked,
                  note: keyLocked,
                },
                credential: {
                  description: withLock(
                    provider.jwt_path
                      ? "Stored encrypted under the bootstrap key selected above (the default key when none is picked), replacing the workload identity. Leave empty to keep the identity."
                      : "Stored encrypted under the bootstrap key selected above (the provider's current key, else the default key, when none is picked). Leave empty to keep the current credential.",
                  ),
                  disabled:
                    disabled ||
                    clearing ||
                    files ||
                    identityEntered ||
                    !!locked,
                  error: credentialError,
                },
                tokenPathDisabled:
                  clearing ||
                  inline ||
                  identityEntered ||
                  !admin ||
                  resend ||
                  !!locked,
              }),
              // With a service account the certificate inputs give
              // way to a note.
              certificate: (_, set) =>
                !ovh ? null : certificateHidden ? (
                  <Text size="sm" c="dimmed">
                    {OVH_CERTIFICATE_HIDDEN}
                  </Text>
                ) : (
                  pem(
                    "certificate",
                    set,
                    "New mTLS Certificate (PEM)",
                    "Stored alongside (or instead of) the bearer token. May include the private key; a partial update keeps the other stored part.",
                    "-----BEGIN CERTIFICATE-----",
                  )
                ),
              certificate_key: (_, set) =>
                ovh && !certificateHidden
                  ? pem(
                      "certificate_key",
                      set,
                      "New mTLS Certificate Key (PEM)",
                      "The private key for the certificate, if not combined into it.",
                      "-----BEGIN PRIVATE KEY-----",
                    )
                  : null,
              certificate_path: {
                label: "Certificate File Path",
                placeholder: "Path to certificate PEM on the Core host",
                description: hostPathDescription(
                  "The mTLS access certificate PEM on the Core host. May include the private key.",
                  admin,
                ),
                type: "string",
                hidden: certificateHidden,
                disabled: inline || !admin || resend || !!locked,
              },
              certificate_key_path: {
                label: "Certificate Key File Path",
                placeholder:
                  "Path to private key PEM, if not combined into certificate",
                description: hostPathDescription(
                  "The private key PEM for the certificate on the Core host.",
                  admin,
                ),
                type: "string",
                hidden: certificateHidden,
                disabled: inline || !admin || resend || !!locked,
              },
              clear_credential: {
                label: "Clear Credential",
                description:
                  "Drop the stored token and the token file path: the repositories are public.",
                hidden:
                  !clearable ||
                  (!provider.credential_set && !provider.token_path),
                disabled: inline || !!update.token_path || resend || !!locked,
              },
              ...(module.identity
                ? identityFields<ProviderConfig>({
                    identity: module.identity,
                    on: identity.on,
                    stored: provider.jwt_path,
                    admin,
                    disabled: disabled || inline || files || clearing,
                    locked,
                    error: identity.error,
                  })
                : {}),
            },
          },
          ...(serves.includes(Secrets)
            ? [
                {
                  label: "Cache",
                  fields: {
                    cache_ttl_secs: {
                      label: "Cache TTL (seconds)",
                      description:
                        "How long values fetched by the provider's mappings are served from the Core memory cache before being fetched again.",
                      disabled: !updatable,
                    },
                  },
                },
              ]
            : []),
          ...(serves.includes(Filesystems)
            ? [
                {
                  label: "Sync",
                  fields: {
                    poll_interval_secs: {
                      label: "Poll Interval (seconds)",
                      description:
                        "How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years).",
                      disabled: !updatable,
                    },
                  },
                },
              ]
            : []),
        ],
      }}
    />
  );
}

/** Test a filesystem source on the provider (TestRepository). Git:
 * lists a repository's refs, verifying the endpoint, credential and
 * repository. Cicada: verifies the endpoint and credential against
 * the remote Core, and that the named remote filesystem is
 * readable. */
function TestRepository({
  provider,
  test,
}: {
  provider: Types.ProviderRecord;
  test: RepositoryTest;
}) {
  const [repo, setRepo] = useState("");
  const [refs, setRefs] = useState<string[] | null>(null);
  const { mutate: runRemoteTest, isPending: testPending } = useWrite(
    "TestRepository",
    {
      onSuccess: ({ refs }) => {
        setRefs(refs);
        notifications.show({
          message:
            test.lists === "refs"
              ? `Repository is reachable with ${refs.length} ref${refs.length === 1 ? "" : "s"}.`
              : "Connected: the remote Core accepts the credential, and the filesystem is readable.",
          color: "green",
        });
      },
    },
  );
  const ready = !!repo.trim();
  const runTest = () =>
    ready && runRemoteTest({ provider: provider.id, repo: repo.trim() });
  return (
    <Popover width={340} position="bottom-end" shadow="md">
      <Popover.Target>
        <Button leftSection={<ICONS.Search size="1rem" />} variant="light">
          {test.button}
        </Button>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="xs">
          <Text size="sm" c="dimmed">
            {test.description}
          </Text>
          <Group gap="0.5rem" wrap="nowrap">
            <TextInput
              value={repo}
              onChange={(e) => {
                setRepo(e.currentTarget.value);
                setRefs(null);
              }}
              onKeyDown={(e) => e.key === "Enter" && runTest()}
              placeholder={test.placeholder}
              style={{ flex: 1 }}
            />
            <Button onClick={runTest} loading={testPending} disabled={!ready}>
              Test
            </Button>
          </Group>
          {refs &&
            (test.lists === "refs" ? (
              <Stack gap={4} mah={200} style={{ overflowY: "auto" }}>
                {refs.map((ref) => (
                  <Text key={ref} size="sm">
                    {ref}
                  </Text>
                ))}
                {refs.length === 0 && <Text c="dimmed">No refs.</Text>}
              </Stack>
            ) : (
              <Text size="sm" c="green">
                Connected: '{repo.trim()}' is readable.
              </Text>
            ))}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
