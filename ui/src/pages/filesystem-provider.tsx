import { providerConnectionFields } from "@/components/provider-config";
import {
  credentialFields,
  identityFields,
  ProviderDetails,
  ProviderPageHeader,
  useProviderPage,
} from "@/components/provider-page";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Button, Group, Popover, Stack, Text, TextInput } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Config, EntityPage, PageGuard, Section, InfoRow } from "mogh_ui";
import { useState } from "react";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import { FilesystemsTable } from "@/pages/filesystems/filesystems";
import {
  planFilesystemProviderSave,
  type FilesystemProviderConfig as ProviderConfig,
} from "@/lib/filesystem-provider";
import {
  endpointDescription,
  kindLabel,
  kindModule,
} from "@/kinds/filesystem-provider";
import { credentialModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";
import { keyedByParam } from "@/lib/keyed-page";
import { planIdentity } from "@/lib/provider-save";

/** Keyed by the provider id ([keyedByParam]): the config draft (a
 * typed credential included), the tested repository and its refs,
 * and the filesystems table's selection belong to one provider. */
export default keyedByParam("filesystemProvider", FilesystemProviderPage);

/** What the provider's writes (and a refresh) change: its own reads,
 * and the filesystems sourced from it with their files. */
const INVALIDATE = [
  "ListFilesystemProviders",
  "GetFilesystemProvider",
  "ListFilesystems",
  "GetFilesystem",
  "ListNodes",
  "FindNode",
] as const;

function FilesystemProviderPage() {
  const { filesystemProvider: _filesystemProvider } = useParams() as {
    filesystemProvider: string;
  };

  const { data: provider, isPending } = useRead("GetFilesystemProvider", {
    id: _filesystemProvider,
  });

  useSetTitle(provider ? provider.name + " | File Providers" : undefined);

  const page = useProviderPage({
    provider,
    noun: "filesystem provider",
    writes: {
      update: "UpdateFilesystemProvider",
      moveKey: "UpdateFilesystemProviderEncryptionKey",
      restore: "RestoreFilesystemProvider",
      delete: "DeleteFilesystemProvider",
    },
    invalidate: INVALIDATE,
    listPath: "/filesystem-providers",
    // A local path endpoint is a super admin's.
    plan: (provider, update, superAdmin) =>
      planFilesystemProviderSave(
        provider,
        update,
        superAdmin,
        kindModule(provider.kind),
      ),
  });
  const { isAdmin, superAdmin, archived } = page;
  const inv = useInvalidate();

  const { mutate: refresh, isPending: refreshPending } = useWrite(
    "RefreshFilesystemProvider",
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

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Filesystem Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/filesystem-providers">
          <ProviderPageHeader
            page={page}
            provider={provider}
            entityType="Filesystem Provider"
            kind={kindLabel(provider.kind)}
            icon={ICONS.FilesystemProvider}
            notes={{
              archive:
                "Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted.",
              purge:
                "The sourced filesystems are released and become editable through the API again. Their files remain.",
            }}
          />

          <ProviderDetails
            page={page}
            provider={provider}
            description={kindModule(provider.kind).description}
            actions={
              <>
                <TestProvider provider={provider} />
                <Button
                  leftSection={<ICONS.Restore size="1rem" />}
                  onClick={() => refresh({ id: provider.id })}
                  loading={refreshPending}
                  variant="light"
                >
                  Refresh
                </Button>
              </>
            }
            auth={!!kindModule(provider.kind).auth}
            credentialPaths={[provider.token_path]}
            identity={provider.jwt_path}
            credentialNone={
              kindModule(provider.kind).credentialSources.includes("None")
                ? "None (public repositories)"
                : undefined
            }
            moreRows={
              provider.last_sync && (
                <InfoRow label="Last Sync">
                  {new Date(provider.last_sync).toLocaleString()}
                </InfoRow>
              )
            }
          />

          <Section
            title="Filesystems"
            icon={<ICONS.Filesystem size="1.3rem" />}
            description="The filesystems populated from this provider's sources. Each filesystem configures its source on its own page; while sourced, its files change at the source, not through the API."
          >
            <FilesystemsTable provider={provider.id} />
          </Section>

          <ProviderConfig
            provider={provider}
            update={page.update}
            setUpdate={page.setUpdate}
            disabled={!isAdmin || archived}
            isAdmin={isAdmin}
            superAdmin={superAdmin}
            onSave={page.save}
          />

          <LogsSection lock={{ target: provider.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The connection, credential and sync settings, with the kind
 * specific labels of the create form. */
function ProviderConfig({
  provider,
  update,
  setUpdate,
  disabled,
  isAdmin,
  superAdmin,
  onSave,
}: {
  provider: Types.FilesystemProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** The auth mode (Cicada) is only known from an admin's
   * (unredacted) record. */
  isAdmin: boolean;
  /** Only a super admin sets the token file path, the workload
   * identity token file path or a local path endpoint. */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const module = kindModule(provider.kind);
  const auth = module.auth;
  const storedMode = credentialModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  // Git: no credential at all is valid (public repositories).
  const clearable = module.credentialSources.includes("None");
  const original: ProviderConfig = {
    ...provider,
    credential_id: provider.credential_id ?? "",
    token_path: provider.token_path ?? "",
    jwt_path: provider.jwt_path ?? "",
    credential: "",
    clear_credential: false,
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so, and resending the stored
  // token path greys out the rest.
  const { reentry } = planFilesystemProviderSave(
    provider,
    update,
    superAdmin,
    kindModule(provider.kind),
  );
  const resend = reentry.required && !!update.resend_credential_files;
  // The credential inputs are exclusive: setting one greys the
  // others out.
  const clearing = !!update.clear_credential;
  const inline = !!update.credential;
  const files = !!update.token_path || (resend && !!provider.token_path);
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: update.jwt_path,
    credentialSent: inline || files || clearing,
    resend,
    superAdmin,
  });
  const identityEntered =
    !!update.jwt_path?.trim() || (resend && !!provider.jwt_path);
  // The credential inputs follow the draft auth mode (Cicada; neutral
  // while on the workload identity).
  const labels = labelsFor(module, auth ? mode : undefined, identity.on);
  // Cicada over plain http: allowed, but what travels unencrypted
  // (per auth mode, or with the identity token) is spelled out.
  const httpWarning = auth
    ? httpEndpointWarning(
        update.endpoint ?? provider.endpoint,
        identity.on ? "Identity" : mode,
        "filesystem",
      )
    : null;
  const credentialError =
    auth && update.credential
      ? cicadaCredentialError(update.credential, mode)
      : null;
  return (
    <Config
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      secretKeys={["credential"]}
      groups={{
        "": [
          {
            label: "Connection",
            // Only the Cicada kind (with auth modes) has a credential
            // id: it shows to admins only, like on the other pages.
            fields: providerConnectionFields<ProviderConfig>({
              labels,
              endpointDescription: endpointDescription(
                provider.kind,
                superAdmin,
              ),
              httpWarning,
              auth,
              mode,
              identity: identity.on,
              isAdmin,
            }),
          },
          {
            label: "Credential",
            description: clearable
              ? "The https token is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a token file on the Core host, or clear the credential for public repositories. Setting one clears the others."
              : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a file on the Core host, or switch the provider to a workload identity (a token file the platform issues: nothing is stored). Setting one clears the others. A remote Core always needs one of them.",
            fields: {
              ...credentialFields<ProviderConfig>({
                provider,
                update,
                labels,
                reentry,
                resend,
                superAdmin,
                notice: {
                  credential: auth ? labels.credential : module.credentialNoun,
                  storedFiles:
                    !provider.credential_set && !!provider.token_path,
                  identity: !!provider.jwt_path,
                  resendDisabled:
                    disabled ||
                    clearing ||
                    inline ||
                    !!update.token_path ||
                    !!update.jwt_path?.trim(),
                  hint: clearable
                    ? "Or clear the credential, if the repositories there are public."
                    : undefined,
                },
                key: {
                  shown: true,
                  inline,
                  disabled: disabled || clearing || files || identityEntered,
                },
                credential: {
                  description: provider.jwt_path
                    ? "Stored encrypted under the encryption key selected above, replacing the workload identity. Leave empty to keep the identity."
                    : undefined,
                  disabled: disabled || clearing || files || identityEntered,
                  error: credentialError,
                },
                tokenPathDisabled:
                  clearing ||
                  inline ||
                  identityEntered ||
                  !superAdmin ||
                  resend,
              }),
              clear_credential: {
                label: "Clear Credential",
                description:
                  "Drop the stored token and the token file path: the repositories are public.",
                hidden:
                  !clearable ||
                  (!provider.credential_set && !provider.token_path),
                disabled: inline || !!update.token_path || resend,
              },
              ...(module.identity
                ? identityFields<ProviderConfig>({
                    identity: module.identity,
                    on: identity.on,
                    stored: provider.jwt_path,
                    superAdmin,
                    disabled: disabled || inline || files || clearing,
                    error: identity.error,
                  })
                : {}),
            },
          },
          {
            label: "Sync",
            fields: {
              poll_interval_secs: {
                label: "Poll Interval (seconds)",
                description:
                  "How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years).",
              },
            },
          },
        ],
      }}
    />
  );
}

/** Test the provider. Git: lists a repository's refs, verifying the
 * endpoint, credential and repository. Cicada: verifies the
 * endpoint and credential against the remote Core, and a remote
 * filesystem when one is named. */
function TestProvider({
  provider,
}: {
  provider: Types.FilesystemProviderRecord;
}) {
  const test = kindModule(provider.kind).test;
  const [repo, setRepo] = useState("");
  const [refs, setRefs] = useState<string[] | null>(null);
  const { mutate: runRemoteTest, isPending: testPending } = useWrite(
    "TestFilesystemProvider",
    {
      onSuccess: ({ refs }) => {
        setRefs(refs);
        notifications.show({
          message: test.required
            ? `Repository is reachable with ${refs.length} ref${refs.length === 1 ? "" : "s"}.`
            : "Connected: the remote Core accepts the credential.",
          color: "green",
        });
      },
    },
  );
  const ready = !test.required || !!repo.trim();
  const runTest = () =>
    ready && runRemoteTest({ id: provider.id, repo: repo.trim() });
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
            (test.required ? (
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
                Connected
                {repo.trim() ? `: '${repo.trim()}' is readable.` : "."}
              </Text>
            ))}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
