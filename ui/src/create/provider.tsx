import { ProviderKindInputs } from "./provider-kind-inputs";
import { IdentityFields } from "./identity-fields";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  type CreateProviderValues,
  KIND_MODULES,
  kindLabel,
  kindValidators,
} from "@/kinds/provider";
import ResourceSelector from "@/components/resource-selector";
import { Button, NumberInput, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useState } from "react";
import {
  blockedHostSource,
  credentialSourcesOf,
  labelsFor,
  type AnyCredentialSource,
  type AuthMode,
} from "@/lib/kind-modules";
import {
  cacheTtlError,
  endpointError,
  kindServes,
  MAX_POLL_INTERVAL_SECS,
  pollIntervalError,
  providerHttpWarning,
} from "@/lib/provider";
import { providerDraft } from "@/lib/provider-draft";
import { plainNameError } from "@/lib/names";
import { VAULT_SETTING_FIELDS, vaultSettings } from "@/lib/vault";

const { OvhKms, Barbican, Vault, Git } = Types.ProviderKind;
const { Secrets, Filesystems } = Types.ProviderResource;

const EMPTY_DRAFT: CreateProviderValues = {
  name: "",
  kind: Vault,
  endpoint: "",
  auth_endpoint: "",
  kms_id: "",
  credential_id: "",
  namespace: "",
  kv_mount: "",
  auth_mount: "",
  auth_mode: "ApiKey",
  credential_source: "Database",
  credential: "",
  certificate: "",
  certificate_key: "",
  encryption_key: "",
  token_path: "",
  certificate_path: "",
  certificate_key_path: "",
  jwt_path: "",
  role: "",
  federation_idp: "",
  federation_protocol: "",
  project_id: "",
  cache_ttl_secs: "120",
  poll_interval_secs: "300",
};

/** What the draft keeps (see [providerDraft]): never a credential
 * part (token, certificate, certificate key), nor a credential id but
 * a Cicada api key id. The credential file paths are kept, and so is
 * the workload identity (its token file path and companions hold no
 * secret). */
const DRAFT_FIELDS = {
  keep: [
    "name",
    "kind",
    "kms_id",
    "namespace",
    "kv_mount",
    "auth_mount",
    "auth_mode",
    "credential_source",
    "encryption_key",
    "token_path",
    "certificate_path",
    "certificate_key_path",
    "jwt_path",
    "role",
    "federation_idp",
    "federation_protocol",
    "project_id",
    "cache_ttl_secs",
    "poll_interval_secs",
  ],
  endpoints: ["endpoint", "auth_endpoint"],
  cicadaKind: Types.ProviderKind.Cicada,
} as const;

export default function CreateProvider() {
  // The credential itself is never persisted (see the form).
  return (
    <CreateDraftPopover
      label="Create Provider"
      width={600}
      draftKey="create-provider-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateProviderForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateProviderForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CreateProviderValues;
  setDraft: (draft: CreateProviderValues) => void;
}) {
  const inv = useInvalidate();
  // Credential files, a workload identity token file and a local
  // path endpoint (all on the Core host) take a super admin.
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate: createProvider, isPending } = useWrite("CreateProvider", {
    onSuccess: () => {
      notifications.show({ message: "Created provider.", color: "green" });
      inv(["ListProviders"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const [kind, setKind] = useState<Types.ProviderKind>(
    draft.kind ?? EMPTY_DRAFT.kind,
  );
  const [authMode, setAuthMode] = useState<AuthMode>(
    draft.auth_mode ?? "ApiKey",
  );
  const [credentialSource, setCredentialSource] = useState<AnyCredentialSource>(
    draft.credential_source ?? "Database",
  );
  const form = useForm<CreateProviderValues>({
    mode: "uncontrolled",
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: plainNameError,
      kind: (kind: string) =>
        Object.values(Types.ProviderKind).includes(kind as Types.ProviderKind)
          ? null
          : "Invalid provider kind",
      // Dispatched by kind: Git takes a super admin's local path,
      // Cicada an http(s) url only, the KMS kinds any url.
      endpoint: (endpoint, values) =>
        endpointError(values.kind, endpoint, superAdmin),
      // A restored draft may name a source the kind doesn't offer (a
      // public repository's None, a workload identity).
      credential_source: (credential_source, values) =>
        credentialSourcesOf(KIND_MODULES[values.kind]).includes(
          credential_source as AnyCredentialSource,
        )
          ? null
          : `${kindLabel(values.kind)} providers do not offer this credential storage`,
      cache_ttl_secs: (cache_ttl_secs, values) =>
        kindServes(values.kind, Secrets) ? cacheTtlError(cache_ttl_secs) : null,
      poll_interval_secs: (poll_interval_secs, values) =>
        kindServes(values.kind, Filesystems)
          ? pollIntervalError(poll_interval_secs)
          : null,
      ...kindValidators(),
    },
    // Shown as typed: the Cicada endpoint / key / credential checks,
    // a local path endpoint (super admin only), the OVH KMS token
    // endpoint, the Vault settings and an out of range interval
    // otherwise only grey out the submit.
    validateInputOnChange: [
      "endpoint",
      "auth_endpoint",
      "credential_id",
      "credential",
      "cache_ttl_secs",
      "poll_interval_secs",
      ...VAULT_SETTING_FIELDS,
    ],
    onValuesChange: (values) =>
      setDraft(providerDraft(values, EMPTY_DRAFT, DRAFT_FIELDS)),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setKind(EMPTY_DRAFT.kind);
    setAuthMode(EMPTY_DRAFT.auth_mode);
    setCredentialSource(EMPTY_DRAFT.credential_source);
  };

  const KindModule = KIND_MODULES[kind];
  const labels = labelsFor(KindModule, authMode);
  const identity = credentialSource === "Identity";
  // Plain http: allowed (on every kind but Git), but what travels
  // unencrypted is spelled out (for Cicada, per auth mode or with the
  // identity token).
  const httpWarning = providerHttpWarning(
    kind,
    form.getValues().endpoint,
    kind === Barbican || kind === OvhKms
      ? form.getValues().auth_endpoint
      : null,
    identity ? "Identity" : authMode,
  );
  // A restored draft may still pick a host source (files, a workload
  // identity token file): its inputs stay hidden, and the form cannot
  // be submitted.
  const fileBlocked = blockedHostSource(credentialSource, superAdmin);
  const servesSecrets = kindServes(kind, Secrets);
  const servesFilesystems = kindServes(kind, Filesystems);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) => {
            const inline = values.credential_source === "Database";
            const files = values.credential_source === "File";
            const identity = values.credential_source === "Identity";
            const or = (value: string) => value.trim() || undefined;
            const kind = values.kind;
            const ovh = kind === OvhKms;
            const vault = kind === Vault;
            const barbican = kind === Barbican;
            const git = kind === Git;
            // An OVH KMS service account: its client id, whose
            // credential is the client secret (no certificate).
            const clientId = ovh ? or(values.credential_id) : undefined;
            const certificate = ovh && !clientId;
            createProvider({
              name: values.name,
              kind,
              endpoint: values.endpoint.trim(),
              // Only Barbican authenticates at a separate endpoint,
              // and an OVH KMS service account at its token endpoint;
              // only OVH KMS names a domain and takes an mTLS
              // certificate: a leftover from another kind's draft is
              // never sent.
              auth_endpoint:
                barbican || clientId ? or(values.auth_endpoint) : undefined,
              kms_id: ovh ? or(values.kms_id) : undefined,
              // A Cicada provider's api key selects api key auth;
              // signing key auth sends none, and nor does a workload
              // identity (on any kind), nor a git host. OVH KMS: the
              // client id.
              credential_id: ovh
                ? clientId
                : git ||
                    identity ||
                    (KIND_MODULES[kind].auth &&
                      values.auth_mode === "SigningKey")
                  ? undefined
                  : or(values.credential_id),
              // Vault only (Core refuses them on any other kind, an
              // empty one included); empty is unset.
              ...vaultSettings(vault, values),
              credential: inline ? values.credential || undefined : undefined,
              certificate:
                inline && certificate
                  ? values.certificate || undefined
                  : undefined,
              certificate_key:
                inline && certificate
                  ? values.certificate_key || undefined
                  : undefined,
              // Empty: the server seals the credential under the
              // default key.
              encryption_key: inline
                ? values.encryption_key || undefined
                : undefined,
              token_path: files ? or(values.token_path) : undefined,
              certificate_path:
                files && certificate ? or(values.certificate_path) : undefined,
              certificate_key_path:
                files && certificate
                  ? or(values.certificate_key_path)
                  : undefined,
              // The workload identity, with its kind's companions.
              jwt_path: identity ? or(values.jwt_path) : undefined,
              role: identity && vault ? or(values.role) : undefined,
              federation_idp:
                identity && barbican ? or(values.federation_idp) : undefined,
              federation_protocol:
                identity && barbican
                  ? or(values.federation_protocol)
                  : undefined,
              project_id:
                identity && barbican ? or(values.project_id) : undefined,
              // The intervals of what the kind serves. `0` (cache
              // off, manual Refresh only) is meaningful: only an empty
              // input falls back to the server default.
              cache_ttl_secs:
                kindServes(kind, Secrets) && values.cache_ttl_secs !== ""
                  ? Number(values.cache_ttl_secs)
                  : undefined,
              poll_interval_secs:
                kindServes(kind, Filesystems) &&
                values.poll_interval_secs !== ""
                  ? Number(values.poll_interval_secs)
                  : undefined,
            });
          })}
        />
      )}
    >
      <DraftFormHeader title="New Provider" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        withAsterisk
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <ProviderKindInputs
        form={form}
        kinds={Object.values(Types.ProviderKind)}
        kindLabel={kindLabel}
        kindDescription={KindModule.description}
        cicadaKind={Types.ProviderKind.Cicada}
        module={KindModule}
        labels={labels}
        setKind={setKind}
        authMode={authMode}
        setAuthMode={setAuthMode}
        httpWarning={httpWarning}
        credentialSources={(kind) => credentialSourcesOf(KIND_MODULES[kind])}
        credentialSource={credentialSource}
        setCredentialSource={setCredentialSource}
        sourceDescriptions={CREDENTIAL_SOURCE_DESCRIPTIONS}
        fileOptionLabel={
          kind === OvhKms ? "Files on Core Host" : "File on Core Host"
        }
        superAdmin={superAdmin}
      />
      {credentialSource === "Database" && (
        <ResourceSelector
          type="EncryptionKey"
          label="Bootstrap Key"
          description="The key the credential is encrypted under, any kind (an External key chains this provider behind its provider). Preselected: the default key."
          selected={form.getValues().encryption_key || undefined}
          onSelect={(id) => form.setFieldValue("encryption_key", id)}
          placeholder="Key to encrypt the credential"
          autoSelect="default"
          withinPortal={false}
        />
      )}
      {!fileBlocked &&
        (credentialSource === "Identity" ? (
          KindModule.identity && (
            <IdentityFields
              form={form}
              identity={KindModule.identity}
              superAdmin={superAdmin}
            />
          )
        ) : credentialSource === "None" ? null : (
          <KindModule.CredentialFields
            form={form}
            credentialSource={credentialSource}
            authMode={authMode}
          />
        ))}
      {servesSecrets && (
        <NumberInput
          {...form.getInputProps("cache_ttl_secs")}
          label="Cache TTL (seconds)"
          description="How long values fetched by the provider's mappings are served from the Core memory cache"
          min={0}
          max={Number.MAX_SAFE_INTEGER}
          allowDecimal={false}
          key={form.key("cache_ttl_secs")}
        />
      )}
      {servesFilesystems && (
        <NumberInput
          {...form.getInputProps("poll_interval_secs")}
          label="Poll Interval (seconds)"
          description="How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years)."
          min={0}
          max={MAX_POLL_INTERVAL_SECS}
          allowDecimal={false}
          key={form.key("poll_interval_secs")}
        />
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid() || fileBlocked}
      >
        Create Provider
      </Button>
    </Stack>
  );
}
