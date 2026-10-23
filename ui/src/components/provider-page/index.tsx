import ConfirmDelete from "@/components/confirm-delete";
import EndpointReentryNotice from "@/components/endpoint-reentry";
import { ProviderAuthRow, runProviderSave } from "@/components/provider-config";
import {
  ArchiveStatusRow,
  CredentialRow,
  TimestampRows,
} from "@/components/record-details";
import ResourceSelector from "@/components/resource-selector";
import { kindLabel } from "@/kinds/provider";
import { type EndpointReentry } from "@/lib/endpoint-reentry";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { allows, useMyAccess } from "@/lib/access";
import type { CapabilityName } from "@/lib/capabilities";
import { hostPathDescription } from "@/lib/host-paths";
import { ICONS } from "@/lib/icons";
import {
  IDENTITY_PATH_INPUT,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { plainNameError } from "@/lib/names";
import { planProviderSave, type ProviderConfig } from "@/lib/provider";
import { checkedRename } from "@/lib/rename";
import { PasswordInput, Stack } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  ConfigItem,
  type ConfigFieldArgs,
  type ConfigGroupArgs,
  EntityHeader,
  Section,
} from "mogh_ui";
import { useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";

/*
 * The scaffold of the provider page: its writes and draft
 * (`useProviderPage`), the archive-aware header (`ProviderPageHeader`),
 * the Details section (`ProviderDetails`) and the Credential group of
 * its Config (`credentialFields`, `identityFields`). The page keeps
 * the kind specific parts (OVH KMS certificates, a git provider's
 * clearing) and the sections of what the provider serves.
 */

type ReadType = Types.ReadRequest["type"];

/**
 * The provider page's writes and config draft:
 * - the draft (`update`), in component state only: it may hold a
 *   credential, which never reaches localStorage (unlike the other
 *   pages' drafts);
 * - `save`, which runs the save plan ([planProviderSave]) for the
 *   viewer: the update, then the move of the stored credential to
 *   another bootstrap key;
 * - the rename, the restore and the delete (an archived provider's is
 *   permanent), each refreshing `invalidate` (the provider's own reads
 *   and what is served through it) and saying what happened.
 * `onError` runs on a refused update or move (the 403 lock), able to
 * drop the draft.
 */
export function useProviderPage({
  provider,
  invalidate: reads,
  onError,
}: {
  provider: Types.ProviderRecord | undefined;
  /** The reads the provider's writes change (its list and get, and
   * what is served through it). */
  invalidate: readonly ReadType[];
  /** A refused update or move (after its notification): `dropDraft`
   * empties the draft, eg. when it can't be saved at all. */
  onError?: (e: unknown, dropDraft: () => void) => void;
}) {
  // The capabilities the client holds on the provider decide what
  // the page offers (admins hold them all).
  const access = useMyAccess();
  // The credential file paths (and a git provider's local path
  // endpoint) are locations on the Core host: an admin's.
  const admin = access.admin;
  const inv = useInvalidate();
  const nav = useNavigate();
  const archived = !!provider?.archived;
  const can = (capability: CapabilityName) =>
    !!provider && allows(access, capability, provider.id);

  const [update, setUpdate] = useState<Partial<ProviderConfig>>({});
  const refused = (e: unknown) => onError?.(e, () => setUpdate({}));

  const invalidate = () => inv(...reads.map((type) => [type] as [ReadType]));
  const done = (message: string) =>
    notifications.show({ message, color: "green" });

  const { mutateAsync: updateProvider } = useWrite("UpdateProvider", {
    onError: refused,
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      done("Saved changes to provider.");
    },
  });
  const { mutateAsync: moveKey } = useWrite("UpdateProviderEncryptionKey", {
    onError: refused,
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      done("Moved the stored credential to the bootstrap key.");
    },
  });
  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        done("Restored provider.");
      },
    },
  );
  const { mutateAsync: remove, isPending: deletePending } = useWrite(
    "DeleteProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        done(
          archived
            ? "Permanently deleted provider."
            : "Moved provider to the Archive.",
        );
        nav("/providers");
      },
    },
  );

  const save = async () => {
    if (!provider) return;
    await runProviderSave(
      planProviderSave(provider, update, admin),
      updateProvider,
      moveKey,
    );
    setUpdate({});
  };

  return {
    admin,
    archived,
    /** `provider:read`: the full record (anyone else gets it
     * redacted). */
    canRead: can("provider:read"),
    /** `provider:update`: the name, the cache and poll intervals,
     * test and refresh, and the credential's bootstrap key. */
    canUpdate: can("provider:update"),
    /** `provider:connect`: the endpoints, the credential, the
     * certificates, the mounts, the role, the federation and the
     * project. */
    canConnect: can("provider:connect"),
    /** Archiving an active provider, or purging an archived one. */
    canDelete: can(archived ? "provider:purge" : "provider:delete"),
    canRestore: can("provider:restore"),
    update,
    setUpdate,
    save,
    rename: (name: string) =>
      provider ? updateProvider({ id: provider.id, name }) : Promise.resolve(),
    restore: () => provider && restore({ id: provider.id }),
    restorePending,
    remove: () => (provider ? remove({ id: provider.id }) : Promise.resolve()),
    deletePending,
  };
}

/** What [useProviderPage] gives the page. */
export type ProviderPage = ReturnType<typeof useProviderPage>;

/**
 * The provider page's header: the name (renamed with
 * `provider:update` while active, checked against Core's rule
 * first), the kind, and the delete, which archives an active
 * provider (`provider:delete`) and permanently deletes an archived
 * one (`provider:purge`; `notes` say what each does).
 */
export function ProviderPageHeader({
  page,
  provider,
  notes,
  deleteDisabled,
}: {
  page: ProviderPage;
  provider: Types.ProviderRecord;
  notes: {
    /** What archiving it does, after the Archive sentence. */
    archive?: string;
    /** What permanently deleting it does. */
    purge?: string;
  };
  deleteDisabled?: boolean;
}) {
  const { canUpdate, canDelete, archived } = page;
  return (
    <EntityHeader
      name={provider.name}
      state="Provider"
      status={kindLabel(provider.kind)}
      icon={ICONS.Provider}
      intent={archived ? "Critical" : "Good"}
      onRename={
        canUpdate && !archived
          ? checkedRename(plainNameError, page.rename)
          : undefined
      }
      action={
        canDelete && (
          <ConfirmDelete
            entityType="Provider"
            name={provider.name}
            action={archived ? "Permanently Delete" : undefined}
            note={
              archived
                ? notes.purge
                : "The provider moves to the Archive, where it can be restored or permanently deleted." +
                  (notes.archive ? ` ${notes.archive}` : "")
            }
            onConfirm={page.remove}
            loading={page.deletePending}
            disabled={deleteDisabled}
            iconOnly
          />
        )
      }
    />
  );
}

/**
 * The provider page's Details section: the archive state (with the
 * restore and the page's `actions`, eg. Test), the page's `rows`, the
 * auth of a kind with auth modes (`auth`) and the stored credential
 * (or the workload identity, `identity`: its token file path), both
 * with `provider:read` (the record is redacted for anyone else), the
 * page's `moreRows` and the timestamps. `alert` goes first.
 */
export function ProviderDetails({
  page,
  provider,
  description,
  actions,
  alert,
  rows,
  auth,
  credentialPaths,
  identity,
  credentialNone,
  moreRows,
}: {
  page: ProviderPage;
  provider: Types.ProviderRecord;
  description: ReactNode;
  actions: ReactNode;
  alert?: ReactNode;
  rows?: ReactNode;
  auth: boolean;
  credentialPaths: (string | undefined)[];
  /** The workload identity token file path, when the provider
   * authenticates with one. */
  identity?: string | null;
  /** How a provider without a credential reads, for a kind which may
   * have none. */
  credentialNone?: string;
  moreRows?: ReactNode;
}) {
  return (
    <Section
      title="Details"
      icon={<ICONS.Info size="1.3rem" />}
      description={description}
    >
      <Stack gap="xs">
        {alert}
        <ArchiveStatusRow
          archived={page.archived}
          canRestore={page.canRestore}
          onRestore={page.restore}
          restorePending={page.restorePending}
          actions={actions}
        />
        {rows}
        {page.canRead && auth && (
          <ProviderAuthRow
            credentialId={provider.credential_id}
            jwtPath={identity}
          />
        )}
        {page.canRead && (
          <CredentialRow
            credentialSet={provider.credential_set}
            paths={credentialPaths}
            identity={identity}
            none={credentialNone}
          />
        )}
        {moreRows}
        <TimestampRows record={provider} />
      </Stack>
    </Section>
  );
}

/** What any bootstrap key may be. */
const ANY_KEY =
  "any kind (an External key chains this provider behind its provider; one whose chain leads back here is refused)";

/** The bootstrap key selector's description: for the stored
 * credential (`stored`, none being entered), a new credential
 * replacing it (`inline`), or a new credential on a provider storing
 * none, which the server seals under the default key unless one is
 * picked. */
function keyDescription(stored: boolean, inline: boolean): string {
  if (!stored) {
    return `The bootstrap key a new credential is encrypted under, ${ANY_KEY}. Empty: the default key.`;
  }
  return inline
    ? `The bootstrap key the new credential is encrypted under, ${ANY_KEY}. Empty: the provider's current key.`
    : `The bootstrap key the stored credential is encrypted under, ${ANY_KEY}. Changing it re-encrypts the credential under the new key.`;
}

/** The draft fields the shared credential inputs set. */
type CredentialDraft = {
  resend_credential_files?: boolean;
  encryption_key?: string;
  credential?: string;
  token_path?: string;
};

/**
 * The Credential group fields of the provider page's Config: the
 * endpoint re-entry notice (with the resend of the stored file
 * paths), the bootstrap key of the inline credential, a new inline
 * credential and the credential file path. The inputs are exclusive
 * (setting one greys the others out), which the page decides through
 * the `*Disabled` flags. A kind with a workload identity adds its
 * inputs after these ([identityFields]).
 */
export function credentialFields<T extends CredentialDraft>({
  provider,
  update,
  labels,
  reentry,
  resend,
  admin,
  notice,
  key,
  credential,
  tokenPathDisabled,
}: {
  provider: Types.ProviderRecord;
  update: Partial<T>;
  /** The kind's labels for the draft auth mode. */
  labels: ProviderKindLabels;
  reentry: EndpointReentry;
  /** The stored credential file paths (or the workload identity
   * token file path) are sent again. */
  resend: boolean;
  admin: boolean;
  notice: {
    /** What to enter again, eg. the credential's label. */
    credential: string;
    /** The provider reads its credential from files (none inline). */
    storedFiles: boolean;
    /** The provider authenticates with a workload identity (no
     * credential at all). */
    identity?: boolean;
    resendDisabled: boolean;
    hint?: string;
    note?: string;
  };
  key: {
    /** Shown (a credential is stored or being set). */
    shown: boolean;
    disabled: boolean;
    /** A new credential is being set (picks the description). */
    inline: boolean;
    /** Why the selector is disabled, if so, after its description. */
    note?: string;
  };
  credential: {
    /** Default: stored under the bootstrap key above. */
    description?: string;
    disabled: boolean;
    error: string | null;
  };
  tokenPathDisabled: boolean;
}): ConfigGroupArgs<T>["fields"] {
  const fields = {
    resend_credential_files: (
      _: unknown,
      set: (update: Partial<CredentialDraft>) => void,
    ) => (
      <EndpointReentryNotice
        reentry={reentry}
        credential={notice.credential}
        storedFiles={notice.storedFiles}
        identity={notice.identity}
        admin={admin}
        resend={resend}
        onResend={(resend_credential_files) => set({ resend_credential_files })}
        resendDisabled={notice.resendDisabled}
        hint={notice.hint}
        note={notice.note}
      />
    ),
    encryption_key: (
      _: unknown,
      set: (update: Partial<CredentialDraft>) => void,
    ) =>
      key.shown ? (
        <ConfigItem
          label="Bootstrap Key"
          description={`${keyDescription(provider.credential_set, key.inline)}${key.note ? ` ${key.note}` : ""}`}
        >
          <ResourceSelector
            type="EncryptionKey"
            selected={
              update.encryption_key ?? provider.encryption_key ?? undefined
            }
            onSelect={(encryption_key) => set({ encryption_key })}
            disabled={key.disabled}
            targetProps={{ w: { base: "100%", sm: 400 } }}
          />
        </ConfigItem>
      ) : null,
    credential: (
      _: unknown,
      set: (update: Partial<CredentialDraft>) => void,
    ) => (
      <ConfigItem
        label={`New ${labels.credential}`}
        description={
          credential.description ??
          "Stored encrypted under the bootstrap key selected above (the provider's current key, else the default key, when none is picked). Leave empty to keep the current credential."
        }
      >
        <PasswordInput
          value={update.credential ?? ""}
          onChange={(e) => set({ credential: e.currentTarget.value })}
          placeholder={labels.credentialPlaceholder}
          disabled={credential.disabled}
          error={credential.error}
          w={{ base: "100%", sm: 400 }}
        />
      </ConfigItem>
    ),
    token_path: {
      label: labels.tokenPath,
      placeholder: labels.tokenPathPlaceholder,
      description: hostPathDescription(
        "Read the credential from this file on the Core host instead of the database.",
        admin,
      ),
      type: "string",
      disabled: tokenPathDisabled,
    },
  };
  return fields as unknown as ConfigGroupArgs<T>["fields"];
}

/**
 * The workload identity fields of the provider page's Credential
 * group, after [credentialFields] on a kind taking one: the token
 * file path (set or changed by an admin, like a credential file
 * path; cleared by anyone changing the connection, so the input
 * stays open to them while a path is stored) and the kind's
 * companion inputs, shown while the draft leaves the provider on the
 * identity (`on`). Setting the path switches the provider off its
 * credential, and a credential entered switches it off the
 * identity: the page greys out the other side (`disabled`).
 */
export function identityFields<T>({
  identity,
  on,
  stored,
  admin,
  disabled,
  locked,
  error,
}: {
  identity: KindIdentity;
  /** The draft leaves the provider on the workload identity. */
  on: boolean;
  /** The stored token file path, if any. */
  stored: string | null | undefined;
  admin: boolean;
  /** The inputs are off limits: a credential or credential file path
   * is being entered, or the page is read only. */
  disabled: boolean;
  /** Why the viewer may not change them, if so (keys live on the
   * provider). */
  locked?: string;
  /** Why the draft's identity cannot be saved, at the path input. */
  error?: string | null;
}): ConfigGroupArgs<T>["fields"] {
  const describe = (description: string) =>
    locked ? `${description} ${locked}` : description;
  const fields: Record<string, ConfigFieldArgs> = {
    jwt_path: {
      label: IDENTITY_PATH_INPUT.label,
      placeholder: IDENTITY_PATH_INPUT.placeholder,
      description: describe(
        hostPathDescription(
          `${IDENTITY_PATH_INPUT.description} ${identity.description} Setting it switches the provider off its credential; clearing it needs a credential in the same request.`,
          admin,
        ),
      ),
      type: "string",
      disabled: disabled || !!locked || (!admin && !stored),
      error,
    },
  };
  for (const field of identity.fields) {
    fields[field.field] = {
      label: field.label,
      placeholder: field.placeholder,
      description: describe(
        field.required
          ? `${field.description} Required with the workload identity.`
          : field.description,
      ),
      type: "string",
      hidden: !on,
      disabled: disabled || !!locked,
    };
  }
  return fields as unknown as ConfigGroupArgs<T>["fields"];
}
