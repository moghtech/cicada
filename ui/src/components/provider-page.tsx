import ConfirmDelete from "@/components/confirm-delete";
import EndpointReentryNotice from "@/components/endpoint-reentry";
import { ProviderAuthRow, runProviderSave } from "@/components/provider-config";
import {
  ArchiveStatusRow,
  CredentialRow,
  TimestampRows,
} from "@/components/record-details";
import ResourceSelector from "@/components/resource-selector";
import { type EndpointReentry } from "@/lib/endpoint-reentry";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import { hostPathDescription } from "@/lib/host-paths";
import { ICONS } from "@/lib/icons";
import {
  IDENTITY_PATH_INPUT,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { plainNameError } from "@/lib/names";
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
 * The scaffold the secret, filesystem and key provider pages share:
 * their writes and draft (`useProviderPage`), the archive-aware header
 * (`ProviderPageHeader`), the Details section (`ProviderDetails`) and
 * the Credential group of their Config (`credentialFields`). Each page
 * keeps its kind specific sections (mappings, filesystems, keys) and
 * fields (OVH KMS certificates, a git provider's clearing).
 */

type ReadType = Types.ReadRequest["type"];
type WriteType = Types.WriteRequest["type"];

/** What every provider record holds that the scaffold reads. */
export interface ProviderRecordBase {
  id: string;
  name: string;
  archived?: string;
  credential_set: boolean;
  encryption_key?: string;
  credential_id?: string;
  created_at: string;
  updated_at: string;
}

/** A provider page's save plan (`plan*ProviderSave`). */
interface ProviderSavePlan<U, M> {
  error?: string;
  reentry: EndpointReentry;
  update?: U;
  moveKey?: M;
}

/**
 * A provider page's writes and config draft:
 * - the draft (`update`), in component state only: it may hold a
 *   credential, which never reaches localStorage (unlike the other
 *   pages' drafts);
 * - `save`, which runs the page's plan (`plan*ProviderSave`): the
 *   update, then the move of the stored credential to another key;
 * - the rename, the restore and the delete (an archived provider's is
 *   permanent), each refreshing `invalidate` (the provider's own reads
 *   and what uses it) and saying what happened.
 * `onError` runs on a refused update or move (the key provider's 403
 * lock), able to drop the draft.
 */
export function useProviderPage<P extends ProviderRecordBase, C, U, M>({
  provider,
  noun,
  writes,
  invalidate: reads,
  listPath,
  plan,
  keyNoun = "encryption key",
  onError,
}: {
  provider: P | undefined;
  /** Lower case, eg. "secret provider". */
  noun: string;
  writes: {
    update: WriteType;
    moveKey: WriteType;
    restore: WriteType;
    delete: WriteType;
  };
  /** The reads the provider's writes change (its list and get, and
   * what is served through it). */
  invalidate: readonly ReadType[];
  /** The list page a delete goes back to. */
  listPath: string;
  /** The save plan of the draft, for the viewer (`superAdmin`: a
   * super admin, who sets paths on the Core host). */
  plan: (
    provider: P,
    update: Partial<C>,
    superAdmin: boolean,
  ) => ProviderSavePlan<U, M>;
  /** What the stored credential moves to. */
  keyNoun?: string;
  /** A refused update or move (after its notification): `dropDraft`
   * empties the draft, eg. when it can't be saved at all. */
  onError?: (e: unknown, dropDraft: () => void) => void;
}) {
  const user = useUser().data;
  const isAdmin = user?.admin ?? false;
  // The credential file paths (and a git provider's local path
  // endpoint) are locations on the Core host: a super admin's.
  const superAdmin = user?.super_admin ?? false;
  const inv = useInvalidate();
  const nav = useNavigate();
  const archived = !!provider?.archived;

  const [update, setUpdate] = useState<Partial<C>>({});
  const refused = (e: unknown) => onError?.(e, () => setUpdate({}));

  const invalidate = () => inv(...reads.map((type) => [type] as [ReadType]));
  const done = (message: string) =>
    notifications.show({ message, color: "green" });

  // The write types vary per page: their params are the page's own
  // (typed at the call sites), which `useWrite` can't relate to a
  // type parameter here.
  const { mutateAsync: updateProvider } = useWrite(writes.update, {
    onError: refused,
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      done(`Saved changes to ${noun}.`);
    },
  });
  const { mutateAsync: moveKey } = useWrite(writes.moveKey, {
    onError: refused,
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      done(`Moved the stored credential to the ${keyNoun}.`);
    },
  });
  const { mutate: restore, isPending: restorePending } = useWrite(
    writes.restore,
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        done(`Restored ${noun}.`);
      },
    },
  );
  const { mutateAsync: remove, isPending: deletePending } = useWrite(
    writes.delete,
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        done(
          archived
            ? `Permanently deleted ${noun}.`
            : `Moved ${noun} to the Archive.`,
        );
        nav(listPath);
      },
    },
  );

  const save = async () => {
    if (!provider) return;
    await runProviderSave(
      plan(provider, update, superAdmin),
      (request: U) => updateProvider(request as never),
      (request: M) => moveKey(request as never),
    );
    setUpdate({});
  };

  return {
    isAdmin,
    superAdmin,
    archived,
    update,
    setUpdate,
    save,
    rename: (name: string) =>
      updateProvider({ id: provider?.id, name } as never),
    restore: () => provider && restore({ id: provider.id } as never),
    restorePending,
    remove: () => remove({ id: provider?.id } as never),
    deletePending,
  };
}

/** What [useProviderPage] gives a page. */
export type ProviderPage = ReturnType<typeof useProviderPage>;

/**
 * A provider page's header: the name (renamed by admins while active,
 * checked against Core's rule first), the kind, and the delete, which
 * archives an active provider and permanently deletes an archived one
 * (`notes` say what each does).
 */
export function ProviderPageHeader({
  page,
  provider,
  entityType,
  kind,
  icon,
  notes,
  deleteDisabled,
}: {
  page: ProviderPage;
  provider: ProviderRecordBase;
  /** Title case, eg. "Secret Provider". */
  entityType: string;
  /** The kind's label. */
  kind: string;
  icon: typeof ICONS.SecretProvider;
  notes: {
    /** What archiving it does, after the Archive sentence. */
    archive?: string;
    /** What permanently deleting it does. */
    purge?: string;
  };
  deleteDisabled?: boolean;
}) {
  const { isAdmin, archived } = page;
  return (
    <EntityHeader
      name={provider.name}
      state={entityType}
      status={kind}
      icon={icon}
      intent={archived ? "Critical" : "Good"}
      onRename={
        isAdmin && !archived
          ? checkedRename(plainNameError, page.rename)
          : undefined
      }
      action={
        isAdmin && (
          <ConfirmDelete
            entityType={entityType}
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
 * A provider page's Details section: the archive state (with the
 * restore and the page's `actions`, eg. Test), the page's `rows`, the
 * auth of a kind with auth modes (`auth`: admins only, the record
 * is redacted for anyone else), the stored credential (or the
 * workload identity, `identity`: its token file path), the page's
 * `moreRows` and the timestamps. `alert` goes first.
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
  provider: ProviderRecordBase;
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
          isAdmin={page.isAdmin}
          onRestore={page.restore}
          restorePending={page.restorePending}
          actions={actions}
        />
        {rows}
        {page.isAdmin && auth && (
          <ProviderAuthRow
            credentialId={provider.credential_id}
            jwtPath={identity}
          />
        )}
        <CredentialRow
          credentialSet={provider.credential_set}
          paths={credentialPaths}
          identity={identity}
          none={credentialNone}
        />
        {moreRows}
        <TimestampRows record={provider} />
      </Stack>
    </Section>
  );
}

/** The encryption key selector's descriptions, for a new credential
 * and the stored one (a key provider words its bootstrap key). */
const KEY_DESCRIPTIONS = {
  new: "The key the new credential is encrypted under. Empty: the provider's current key, else the instance default.",
  stored:
    "The key the stored credential is encrypted under. Changing it re-encrypts the credential under the new key.",
};

/** The draft fields the shared credential inputs set. */
type CredentialDraft = {
  resend_credential_files?: boolean;
  encryption_key?: string;
  credential?: string;
  token_path?: string;
};

/**
 * The Credential group fields every provider page's Config shares:
 * the endpoint re-entry notice (with the resend of the stored file
 * paths), the encryption key of the inline credential, a new inline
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
  superAdmin,
  notice,
  key,
  credential,
  tokenPathDisabled,
}: {
  provider: ProviderRecordBase;
  update: Partial<T>;
  /** The kind's labels for the draft auth mode. */
  labels: ProviderKindLabels;
  reentry: EndpointReentry;
  /** The stored credential file paths (or the workload identity
   * token file path) are sent again. */
  resend: boolean;
  superAdmin: boolean;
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
    /** For a new credential, and for the stored one. Default: an
     * encryption key's. */
    descriptions?: { new: string; stored: string };
    /** A new credential is being set (picks the description). */
    inline: boolean;
  };
  credential: {
    /** Default: stored under the encryption key above. */
    description?: string;
    disabled: boolean;
    error: string | null;
  };
  tokenPathDisabled: boolean;
}): ConfigGroupArgs<T>["fields"] {
  const keyDescriptions = key.descriptions ?? KEY_DESCRIPTIONS;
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
        superAdmin={superAdmin}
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
          label="Encryption Key"
          description={
            key.inline ? keyDescriptions.new : keyDescriptions.stored
          }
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
          "Stored encrypted under the encryption key selected above. Leave empty to keep the current credential."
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
        superAdmin,
      ),
      type: "string",
      disabled: tokenPathDisabled,
    },
  };
  return fields as unknown as ConfigGroupArgs<T>["fields"];
}

/**
 * The workload identity fields of a provider page's Credential group,
 * after [credentialFields] on a kind taking one: the token file path
 * (set or changed by a super admin, like a credential file path;
 * cleared by any admin, so the input stays open to them while a path
 * is stored) and the kind's companion inputs, shown while the draft
 * leaves the provider on the identity (`on`). Setting the path
 * switches the provider off its credential, and a credential entered
 * switches it off the identity: the page greys out the other side
 * (`disabled`).
 */
export function identityFields<T>({
  identity,
  on,
  stored,
  superAdmin,
  disabled,
  locked,
  error,
}: {
  identity: KindIdentity;
  /** The draft leaves the provider on the workload identity. */
  on: boolean;
  /** The stored token file path, if any. */
  stored: string | null | undefined;
  superAdmin: boolean;
  /** The inputs are off limits: a credential or credential file path
   * is being entered, or the page is read only. */
  disabled: boolean;
  /** Why the viewer may not change them, if so (key providers). */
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
          superAdmin,
        ),
      ),
      type: "string",
      disabled: disabled || !!locked || (!superAdmin && !stored),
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
