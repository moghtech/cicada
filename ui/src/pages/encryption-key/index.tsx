import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import {
  CIPHER_OPTIONS,
  EncryptionKeyKindInfo,
  kindDescription,
  kindInitializable,
  MAX_PARTS,
  partsError,
  partsShareCustodian,
  SHARED_CUSTODIAN,
} from "@/kinds/encryption-key";
import { kindLabel } from "@/kinds/provider";
import EditInModal from "@/components/edit-in-modal";
import IdMultiSelector from "@/components/id-multi-selector";
import PartLink from "@/components/part-link";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink from "@/components/resource-link";
import { appKeyLoadChain, keyLoadChain } from "@/lib/provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useSplitKeyParts,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { settingsPath } from "@/lib/settings";
import { DISK_PATH_ADMIN, hostPathDescription } from "@/lib/host-paths";
import { formatBytes } from "@/lib/format";
import { Alert, Badge, Button, Group, Stack, Text } from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  ConfirmButton,
  ConfirmModal,
  DataTable,
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
  SortableHeader,
  InfoRow,
} from "mogh_ui";
import { ReactNode, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import {
  ArchivedBadge,
  RestoreButton,
  TimestampRows,
} from "@/components/record-details";
import LogsSection from "@/components/logs-table";
import { keyedByParam } from "@/lib/keyed-page";
import { allows, useMyAccess, holds, holdsAll } from "@/lib/access";
import type { CapabilityName } from "@/lib/capabilities";

/** Why the provider of an External key is locked to the viewer. */
const PROVIDER_MOVE_CUSTODY =
  "Moving the key takes encryption_key:custody on it.";

/** Why the Default flag is locked to a holder of
 * `encryption_key:update` on some keys alone. */
const DEFAULT_MOVE_EVERYWHERE =
  "Moving it takes encryption_key:update on every key.";

/** Keyed by the key id ([keyedByParam]): the bulk move's picked
 * target and source belong to one key. */
export default keyedByParam("encryptionKey", EncryptionKeyPage);

function EncryptionKeyPage() {
  const { encryptionKey: _encryptionKey } = useParams() as {
    encryptionKey: string;
  };

  // The capabilities the client holds on this key decide what the
  // page offers (admins hold them all).
  const access = useMyAccess();
  // Only admins choose or move the app key (the secrets under it
  // decide who can log in) and name an absolute path on the Core
  // host for a Disk key's file. The kms flag takes custody of the
  // key.
  const admin = access.admin;
  const can = (capability: CapabilityName) =>
    allows(access, capability, _encryptionKey);
  // The full record and its usage: anyone else sees the name and
  // the status (Core redacts the rest).
  const canRead = can("encryption_key:read");
  const canUpdate = can("encryption_key:update");
  // Another Core may address the key by its name (WrapKey /
  // UnwrapKey): renaming it is apart from the settings.
  const canRename = can("encryption_key:rename");
  const canInitialize = can("encryption_key:initialize");
  const canUninitialize = can("encryption_key:uninitialize");
  const canRestore = can("encryption_key:restore");
  // Moving an External key onto another provider.
  const canCustody = can("encryption_key:custody");
  // The default key is the instance's: every environment and
  // filesystem created without a key lands under it, with no attach.
  // Setting or taking off the flag takes `encryption_key:update` on
  // every key, not on this one alone (Core's rule).
  const canMoveDefault = holdsAll(access, "encryption_key:update");
  // A bulk move takes `:rotate` on its source and `:attach` on its
  // target.
  const canRotate = can("encryption_key:rotate");
  const canAttach = can("encryption_key:attach");

  const inv = useInvalidate();
  const nav = useNavigate();
  const { data: encryptionKey, isPending } = useRead("GetEncryptionKey", {
    id: _encryptionKey,
  });

  const { data: usage } = useRead(
    "GetEncryptionKeyUsage",
    {
      id: _encryptionKey,
    },
    { enabled: canRead },
  );

  // Core narrows each usage list to what the client lists: `total`
  // counts what it shows. `in_use` (an active item references the
  // key) and `stored_bytes` (the ciphertext under it, archived items
  // included) count everything.
  const total = useMemo(() => (usage ? usageTotal(usage) : 0), [usage]);
  const storedBytes = Number(usage?.stored_bytes ?? 0);
  const usedAtAll = !!usage && (total > 0 || usage.in_use || storedBytes > 0);

  // An External key's provider: its kind decides which KMS the
  // key lives in, and so the description, the kind specific
  // details and which providers it can move to.
  const { data: provider } = useRead(
    "GetProvider",
    { id: encryptionKey?.provider ?? "" },
    // A client holding nothing on providers reads none: the key
    // names its provider, and the kind specific details stay hidden.
    { enabled: !!encryptionKey?.provider && holds(access, "provider:list") },
  );
  const providerKind = provider?.kind;
  const external = encryptionKey?.kind === Types.EncryptionKeyKind.External;
  const split = encryptionKey?.kind === Types.EncryptionKeyKind.Split;

  const [update, setUpdate] = useDraft<Partial<Types.EncryptionKeyEntity>>(
    encryptionKey && `encryption-key:${encryptionKey.id}`,
    {},
  );

  useSetTitle(encryptionKey ? encryptionKey.name + " | Encryption" : undefined);

  const archived = !!encryptionKey?.archived;

  const { mutateAsync: updateEncryptionKey } = useWrite("UpdateEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: "Saved changes to encryption key.",
        color: "green",
      });
    },
    // Settled, not only succeeded: setting the app flag commits it
    // before the app secrets move, so a move that fails part way
    // still changed the key (and moved some secrets).
    onSettled: () => {
      inv(
        ["ListEncryptionKeys"],
        ["GetEncryptionKey"],
        ["GetEncryptionKeyUsage"],
        ["ListLoginProviders"],
        ["ListTrustedIssuers"],
      );
    },
  });

  const {
    mutate: uninit,
    mutateAsync: uninitAsync,
    isPending: uninitPending,
  } = useWrite("UninitializeEncryptionKey", {
    onSuccess: ({ dependents }) => {
      inv(["GetEncryptionKey"], ["ListEncryptionKeys"]);
      // The keys loading through it (Split keys it is a part of,
      // External keys behind a provider it bootstraps) went too.
      const others = dependents?.length ?? 0;
      notifications.show({
        message:
          others > 0
            ? `Uninitialized encryption key. Unloaded ${others} other ${others === 1 ? "key" : "keys"} with it.`
            : "Uninitialized encryption key",
        color: "green",
      });
    },
  });

  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreEncryptionKey",
    {
      onSuccess: () => {
        inv(["GetEncryptionKey"], ["ListEncryptionKeys"], ["ListArchive"]);
        notifications.show({
          message: "Restored encryption key.",
          color: "green",
        });
      },
    },
  );

  const {
    mutateAsync: deleteEncryptionKey,
    isPending: deleteEncryptionKeyPending,
  } = useWrite("DeleteEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: archived
          ? "Permanently deleted encryption key."
          : "Moved encryption key to the Archive.",
        color: "green",
      });
      nav("/encryption-keys");
    },
  });

  const manageable = !!encryptionKey && kindInitializable(encryptionKey.kind);
  const unrotatedApp = Number(encryptionKey?.unrotated_app_secrets ?? 0);
  const unconverted = Number(encryptionKey?.unconverted_items ?? 0);
  const offersUninitialize =
    canUninitialize && manageable && !archived && !!encryptionKey?.initialized;
  // The keys and providers the load chains walk: for the keys an
  // Uninitialize unloads, the app secrets' chain and the bulk move's
  // targets.
  const chainLists = useChainLists(
    !archived && (offersUninitialize || canRotate || canAttach || canCustody),
  );
  // Uninitializing the app key, or moving it (a bulk move, another
  // provider, other parts), takes an admin: TOTP (recovery codes
  // aside) and every stored login provider stay unusable for
  // everyone until it loads again. So does a key a login provider's
  // client secret still rests under, and a key the app secrets load
  // through (a trusted issuer's reviewer credential too, which only
  // admins see in the usage, and what the lists leave out, which
  // only the server knows: it answers 403).
  const appChain = useMemo(
    () => appKeyLoadChain(chainLists.keys, chainLists.providers),
    [chainLists.keys, chainLists.providers],
  );
  const holdsClientSecrets = (usage?.login_providers.length ?? 0) > 0;
  const adminOnly =
    admin || !encryptionKey
      ? undefined
      : adminOnlyReason(encryptionKey, holdsClientSecrets, appChain);
  // A key holding the kms flag takes custody: the Cores wrapped under
  // it cannot load their keys meanwhile.
  const kmsLocked = !!encryptionKey?.kms && !canCustody;
  // Core unloads every loaded key whose load chain includes this one
  // with it (Split keys it is a part of, External keys behind a
  // provider it bootstraps): the ones the client lists are named
  // before the Uninitialize is confirmed. The server's own count
  // follows in the notification.
  const unloadedWith = useMemo(
    () =>
      encryptionKey
        ? keysLoadingThrough(
            encryptionKey.id,
            chainLists.keys,
            chainLists.providers,
          ).filter((key) => key.initialized)
        : [],
    [encryptionKey, chainLists.keys, chainLists.providers],
  );
  // Deleting an active key archives it; deleting an archived one is
  // for good.
  const canDelete = can(
    archived ? "encryption_key:purge" : "encryption_key:delete",
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!encryptionKey ? "Encryption Key could not be found." : undefined}
    >
      {encryptionKey && (
        <EntityPage title={encryptionKey.name} backTo="/encryption-keys">
          <EntityHeader
            name={encryptionKey.name}
            state="Encryption Key"
            status={
              external && providerKind
                ? `External · ${kindLabel(providerKind)}`
                : fmtUpperCamelcase(encryptionKey.kind)
            }
            icon={ICONS.EncryptionKey}
            intent={
              archived || !encryptionKey.initialized
                ? "Critical"
                : unrotatedApp > 0 || unconverted > 0
                  ? "Warning"
                  : "Good"
            }
            onRename={
              canRename && !archived
                ? async (name) =>
                    await updateEncryptionKey({ id: encryptionKey.id, name })
                : undefined
            }
            action={
              canDelete && (
                <ConfirmDelete
                  entityType="Encryption Key"
                  name={encryptionKey?.name ?? "Unknown"}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? undefined
                      : "The key moves to the Archive, where it can be restored or permanently deleted."
                  }
                  onConfirm={async () =>
                    encryptionKey &&
                    deleteEncryptionKey({ id: encryptionKey.id })
                  }
                  loading={deleteEncryptionKeyPending}
                  // Archiving waits only on active items (usage
                  // lists archived ones too); the purge of an
                  // archived key on anything still referencing it.
                  // Archiving the app key takes an admin, archiving
                  // and purging a kms key custody of it. Without
                  // `:read` the usage is unknown here: Core refuses
                  // what is still in use.
                  disabled={
                    usage
                      ? kmsLocked ||
                        (archived
                          ? usedAtAll
                          : usage.in_use || (!!encryptionKey.app && !admin))
                      : canRead ||
                        kmsLocked ||
                        (!archived && !!encryptionKey.app && !admin)
                  }
                  iconOnly
                />
              )
            }
          />

          {!archived && encryptionKey.app && unrotatedApp > 0 && (
            <UnfinishedAppMove
              encryptionKey={encryptionKey}
              unrotated={unrotatedApp}
              admin={admin}
            />
          )}

          {canUpdate && !archived && unconverted > 0 && (
            <UnfinishedConversion
              encryptionKey={encryptionKey}
              unconverted={unconverted}
            />
          )}

          <Section
            title="Details"
            icon={<ICONS.Info size="1.3rem" />}
            description={kindDescription(encryptionKey.kind, providerKind)}
          >
            <Stack gap="xs">
              <InfoRow label="Status" align="center">
                <StatusBadge encryptionKey={encryptionKey} />
                {encryptionKey.default && !archived && (
                  <Badge color="Good" variant="light">
                    Default
                  </Badge>
                )}
                {encryptionKey.app && !archived && (
                  <Badge color="Good" variant="light">
                    App
                  </Badge>
                )}
                {/* The flag survives the archive (wrap / unwrap
                    refuse until restore), so the badge stays. */}
                {encryptionKey.kms && (
                  <Badge color="Good" variant="light">
                    KMS
                  </Badge>
                )}
                {archived
                  ? canRestore && (
                      <RestoreButton
                        onClick={() => restore({ id: encryptionKey.id })}
                        loading={restorePending}
                      />
                    )
                  : manageable &&
                    (encryptionKey.initialized
                      ? canUninitialize &&
                        (unloadedWith.length > 0 ? (
                          <ConfirmModal
                            icon={<ICONS.Clear size="1rem" />}
                            onConfirm={() =>
                              uninitAsync({ id: encryptionKey.id })
                            }
                            loading={uninitPending}
                            disabled={!!adminOnly || kmsLocked}
                            confirmProps={{ color: "red" }}
                            additional={
                              <Text>
                                Also unloads:{" "}
                                <b>
                                  {unloadedWith
                                    .map((key) => key.name)
                                    .join(", ")}
                                </b>
                              </Text>
                            }
                          >
                            Uninitialize
                          </ConfirmModal>
                        ) : (
                          <ConfirmButton
                            icon={<ICONS.Clear size="1rem" />}
                            onClick={() => uninit({ id: encryptionKey.id })}
                            loading={uninitPending}
                            disabled={!!adminOnly || kmsLocked}
                            confirmProps={{ variant: "filled", color: "red" }}
                          >
                            Uninitialize
                          </ConfirmButton>
                        ))
                      : canInitialize && (
                          <InitializeEncryptionKey
                            encryptionKey={encryptionKey}
                          />
                        ))}
              </InfoRow>
              {canUninitialize &&
                !archived &&
                manageable &&
                encryptionKey.initialized &&
                (!!adminOnly || kmsLocked) && (
                  <Text size="sm" c="dimmed">
                    {adminOnly ??
                      "Other Cores wrap their keys under this key (kms flag): uninitializing it takes encryption_key:custody."}
                  </Text>
                )}
              {/* The kind's details come with the full record. */}
              {canRead && (
                <EncryptionKeyKindInfo
                  encryptionKey={encryptionKey}
                  providerKind={providerKind}
                />
              )}
              {encryptionKey.provider && (
                <InfoRow label="Provider">
                  <ResourceLink
                    type="Provider"
                    id={encryptionKey.provider}
                    name={encryptionKey.provider_name}
                  />
                </InfoRow>
              )}
              {canRead &&
                (external || split) &&
                !archived &&
                !loadsByItself(encryptionKey) && (
                  <InfoRow label="Loads by Itself" align="center">
                    <Badge color="Warning" variant="light">
                      No
                    </Badge>
                    <Text size="sm" c="dimmed">
                      {split
                        ? "Not every part loads by itself: after a restart it waits for the parts that don't."
                        : "Its provider chain ends at a Memory key (or runs through an archived one): after a restart it waits for that key."}
                    </Text>
                  </InfoRow>
                )}
              <TimestampRows record={encryptionKey} />
            </Stack>
          </Section>

          {split && <SplitKeyParts encryptionKey={encryptionKey} />}

          {/* `:rotate` here moves away, `:attach` here moves onto it:
              neither takes the read, which only adds the usage. */}
          {!archived && (canRotate || canAttach) && (
            <BulkMove
              encryptionKey={encryptionKey}
              usage={usage}
              // Unknown without the usage: offered, Core decides.
              inUse={usage ? usedAtAll : true}
              admin={admin}
              adminOnly={adminOnly}
              appChain={appChain}
              keys={chainLists.keys}
              providers={chainLists.providers}
              canMoveOut={canRotate}
              canMoveIn={canAttach}
            />
          )}

          {/* The settings show with the full record, and to a client
              changing them (`:update` or custody) without it: write
              does not imply read. */}
          {(canRead || canUpdate || canCustody) && (
            <EncryptionKeyConfig
              encryptionKey={encryptionKey}
              providerKind={providerKind}
              update={update}
              setUpdate={setUpdate}
              disabled={!(canUpdate || canCustody) || archived}
              updatable={canUpdate}
              movesDefault={canMoveDefault}
              fullRecord={canRead}
              admin={admin}
              custody={canCustody}
              adminOnly={adminOnly}
              reencrypted={usage && reencryptedVolume(usage)}
              onSave={async () => {
                const refused = update.parts && partsError(update.parts);
                if (refused) {
                  notifications.show({ message: refused, color: "red" });
                  throw new Error(refused);
                }
                await updateEncryptionKey({ id: encryptionKey.id, ...update });
              }}
            />
          )}

          {!archived && usage && (
            <EncryptionKeyUsage
              usage={usage}
              total={total}
              usedAtAll={usedAtAll}
            />
          )}

          <LogsSection lock={{ target: encryptionKey.id }} mt="md" />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The editable settings: the default and app flags, the cipher,
 * and the kind specific location (Disk key file, External key
 * provider, Split key parts).
 * Only edited fields land in `update`, so the draft is a valid
 * UpdateEncryptionKey body as is. */
function EncryptionKeyConfig({
  encryptionKey,
  providerKind,
  update,
  setUpdate,
  disabled,
  updatable,
  movesDefault,
  fullRecord,
  admin,
  custody,
  adminOnly,
  reencrypted,
  onSave,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  /** The current provider's kind (External keys), once loaded:
   * the server only moves a key between providers of one kind. */
  providerKind: Types.ProviderKind | undefined;
  /** Why moving the key (another provider, other parts) takes an
   * admin here ([adminOnlyReason]). */
  adminOnly: string | undefined;
  update: Partial<Types.EncryptionKeyEntity>;
  setUpdate: React.Dispatch<
    React.SetStateAction<Partial<Types.EncryptionKeyEntity>>
  >;
  disabled: boolean;
  /** `encryption_key:update`: the cipher and the key file path. */
  updatable: boolean;
  /** `encryption_key:update` on every key: the default flag. */
  movesDefault: boolean;
  /** The Disk key's file path comes with the full record
   * (`encryption_key:read`): Core redacts it from anyone else. */
  fullRecord: boolean;
  /** Only an admin changes the app flag or sets an absolute key
   * file path. */
  admin: boolean;
  /** `encryption_key:custody` on the key: the kms flag, an External
   * key's provider, a Split key's parts. */
  custody: boolean;
  /** What a change of the cipher re-encrypts, once the usage is
   * loaded (`encryption_key:read`). */
  reencrypted: ReencryptedVolume | undefined;
  onSave: () => Promise<unknown>;
}) {
  const disk = encryptionKey.kind === Types.EncryptionKeyKind.Disk;
  const external = encryptionKey.kind === Types.EncryptionKeyKind.External;
  const memory = encryptionKey.kind === Types.EncryptionKeyKind.Memory;
  const split = encryptionKey.kind === Types.EncryptionKeyKind.Split;
  const selfLoading = loadsByItself(encryptionKey);
  // The draft sets the app flag on a key which doesn't load by itself.
  const settingApp = !!update.app && !encryptionKey.app && !selfLoading;
  // The draft changes the cipher.
  const changingCipher =
    update.cipher !== undefined && update.cipher !== encryptionKey.cipher;
  const providerLabel = providerKind && kindLabel(providerKind);
  // Moving the key onto another provider takes custody of it, and an
  // admin where [adminOnlyReason] says so.
  const providerLock =
    adminOnly ?? (custody ? undefined : PROVIDER_MOVE_CUSTODY);
  const original: Types.EncryptionKeyEntity = {
    ...encryptionKey,
    path: encryptionKey.path ?? "",
    app: encryptionKey.app ?? false,
    kms: encryptionKey.kms ?? false,
  };
  return (
    <Config
      mt="md"
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      groups={{
        "": [
          {
            label: "Default",
            labelHidden: true,
            fields: {
              default: {
                label: "Default Key",
                description: movesDefault
                  ? "The key new data encrypts under when none is picked."
                  : DEFAULT_MOVE_EVERYWHERE,
                disabled: !movesDefault,
              },
              app: {
                label: "App Key",
                type: "boolean",
                // What setting the flag on a key which doesn't load by
                // itself means shows while the draft sets it.
                description: settingApp
                  ? `This key ${NOT_SELF_LOADING}. ${restartConsequence("it", memory)}`
                  : "The key app secrets are encrypted under. Admins only.",
                disabled: !admin,
              },
              kms: {
                label: "KMS (WrapKey / UnwrapKey)",
                type: "boolean",
                description: "Serves WrapKey / UnwrapKey to other Cores.",
                disabled: !custody,
              },
            },
          },
          {
            label: "Cipher",
            labelHidden: true,
            fields: {
              cipher: {
                label: "Cipher",
                // What a change re-encrypts shows while the draft
                // changes it.
                description: changingCipher
                  ? reencryptionNote(reencrypted)
                  : "The cipher new data is encrypted with.",
                options: CIPHER_OPTIONS,
                disabled: !updatable,
              },
            },
          },
          {
            label: "Location",
            labelHidden: true,
            hidden: !disk,
            fields: {
              path: {
                label: "Key File",
                placeholder: fullRecord ? "<name>.ec" : "Hidden",
                // The current one is redacted without the read: the
                // placeholder says "Hidden".
                description: hostPathDescription(
                  "The key file on the Core host, relative to the key directory or absolute.",
                  admin,
                  DISK_PATH_ADMIN,
                ),
                type: "string",
                hidden: !disk,
                disabled: !updatable,
              },
            },
          },
          {
            label: "Provider",
            labelHidden: true,
            hidden: !external,
            fields: {
              provider: (_, set) =>
                external ? (
                  <ConfigItem
                    label="Provider"
                    description={
                      providerLabel
                        ? `Move the key to another ${providerLabel} provider.`
                        : "Move the key to another provider of the same kind."
                    }
                  >
                    <Stack gap="xs" align="start">
                      <ResourceSelector
                        type="Provider"
                        kind={providerKind}
                        serves={Types.ProviderResource.EncryptionKeys}
                        selected={update.provider ?? encryptionKey.provider}
                        onSelect={(provider) => set({ provider })}
                        emptyText={`No ${providerLabel} providers.`}
                        // Unfiltered until the current provider's
                        // kind is known.
                        disabled={disabled || !providerKind || !!providerLock}
                        targetProps={{ w: { base: "100%", sm: 400 } }}
                      />
                      {providerLock && (
                        <Text size="sm" c="dimmed">
                          {providerLock}
                        </Text>
                      )}
                    </Stack>
                  </ConfigItem>
                ) : null,
            },
          },
          {
            label: "Parts",
            labelHidden: true,
            hidden: !split,
            fields: {
              parts: (parts) =>
                split ? (
                  <ConfigItem
                    label="Parts"
                    description="The keys this key is split across."
                  >
                    <Stack gap="xs" align="start">
                      <PartsPicker
                        encryptionKey={encryptionKey}
                        value={parts ?? []}
                        // The same parts in any order are no change.
                        onChange={(next) =>
                          setUpdate(({ parts: _, ...rest }) =>
                            sameParts(next, encryptionKey.parts ?? [])
                              ? rest
                              : { ...rest, parts: next },
                          )
                        }
                        disabled={disabled || !custody || !!adminOnly}
                      />
                      {adminOnly && (
                        <Text size="sm" c="dimmed">
                          {adminOnly}
                        </Text>
                      )}
                    </Stack>
                  </ConfigItem>
                ) : null,
            },
          },
        ],
      }}
    />
  );
}

/** A Split key's parts, in order, with their state: the key loads once
 * every part does. A part not loaded offers its Initialize to a client
 * holding `encryption_key:initialize` on it. */
function SplitKeyParts({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  const access = useMyAccess();
  const { parts } = useSplitKeyParts(encryptionKey);
  const listed = parts.flatMap((part) => (part.listed ? [part.listed] : []));
  /** Says nothing of a part the client does not list. */
  const unknown = (
    <Text size="sm" c="dimmed">
      Unknown
    </Text>
  );
  return (
    <Section
      title="Parts"
      icon={<ICONS.EncryptionKey size="1.3rem" />}
      titleRight={<Badge variant="light">{parts.length}</Badge>}
      description="The keys this key is split across."
      mt="md"
    >
      {partsShareCustodian(listed) && (
        <Alert color="yellow" p="xs">
          {SHARED_CUSTODIAN}
        </Alert>
      )}
      <DataTable
        tableKey="enckey-parts-v1"
        data={parts}
        getRowId={(part) => part.id}
        columns={[
          {
            header: "Part",
            accessorKey: "name",
            cell: ({ row }) => <PartLink part={row.original} />,
          },
          {
            // Where the part lives: an External key's provider, else
            // its kind.
            header: "Provider",
            id: "provider",
            cell: ({ row }) => {
              const { listed } = row.original;
              if (!listed) return unknown;
              return listed.provider ? (
                <ResourceLink
                  type="Provider"
                  id={listed.provider}
                  name={listed.provider_name}
                />
              ) : (
                <Text size="sm" c="dimmed">
                  {fmtUpperCamelcase(listed.kind)}
                </Text>
              );
            },
          },
          {
            header: "Status",
            id: "status",
            cell: ({ row }) => {
              const { id, listed } = row.original;
              if (!listed) return unknown;
              return listed.initialized ? (
                <Badge color="Good" variant="light">
                  Ready
                </Badge>
              ) : (
                <Group gap="xs" wrap="nowrap">
                  <Badge color="Critical" variant="light">
                    Uninitialized
                  </Badge>
                  {allows(access, "encryption_key:initialize", id) && (
                    <InitializeEncryptionKey
                      encryptionKey={listed}
                      target={InitializePartButton}
                    />
                  )}
                </Group>
              );
            },
          },
          {
            header: "Loads by Itself",
            id: "self_loading",
            cell: ({ row }) => {
              const { listed } = row.original;
              if (!listed) return unknown;
              return loadsByItself(listed) ? (
                <Text size="sm">Yes</Text>
              ) : (
                <Badge color="Warning" variant="light">
                  No
                </Badge>
              );
            },
          },
        ]}
      />
    </Section>
  );
}

/** A part's Initialize, beside its status. */
function InitializePartButton({ onClick }: { onClick?: () => void }) {
  return (
    <Button
      size="compact-xs"
      variant="light"
      leftSection={<ICONS.Add size="0.8rem" />}
      onClick={onClick}
    >
      Initialize
    </Button>
  );
}

/** Whether two lists of parts hold the same keys, in any order. */
function sameParts(a: string[], b: string[]) {
  return a.length === b.length && a.every((part) => b.includes(part));
}

/** A Split key's parts read inline, edited in a modal: the keys the
 * client may attach are offered, except the key itself and the keys
 * loading through it (Core refuses a loop). */
function PartsPicker({
  encryptionKey,
  value,
  onChange,
  disabled,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  value: string[];
  onChange: (parts: string[]) => void;
  disabled: boolean;
}) {
  // Keys are few: the listing the key links share. The picked parts
  // read their state from it.
  const keys = useRead("ListEncryptionKeys", { limit: 0 }).data;
  // The saved parts' names: a part the client does not list still
  // reads by name.
  const names = Object.fromEntries(
    (encryptionKey.parts ?? []).map((part, index) => [
      part,
      encryptionKey.part_names?.[index] ?? part,
    ]),
  );
  return (
    <EditInModal
      label="Parts"
      summary={
        value.length > 0 ? (
          <Group gap="md">
            {value.map((id) => {
              const listed = keys?.find((key) => key.id === id);
              const name = names[id] ?? listed?.name ?? id;
              return <PartLink key={id} part={{ id, name, listed }} />;
            })}
          </Group>
        ) : (
          <Text c="dimmed">None.</Text>
        )
      }
      disabled={disabled}
      size="lg"
    >
      <PartsEditor
        encryptionKey={encryptionKey}
        value={value}
        onChange={onChange}
        names={names}
        keys={keys}
      />
    </EditInModal>
  );
}

/** The parts picker's editor ([PartsPicker]). */
function PartsEditor({
  encryptionKey,
  value,
  onChange,
  names,
  keys,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  value: string[];
  onChange: (parts: string[]) => void;
  names: Record<string, string>;
  keys: Types.EncryptionKeyEntity[] | undefined;
}) {
  const access = useMyAccess();
  // The providers tell which keys load through a provider this key
  // bootstraps.
  const providers = useRead(
    "ListProviders",
    { limit: 0 },
    { enabled: holds(access, "provider:list") },
  ).data;
  const loops = useMemo(
    () =>
      keysLoadingThrough(encryptionKey.id, keys, providers).map(
        (key) => key.id,
      ),
    [keys, providers, encryptionKey.id],
  );
  const picked = keys?.filter((key) => value.includes(key.id)) ?? [];
  return (
    <Stack gap="xs">
      <IdMultiSelector
        type="EncryptionKey"
        attaches
        excludeIds={[encryptionKey.id, ...loops]}
        names={names}
        value={value}
        onChange={onChange}
        maxValues={MAX_PARTS}
        error={partsError(value)}
        aria-label="Parts"
      />
      {partsShareCustodian(picked) && (
        <Alert color="yellow" p="xs">
          {SHARED_CUSTODIAN}
        </Alert>
      )}
    </Stack>
  );
}

/** The keys and providers as the client lists them (keys are few),
 * for the load chains ([keyLoadChain]): each read only with its
 * `:list`, and while `enabled`. */
function useChainLists(enabled: boolean) {
  const access = useMyAccess();
  const keys = useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: enabled && holds(access, "encryption_key:list") },
  ).data;
  const providers = useRead(
    "ListProviders",
    { limit: 0 },
    { enabled: enabled && holds(access, "provider:list") },
  ).data;
  return { keys, providers };
}

/** The listed keys loading through the key `id` (its load chain
 * holds it, [keyLoadChain]): the Split keys it is a part of, at any
 * depth, and the External keys behind a provider it bootstraps. A
 * key the lists leave out stays unknown. */
function keysLoadingThrough(
  id: string,
  keys: Types.EncryptionKeyEntity[] | undefined,
  providers: Types.ProviderRecord[] | undefined,
): Types.EncryptionKeyEntity[] {
  return (keys ?? []).filter(
    (key) => key.id !== id && keyLoadChain(key, keys, providers).keys.has(id),
  );
}

function StatusBadge({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  if (encryptionKey.archived) {
    return (
      <Badge color="Warning" variant="light">
        Archived
      </Badge>
    );
  }
  return encryptionKey.initialized ? (
    <Badge color="Good" variant="light">
      Ready
    </Badge>
  ) : (
    <Badge color="Critical" variant="light">
      Uninitialized
    </Badge>
  );
}

/** What a change of the key's cipher re-encrypts: every item
 * holding ciphertext under the key, and the size of that
 * ciphertext. */
type ReencryptedVolume = { items: number; bytes: number };

/** The items holding ciphertext under the key (not the filesystems
 * and environments, which only name it as their key). A Split key
 * using it as a part holds its share under it. */
function reencryptedVolume(
  usage: Types.GetEncryptionKeyUsageResponse,
): ReencryptedVolume {
  return {
    items:
      usage.nodes.length +
      usage.secrets.length +
      usage.checkpoints.length +
      usage.providers.length +
      usage.login_providers.length +
      (usage.trusted_issuers?.length ?? 0) +
      usage.users.length +
      (usage.split_keys?.length ?? 0) +
      (usage.supporter_key ? 1 : 0),
    bytes: Number(usage.stored_bytes ?? 0),
  };
}

/** What saving a change of the key's cipher re-encrypts, once the
 * usage is known. The size counts everything under the key, archived
 * items and checkpoints included; the items only those the client
 * lists (Core narrows the lists), so they are no measure of it. */
function reencryptionNote(volume: ReencryptedVolume | undefined) {
  if (!volume) return "Saving re-encrypts everything under the key.";
  if (volume.items === 0 && volume.bytes === 0) {
    return "Saving re-encrypts nothing: nothing is encrypted with this key yet.";
  }
  return `Saving re-encrypts everything under the key: ${formatBytes(volume.bytes)}.`;
}

/** Everything the usage response counts toward "in use". */
function usageTotal(usage: Types.GetEncryptionKeyUsageResponse) {
  return (
    usage.filesystems.length +
    usage.environments.length +
    usage.nodes.length +
    usage.secrets.length +
    usage.checkpoints.length +
    usage.providers.length +
    usage.login_providers.length +
    (usage.trusted_issuers?.length ?? 0) +
    usage.users.length +
    (usage.split_keys?.length ?? 0) +
    (usage.supporter_key ? 1 : 0)
  );
}

/** An extra column of a [UsageTable]: enough structure to type
 * the call sites, erased to the DataTable's own column defs when
 * rendered. */
type UsageColumn<T> = {
  header: string | ((props: { column: never }) => ReactNode);
  accessorKey: string;
  cell?: (props: { row: { original: T } }) => ReactNode;
};

/** The shared shape of the usage tables: a sortable name column
 * linking to the entity, optional extra columns, and the archive
 * status badge. Renders nothing when the data is empty. */
function UsageTable<T extends { name: string; archived?: string | null }>({
  title,
  tableKey,
  data,
  link,
  extra,
}: {
  title: string;
  tableKey: string;
  data: T[];
  /** `to` is left out for resources without a page of their own. */
  link: (row: T) => { to?: string; icon: ReactNode };
  extra?: UsageColumn<T>[];
}) {
  if (data.length === 0) return null;
  return (
    <UsageSection title={title} count={data.length}>
      <DataTable
        tableKey={tableKey}
        data={data}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => {
              const { to, icon } = link(row.original);
              return <UsageLink to={to} icon={icon} name={row.original.name} />;
            },
          },
          // Erased: the structural UsageColumn shape matches the
          // DataTable column defs but not their nominal generics.
          ...((extra ?? []) as never[]),
          {
            header: "Status",
            accessorKey: "archived",
            cell: ({ row }) => (
              <ArchivedBadge archived={!!row.original.archived} />
            ),
          },
        ]}
      />
    </UsageSection>
  );
}

function EncryptionKeyUsage({
  usage,
  total,
  usedAtAll,
}: {
  usage: Types.GetEncryptionKeyUsageResponse;
  /** The items listed: those the client lists. */
  total: number;
  /** Whether anything uses the key, listed or not. */
  usedAtAll: boolean;
}) {
  const stored = Number(usage.stored_bytes ?? 0);
  return (
    <Section
      title="Encrypted with this key"
      icon={<ICONS.Permission size="1.3rem" />}
      titleRight={total > 0 && <Badge variant="light">{total}</Badge>}
      description={
        total > 0
          ? "Everything encrypted under this key."
          : usedAtAll
            ? `Used by items you do not list${stored > 0 ? ` (${formatBytes(stored)})` : ""}.`
            : "Nothing uses this key yet."
      }
      mt="md"
    >
      <UsageTable
        title="Environments"
        tableKey="enckey-usage-environments-v1"
        // Named (and sorted) by path: leaf names repeat across the
        // tree.
        data={usage.environments.map((environment) => ({
          ...environment,
          name: environment.path ?? environment.name,
        }))}
        link={(environment) => ({
          to: `/environments/${environment.id}`,
          icon: <ICONS.Environment size="1rem" />,
        })}
      />

      <UsageTable
        title="Filesystems"
        tableKey="enckey-usage-filesystems-v1"
        data={usage.filesystems}
        link={(filesystem) => ({
          to: `/filesystems/${filesystem.id}`,
          icon: <ICONS.Filesystem size="1rem" />,
        })}
      />

      <UsageTable
        title="Provider Credentials (bootstrapped)"
        tableKey="enckey-usage-providers-v1"
        data={usage.providers}
        link={(provider) => ({
          to: `/providers/${provider.id}`,
          icon: <ICONS.Provider size="1rem" />,
        })}
        extra={[{ header: "Kind", accessorKey: "kind" }]}
      />

      <UsageTable
        title="Login Provider Client Secrets"
        tableKey="enckey-usage-login-providers-v1"
        data={usage.login_providers}
        link={(provider) => ({
          to: `/login-providers/${provider.provider_id}`,
          icon: <ICONS.LoginProvider size="1rem" />,
        })}
        extra={[{ header: "Kind", accessorKey: "kind" }]}
      />

      <UsageTable
        title="Trusted Issuer Reviewer Credentials"
        tableKey="enckey-usage-trusted-issuers-v1"
        // The issuers are the admins' (ListTrustedIssuers): anyone
        // else gets the list empty, and only the counts tell.
        data={(usage.trusted_issuers ?? []).map((issuer) => ({
          ...issuer,
          name: issuer.issuer.name,
        }))}
        link={(issuer) => ({
          to: `/trusted-issuers/${issuer.issuer_id}`,
          icon: <ICONS.TrustedIssuer size="1rem" />,
        })}
      />

      <UsageTable
        title="User TOTP Secrets"
        tableKey="enckey-usage-users-v1"
        data={usage.users.map((user) => ({ ...user, name: user.username }))}
        link={(user) => ({
          to: `/users/${user.id}`,
          icon: <ICONS.User size="1rem" />,
        })}
      />

      <UsageTable
        title="Split Keys"
        tableKey="enckey-usage-split-keys-v1"
        data={usage.split_keys ?? []}
        link={(key) => ({
          to: `/encryption-keys/${key.id}`,
          icon: <ICONS.EncryptionKey size="1rem" />,
        })}
      />

      {usage.supporter_key && (
        <UsageSection title="Supporter Key" count={1}>
          <UsageLink
            to={settingsPath("supporter")}
            icon={<ICONS.Supporter size="1rem" />}
            name="The supporter key set in the Supporter settings"
          />
        </UsageSection>
      )}
    </Section>
  );
}

/** On the app key: app secrets a move onto it left under their
 * previous keys (a set of the app flag that failed part way).
 * Setting the flag again moves the remainder. */
function UnfinishedAppMove({
  encryptionKey,
  unrotated,
  admin,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  unrotated: number;
  admin: boolean;
}) {
  const inv = useInvalidate();
  const { mutate: finish, isPending } = useWrite("UpdateEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: "Moved the remaining app secrets onto the app key.",
        color: "green",
      });
    },
    // A move failing part way again still moved some.
    onSettled: () => {
      inv(
        ["ListEncryptionKeys"],
        ["GetEncryptionKey"],
        ["GetEncryptionKeyUsage"],
        ["ListLoginProviders"],
        ["ListTrustedIssuers"],
      );
    },
  });
  return (
    <Alert color="yellow" title="App secret move unfinished">
      <Stack gap="xs" align="start">
        <Text size="sm">
          {unrotated === 1
            ? "1 app secret (a user TOTP secret, a login provider client secret, a trusted issuer reviewer credential, or the supporter key) is still under its previous key"
            : `${unrotated} app secrets (user TOTP secrets, login provider client secrets, trusted issuer reviewer credentials, the supporter key) are still under their previous keys`}
          : the last move onto the app key failed part way. Fix the cause, then
          finish the move
          {admin ? "." : " (setting the app key again takes an admin)."}
        </Text>
        {admin && (
          <Button
            size="xs"
            color="yellow"
            variant="light"
            loading={isPending}
            onClick={() => finish({ id: encryptionKey.id, app: true })}
          >
            Finish Move
          </Button>
        )}
      </Stack>
    </Alert>
  );
}

/** Items a change of the key's cipher left on another cipher (a
 * re-encryption that failed part way, or was cut off). They still
 * decrypt. Saving the key's cipher again re-encrypts them. */
function UnfinishedConversion({
  encryptionKey,
  unconverted,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  unconverted: number;
}) {
  const inv = useInvalidate();
  const { mutate: finish, isPending } = useWrite("UpdateEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: "Re-encrypted the remaining items.",
        color: "green",
      });
    },
    // A run failing part way again still re-encrypted some.
    onSettled: () => {
      inv(
        ["ListEncryptionKeys"],
        ["GetEncryptionKey"],
        ["GetEncryptionKeyUsage"],
      );
    },
  });
  return (
    <Alert color="yellow" title="Re-encryption unfinished">
      <Stack gap="xs" align="start">
        <Text size="sm">
          {unconverted === 1
            ? "1 item under this key is still encrypted with another cipher."
            : `${unconverted} items under this key are still encrypted with another cipher.`}{" "}
          The last change of the cipher failed part way. The items still
          decrypt. Fix the cause, then finish the re-encryption.
        </Text>
        <Button
          size="xs"
          color="yellow"
          variant="light"
          loading={isPending}
          onClick={() =>
            finish({ id: encryptionKey.id, cipher: encryptionKey.cipher })
          }
        >
          Finish Re-encryption
        </Button>
      </Stack>
    </Alert>
  );
}

/** Counts app secrets for the bulk move notes, e.g. "2 user TOTP
 * secrets, 1 login provider client secret and the supporter key". */
function appSecretsText(
  users: number,
  loginProviders: number,
  trustedIssuers: number,
  supporterKey: boolean,
) {
  const parts = [];
  if (users > 0) {
    parts.push(`${users} user TOTP secret${users === 1 ? "" : "s"}`);
  }
  if (loginProviders > 0) {
    parts.push(
      `${loginProviders} login provider client secret${loginProviders === 1 ? "" : "s"}`,
    );
  }
  if (trustedIssuers > 0) {
    parts.push(
      `${trustedIssuers} trusted issuer reviewer credential${trustedIssuers === 1 ? "" : "s"}`,
    );
  }
  if (supporterKey) parts.push("the supporter key");
  return parts.length > 1
    ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`
    : (parts[0] ?? "");
}

/** Whether the key loads by itself after a Core restart (the
 * server's `self_loading`: no Memory or archived key on its load
 * chain, through providers and Split key parts), else it waits for
 * an operator. Falls back to the kind for a response without the
 * field. */
function loadsByItself(key: Types.EncryptionKeyEntity) {
  return key.self_loading ?? key.kind !== Types.EncryptionKeyKind.Memory;
}

/** Why app secrets on a key (see [loadsByItself]) need an operator
 * after a restart, following "This key" / "The target key". Names
 * both reasons the server's `self_loading` is false for: a Memory
 * key or an archived (never loaded) key on the load chain. */
const NOT_SELF_LOADING =
  "doesn't load by itself after a restart (Memory or archived key in chain)";

/** What app secrets on a key which doesn't load by itself mean
 * after a restart. `memory`: the key is a Memory key itself, else
 * the Memory key is further down its load chain. */
const restartConsequence = (target: string, memory: boolean) =>
  `After every restart, TOTP only passes with a recovery code and stored login providers show as disabled until ${
    memory ? `${target} is initialized` : `${target} is loaded`
  }.`;

/** What a bulk move carries besides the data: the App flag, when
 * the source is the app key (it moves to the target before
 * anything else; the Default flag stays), and app secrets landing
 * on a key which doesn't load by itself. */
function MoveNote({
  flag,
  defaultStays,
  notSelfLoading,
  targetMemory,
  secrets,
  source,
  target,
}: {
  /** The source is the app key: the flag moves too. */
  flag: boolean;
  /** The source is also the default key, which stays so. */
  defaultStays: boolean;
  /** App secrets (or the flag) land on a key which doesn't load
   * by itself after a restart. */
  notSelfLoading: boolean;
  /** The target is a Memory key itself (else a key loading through
   * one: an External key's provider chain, a Split key's parts). */
  targetMemory: boolean;
  /** The app secrets moving, when known. */
  secrets: string;
  /** Names the source key in the text ("This key"). */
  source: string;
  /** Names the target key in the text ("the target key"). */
  target: string;
}) {
  if (!flag && !notSelfLoading) return null;
  return (
    <Alert
      color={notSelfLoading ? "yellow" : "blue"}
      title={
        notSelfLoading
          ? "Moving app secrets onto a key which doesn't load by itself"
          : "The App flag moves too"
      }
    >
      <Stack gap={4}>
        {flag && (
          <Text size="sm">
            {source} is the app key: the App flag moves to {target} before
            anything else, so new app secrets land there too.
            {defaultStays && " The Default flag stays where it is."}
          </Text>
        )}
        {notSelfLoading && (
          <Text size="sm">
            {secrets
              ? `${secrets.charAt(0).toUpperCase()}${secrets.slice(1)} will move too. `
              : flag
                ? ""
                : "Any app secrets on the source key (user TOTP secrets, login provider client secrets, trusted issuer reviewer credentials, the supporter key) move too. "}
            {`${target.charAt(0).toUpperCase()}${target.slice(1)} ${NOT_SELF_LOADING}. `}
            {restartConsequence(target, targetMemory)}
          </Text>
        )}
      </Stack>
    </Alert>
  );
}

/** What only an admin may do to a key ([adminOnlyReason]). */
const ADMIN_ONLY = ": uninitializing or moving it takes an admin.";

/**
 * Why only an admin may uninitialize the key, or move it or what
 * rests under it (a bulk move away, another provider, other parts),
 * as Core refuses anyone else (403): the app key, a key holding login
 * provider client secrets, a key the app secrets load through
 * ([appKeyLoadChain], as the lists show it). Undefined where the page
 * knows of none: Core may still know one (a trusted issuer's reviewer
 * credential, what the lists leave out).
 */
function adminOnlyReason(
  key: Types.EncryptionKeyEntity,
  holdsClientSecrets: boolean,
  appChain: { appKey?: Types.EncryptionKeyEntity; keys: Set<string> },
): string | undefined {
  if (key.app) return `This is the app key${ADMIN_ONLY}`;
  if (holdsClientSecrets) {
    return `Login provider client secrets rest under this key${ADMIN_ONLY}`;
  }
  if (appChain.appKey && appChain.keys.has(key.id)) {
    return `The app secrets load through this key${ADMIN_ONLY}`;
  }
  return undefined;
}

/** Why a bulk move away takes custody: the shares of the Split keys
 * the key is a part of move with it. */
const SHARES_CUSTODY =
  "Its Split key shares move too: that takes encryption_key:custody on each Split key it is a part of.";

function BulkMove({
  encryptionKey,
  usage,
  inUse,
  admin,
  adminOnly,
  appChain,
  keys,
  providers,
  canMoveOut,
  canMoveIn,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  /** What rests under the key, with `encryption_key:read`. */
  usage: Types.GetEncryptionKeyUsageResponse | undefined;
  inUse: boolean;
  /** `encryption_key:rotate` on this key: moving its items away. */
  canMoveOut: boolean;
  /** `encryption_key:attach` on this key: moving items onto it. */
  canMoveIn: boolean;
  admin: boolean;
  /** Why moving away from this key takes an admin. */
  adminOnly: string | undefined;
  /** The app secrets' load chain, as the lists show it. */
  appChain: { keys: Set<string> };
  /** The keys and providers as the client lists them. */
  keys: Types.EncryptionKeyEntity[] | undefined;
  providers: Types.ProviderRecord[] | undefined;
}) {
  const inv = useInvalidate();
  const access = useMyAccess();
  const [target, setTarget] = useState<string | undefined>(undefined);
  const [source, setSource] = useState<string | undefined>(undefined);
  // The other key's kind and flags: app secrets can move onto a
  // key which doesn't load by itself after a restart (the
  // operator's call), but the move deserves a warning, and a source
  // holding the app flag hands it over.
  const { data: targetKey } = useRead(
    "GetEncryptionKey",
    { id: target ?? "" },
    { enabled: !!target },
  );
  const { data: sourceKey } = useRead(
    "GetEncryptionKey",
    { id: source ?? "" },
    { enabled: !!source },
  );
  const isApp = !!encryptionKey.app;
  // The app secrets moving away, once the usage tells.
  const secrets = usage
    ? appSecretsText(
        usage.users.length,
        usage.login_providers.length,
        usage.trusted_issuers?.length ?? 0,
        usage.supporter_key,
      )
    : "";
  const targetLoaded = !!target && targetKey?.id === target;
  const targetNotSelfLoading = targetLoaded && !loadsByItself(targetKey);
  const targetMemory =
    targetLoaded && targetKey.kind === Types.EncryptionKeyKind.Memory;
  const sourceApp = !!source && sourceKey?.id === source && !!sourceKey.app;
  const thisNotSelfLoading = !loadsByItself(encryptionKey);
  const thisMemory = encryptionKey.kind === Types.EncryptionKeyKind.Memory;

  // Core's rules for the shares of Split keys: the share of each
  // Split key the source is a part of moves onto the target, which
  // takes custody of each (403), a target none of its other parts
  // (one key holding two shares of it) and not loading through it (a
  // loop, as a target loading through a provider the source
  // bootstraps): 400. Mirrored over the keys the client lists.
  const splitKeysOf = useMemo(() => {
    const listed = keys ?? [];
    return (id: string) => {
      const using = listed.filter((key) => key.parts?.includes(id));
      // The usage names this key's own, the listing aside.
      if (id === encryptionKey.id) {
        for (const key of usage?.split_keys ?? []) {
          if (!using.some((known) => known.id === key.id)) using.push(key);
        }
      }
      return using;
    };
  }, [keys, usage, encryptionKey.id]);
  const withoutCustody = (splitKeys: Types.EncryptionKeyEntity[]) =>
    splitKeys.some(
      (splitKey) => !allows(access, "encryption_key:custody", splitKey.id),
    );
  const ownSplitKeys = useMemo(
    () => splitKeysOf(encryptionKey.id),
    [splitKeysOf, encryptionKey.id],
  );
  // Away: neither a key loading through this one nor another part
  // of its Split keys.
  const refusedTargets = useMemo(
    () =>
      new Set([
        ...keysLoadingThrough(encryptionKey.id, keys, providers).map(
          (key) => key.id,
        ),
        ...ownSplitKeys.flatMap((splitKey) => splitKey.parts ?? []),
      ]),
    [encryptionKey.id, keys, providers, ownSplitKeys],
  );
  // Onto this key: no source it loads through, none sharing a Split
  // key with it, none whose Split keys the client holds no custody of.
  const thisChain = useMemo(
    () => keyLoadChain(encryptionKey, keys, providers).keys,
    [encryptionKey, keys, providers],
  );
  const refusedSource = (id: string) => {
    if (thisChain.has(id)) return true;
    const splitKeys = splitKeysOf(id);
    return (
      splitKeys.some((splitKey) =>
        splitKey.parts?.includes(encryptionKey.id),
      ) || withoutCustody(splitKeys)
    );
  };

  const outLock =
    adminOnly ?? (withoutCustody(ownSplitKeys) ? SHARES_CUSTODY : undefined);
  const inLock =
    admin || !source
      ? undefined
      : sourceApp
        ? "The source is the app key: moving it takes an admin."
        : appChain.keys.has(source)
          ? "The app secrets load through the source key: moving it takes an admin."
          : undefined;

  const { mutate: rotate, isPending } = useWrite("RotateEncryptionKey", {
    onSuccess: (moved) => {
      notifications.show({
        message:
          `Moved ${moved.filesystems} filesystems, ${moved.environments} environments, ${moved.nodes} files, ` +
          `${moved.secrets} secrets, ${moved.checkpoints} checkpoints, ` +
          `${moved.providers} provider credentials, ${moved.login_providers} login provider client secrets, ` +
          `${moved.trusted_issuers ?? 0} trusted issuer reviewer credentials, ` +
          `${moved.split_keys ?? 0} split key shares ` +
          `and ${moved.users} user TOTP secrets.` +
          (moved.supporter_key ? " The supporter key moved too." : ""),
        color: "green",
      });
      inv(
        ["GetEncryptionKeyUsage"],
        ["ListFilesystems"],
        ["ListNodes"],
        ["ListSecrets"],
        ["ListEnvironments"],
        ["GetEnvironment"],
        ["ListCheckpoints"],
        ["ListProviders"],
        ["GetProvider"],
        ["ListLoginProviders"],
        ["ListTrustedIssuers"],
        ["ListEncryptionKeys"],
        ["GetEncryptionKey"],
      );
      setTarget(undefined);
      setSource(undefined);
    },
  });

  return (
    <Section
      title="Bulk Move"
      icon={<ICONS.Move size="1.3rem" />}
      description="Move everything under this key to another one."
      mt="md"
    >
      <Group gap="md">
        <Text w="16rem">Move everything on this key to:</Text>
        <ResourceSelector
          type="EncryptionKey"
          selected={target}
          onSelect={setTarget}
          placeholder="Select target key"
          excludeId={encryptionKey.id}
          filter={(key) => !refusedTargets.has(key.id)}
          disabled={!inUse || !canMoveOut}
          targetProps={{ w: { base: "100%", xs: 300 } }}
        />
        <ConfirmButton
          icon={<ICONS.Move size="1rem" />}
          onClick={() =>
            target && rotate({ from: encryptionKey.id, to: target })
          }
          loading={isPending}
          disabled={
            !canMoveOut ||
            !inUse ||
            !!outLock ||
            !target ||
            target === encryptionKey.id ||
            refusedTargets.has(target)
          }
        >
          Move
        </ConfirmButton>
      </Group>
      {canMoveOut && outLock && (
        <Text size="sm" c="dimmed">
          {outLock}
        </Text>
      )}
      {!!target && target !== encryptionKey.id && (
        <MoveNote
          flag={isApp}
          defaultStays={!!encryptionKey.default}
          // Unknown without the usage: warned of.
          notSelfLoading={
            targetNotSelfLoading && (isApp || !usage || !!secrets)
          }
          targetMemory={targetMemory}
          secrets={secrets}
          source="This key"
          target="the target key"
        />
      )}
      <Group gap="md">
        <Text w="16rem">Move everything onto this key from:</Text>
        <ResourceSelector
          type="EncryptionKey"
          selected={source}
          onSelect={setSource}
          placeholder="Select source key"
          // The source is rotated away from, not attached: it takes
          // `encryption_key:rotate` there.
          attaches={false}
          excludeId={encryptionKey.id}
          filter={(key) =>
            allows(access, "encryption_key:rotate", key.id) &&
            !refusedSource(key.id)
          }
          disabled={!canMoveIn}
          targetProps={{ w: { base: "100%", xs: 300 } }}
        />
        <ConfirmButton
          icon={<ICONS.Move size="1rem" />}
          onClick={() =>
            source && rotate({ from: source, to: encryptionKey.id })
          }
          loading={isPending}
          disabled={
            !canMoveIn ||
            !!inLock ||
            !source ||
            source === encryptionKey.id ||
            refusedSource(source)
          }
        >
          Move
        </ConfirmButton>
      </Group>
      {inLock && (
        <Text size="sm" c="dimmed">
          {inLock}
        </Text>
      )}
      {!!source && source !== encryptionKey.id && (
        <MoveNote
          flag={sourceApp}
          defaultStays={!!sourceKey?.default}
          notSelfLoading={thisNotSelfLoading}
          targetMemory={thisMemory}
          secrets=""
          source="The source key"
          target="this key"
        />
      )}
    </Section>
  );
}

function UsageSection({
  title,
  count,
  children,
}: {
  title: string;
  count: number;
  children: ReactNode;
}) {
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Text fw="600">{title}</Text>
        <Badge variant="light">{count}</Badge>
      </Group>
      {children}
    </Stack>
  );
}

function UsageLink({
  to,
  icon,
  name,
}: {
  to?: string;
  icon: ReactNode;
  name: string;
}) {
  if (!to) {
    return (
      <Group gap="xs" wrap="nowrap" w="fit-content">
        {icon}
        {name}
      </Group>
    );
  }
  return (
    <Group
      renderRoot={(props) => <Link to={to} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
    >
      {icon}
      {name}
    </Group>
  );
}
