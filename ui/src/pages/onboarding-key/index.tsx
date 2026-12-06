import ConfirmDelete from "@/components/confirm-delete";
import PrincipalGroupsField from "@/components/principal-groups-field";
import DeleteAfterDisconnectSelector from "@/components/delete-after-disconnect-selector";
import KeyMaxAgeSelector from "@/components/key-max-age-selector";
import TrustedIssuerRuleSelector from "@/components/trusted-issuer-rule-selector";
import LogsSection from "@/components/logs-table";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { holds, manages, useMyAccess } from "@/lib/access";
import { refuseNoGroups } from "@/lib/principal-groups";
import { useDraft } from "@/lib/drafts";
import { keyedByParam } from "@/lib/keyed-page";
import {
  KEY_HINTS,
  postQuantumLabel,
  requiredPublicKeyError,
} from "@/lib/signing-key";
import { Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigInput,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
  CidrWhitelistInput,
  PUBLIC_KEY_FINGERPRINT_DESCRIPTION,
  PostQuantumStatus,
  publicKeyError,
  publicKeyValue,
  splitHybridPublicKey,
} from "mogh_ui";
import { useMemo, useState, type SetStateAction } from "react";
import { useNavigate, useParams } from "react-router-dom";

/** Keyed by the key id ([keyedByParam]): a typed public key the
 * draft does not keep (see `refusedKey`) belongs to one key. */
export default keyedByParam("onboardingKey", OnboardingKeyPage);

/** The unsaved edits of the Config. */
type KeyUpdate = Partial<Types.OnboardingKeyRecord>;

function OnboardingKeyPage() {
  const { onboardingKey: _onboardingKey } = useParams() as {
    onboardingKey: string;
  };

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: onboardingKey, isPending } = useRead("GetOnboardingKey", {
    id: _onboardingKey,
  });

  useSetTitle(onboardingKey ? onboardingKey.name + " | Onboarding" : undefined);
  // `onboarding_key:update` / `:delete` reach the key while its
  // groups all fall within their managed groups (an admin's: every
  // key): without the update the page is view only.
  const access = useMyAccess();
  const canUpdate =
    !!onboardingKey && manages(access, "onboarding_key:update", onboardingKey);
  const canDelete =
    !!onboardingKey && manages(access, "onboarding_key:delete", onboardingKey);
  // A key bound to a trusted issuer rule holds no key pair: its
  // issuer and rule are edited instead of a public key. The rule
  // tells, since Core clears the public key without
  // onboarding_key:read on the key.
  const bound = !!onboardingKey && !!onboardingKey.rule_id;
  const canRead =
    !!onboardingKey && manages(access, "onboarding_key:read", onboardingKey);

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  // The public key joins them once it is one: a private key pasted in
  // its place (which the field refuses) stays with the page, and
  // never reaches localStorage.
  const [draft, setDraft] = useDraft<KeyUpdate>(
    onboardingKey && `onboarding-key:${onboardingKey.id}`,
    {},
  );
  const [refusedKey, setRefusedKey] = useState<string>();
  const update = useMemo<KeyUpdate>(
    () =>
      refusedKey === undefined ? draft : { ...draft, public_key: refusedKey },
    [draft, refusedKey],
  );
  const setUpdate = (next: SetStateAction<KeyUpdate>) => {
    const { public_key, ...rest } =
      typeof next === "function" ? next(update) : next;
    const refused =
      public_key !== undefined &&
      publicKeyError(public_key, KEY_HINTS.onboardingKey) !== null;
    setRefusedKey(refused ? public_key : undefined);
    setDraft(
      refused || public_key === undefined ? rest : { ...rest, public_key },
    );
  };

  // The rule a bound key moves to, by both ids: another issuer
  // starts without a rule, which the save waits for.
  const rule = {
    issuer_id: update.issuer_id ?? onboardingKey?.issuer_id ?? "",
    rule_id: update.rule_id ?? onboardingKey?.rule_id ?? "",
  };
  const issuerError = bound && !rule.issuer_id ? "Pick a trusted issuer" : null;
  const ruleError =
    bound && rule.issuer_id && !rule.rule_id ? "Pick a rule" : null;

  const { mutateAsync: updateOnboardingKey } = useWrite("UpdateOnboardingKey", {
    onSuccess: () => {
      inv(["ListOnboardingKeys"], ["GetOnboardingKey"]);
      notifications.show({
        message: "Saved changes to onboarding key.",
        color: "green",
      });
    },
  });

  const {
    mutateAsync: deleteOnboardingKey,
    isPending: deleteOnboardingKeyPending,
  } = useWrite("DeleteOnboardingKey", {
    onSuccess: () => {
      notifications.show({
        message: "Onboarding key deleted.",
        color: "green",
      });
      inv(["ListOnboardingKeys"]);
      nav("/onboarding-keys");
    },
  });

  return (
    <PageGuard
      isPending={isPending}
      error={!onboardingKey ? "404: No onboarding key found" : undefined}
    >
      {onboardingKey && (
        <EntityPage backTo="/onboarding-keys">
          <EntityHeader
            name={onboardingKey.name}
            state="Onboarding Key"
            status={new Date(onboardingKey.created_at).toLocaleString()}
            icon={ICONS.OnboardingKey}
            intent={onboardingKey.enabled ? "Good" : "Critical"}
            onRename={
              canUpdate
                ? async (name) =>
                    await updateOnboardingKey({ id: onboardingKey.id, name })
                : undefined
            }
            action={
              holds(access, "onboarding_key:delete") && (
                <ConfirmDelete
                  entityType="Onboarding Key"
                  name={onboardingKey?.name ?? "Unknown"}
                  onConfirm={async () =>
                    deleteOnboardingKey({ id: onboardingKey.id })
                  }
                  loading={deleteOnboardingKeyPending}
                  disabled={!canDelete}
                  iconOnly
                />
              )
            }
          />

          <Stack gap="xl">
            <Config
              titleOther={<></>}
              original={{
                ...onboardingKey,
                issuer_id: onboardingKey.issuer_id ?? "",
                rule_id: onboardingKey.rule_id ?? "",
                device_key_max_age_secs:
                  onboardingKey.device_key_max_age_secs ?? 0,
                device_delete_after_disconnect_secs:
                  onboardingKey.device_delete_after_disconnect_secs ?? 0,
              }}
              update={update}
              setUpdate={setUpdate}
              onSave={async () => {
                // Throwing keeps the draft (and the field's error).
                const refuse = (message: string) => {
                  notifications.show({ message, color: "red" });
                  throw new Error(message);
                };
                const { groups, public_key } = update;
                // Without onboarding_key:update on every group, the
                // key keeps a group: Core refuses one of no group (403).
                if (refuseNoGroups(access, "onboarding_key:update", groups)) {
                  throw new Error("No groups");
                }
                const keyError =
                  public_key !== undefined &&
                  requiredPublicKeyError(public_key, KEY_HINTS.onboardingKey);
                if (keyError) refuse(keyError);
                const ruleRefusal = issuerError ?? ruleError;
                if (ruleRefusal) refuse(ruleRefusal);
                await updateOnboardingKey({
                  id: onboardingKey.id,
                  ...update,
                  // As Core stores it: a pasted PEM by its body.
                  ...(public_key !== undefined && {
                    public_key: publicKeyValue(public_key),
                  }),
                });
              }}
              disabled={!canUpdate}
              groups={{
                "": [
                  {
                    label: "Enabled",
                    labelHidden: true,
                    fields: {
                      enabled: {
                        description: "A disabled key cannot onboard devices.",
                      },
                    },
                  },
                  {
                    label: "Public key",
                    labelHidden: true,
                    hidden: bound,
                    fields: {
                      public_key: (public_key, set) =>
                        canRead ? (
                          <ConfigInput
                            label="Public key"
                            description={`The public key of the key pair devices onboard with. ${PUBLIC_KEY_FINGERPRINT_DESCRIPTION}`}
                            value={public_key}
                            onValueChange={(public_key) => set({ public_key })}
                            // Whether the saved key is enrolled with its
                            // post-quantum key (one Core generated is),
                            // while the field holds it. Always a node:
                            // the input stays mounted (and focused) as
                            // the badge comes and goes.
                            inputRight={
                              <span>
                                {splitHybridPublicKey(
                                  publicKeyValue(public_key),
                                ).publicKey === onboardingKey.public_key && (
                                  <PostQuantumStatus
                                    fingerprint={onboardingKey.post_quantum}
                                  >
                                    {postQuantumLabel(
                                      onboardingKey.post_quantum,
                                    )}
                                  </PostQuantumStatus>
                                )}
                              </span>
                            }
                            inputProps={{
                              w: { base: "100%", md: 580 },
                              ff: "monospace",
                              readOnly: !canUpdate,
                              error: requiredPublicKeyError(
                                public_key,
                                KEY_HINTS.onboardingKey,
                              ),
                            }}
                          />
                        ) : (
                          <ConfigItem
                            label="Public key"
                            description="The public key of the key pair devices onboard with."
                          >
                            <Text c="dimmed" fz="sm">
                              Seeing the public key takes onboarding_key:read.
                            </Text>
                          </ConfigItem>
                        ),
                    },
                  },
                  {
                    label: "Issuer rule",
                    labelHidden: true,
                    hidden: !bound,
                    fields: {
                      rule_id: (_, set) => (
                        <ConfigItem
                          label="Trusted issuer rule"
                          description="Devices onboard with a platform token this rule accepts."
                        >
                          <TrustedIssuerRuleSelector
                            value={rule}
                            onChange={set}
                            onboardingKeyId={onboardingKey.id}
                            issuerError={issuerError}
                            ruleError={ruleError}
                            disabled={!canUpdate}
                            selectProps={{ w: { base: "100%", sm: "400" } }}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Groups",
                    labelHidden: true,
                    fields: {
                      groups: (groups, set) => (
                        <PrincipalGroupsField
                          capability="onboarding_key:update"
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          disabled={!canUpdate}
                          description="The groups onboarded devices join."
                        />
                      ),
                    },
                  },
                  {
                    label: "Key max age",
                    labelHidden: true,
                    fields: {
                      device_key_max_age_secs: (
                        device_key_max_age_secs,
                        set,
                      ) => (
                        <ConfigItem
                          label="Device key max age"
                          description="The key max age of the devices it onboards."
                        >
                          <KeyMaxAgeSelector
                            value={device_key_max_age_secs ?? 0}
                            saved={onboardingKey.device_key_max_age_secs ?? 0}
                            onChange={(device_key_max_age_secs) =>
                              set({ device_key_max_age_secs })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Delete after disconnect",
                    labelHidden: true,
                    fields: {
                      device_delete_after_disconnect_secs: (
                        device_delete_after_disconnect_secs,
                        set,
                      ) => (
                        <ConfigItem
                          label="Delete devices after disconnect"
                          description="Onboarded devices are deleted after this long without activity."
                        >
                          <DeleteAfterDisconnectSelector
                            value={device_delete_after_disconnect_secs ?? 0}
                            saved={
                              onboardingKey.device_delete_after_disconnect_secs ??
                              0
                            }
                            onChange={(device_delete_after_disconnect_secs) =>
                              set({ device_delete_after_disconnect_secs })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Source IPs",
                    labelHidden: true,
                    fields: {
                      cidr_whitelist: (cidr_whitelist, set) => (
                        <ConfigItem
                          label="Source IP whitelist"
                          description="IP ranges devices may onboard from. Empty allows all."
                        >
                          <CidrWhitelistInput
                            value={cidr_whitelist}
                            onChange={(cidr_whitelist) =>
                              set({ cidr_whitelist })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                ],
              }}
            />

            <LogsSection lock={{ actor: onboardingKey.id }} />
          </Stack>
        </EntityPage>
      )}
    </PageGuard>
  );
}
