import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import ConfirmDelete from "@/components/confirm-delete";
import GroupMultiSelector from "@/components/group-multi-selector";
import DeleteAfterDisconnectSelector from "@/components/delete-after-disconnect-selector";
import KeyMaxAgeSelector from "@/components/key-max-age-selector";
import TrustedIssuerRuleSelector from "@/components/trusted-issuer-rule-selector";
import LogsSection from "@/components/logs-table";
import {
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  groupsRequired,
  holds,
  managedGroups,
  manages,
  useMyAccess,
} from "@/lib/access";
import { keyedByParam } from "@/lib/keyed-page";
import { publicKeyError, publicKeyValue } from "@/lib/signing-key";
import { ActionIcon, Group, Text, TextInput } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Save } from "lucide-react";
import { EnableSwitch, EntityHeader, EntityPage, PageGuard } from "mogh_ui";
import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

/** Keyed by the key id ([keyedByParam]): the unsaved public key,
 * groups, key max age and source ips belong to one key (their reset
 * effects below only follow a change of the saved values). */
export default keyedByParam("onboardingKey", OnboardingKeyPage);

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
  const impliedGroupAccess = useImpliedGroupAccess();
  // `onboarding_key:update` / `:delete` reach the key while its
  // groups all fall within their managed groups (an admin's: every
  // key): without the update the page is view only.
  const access = useMyAccess();
  const canUpdate =
    !!onboardingKey && manages(access, "onboarding_key:update", onboardingKey);
  const canDelete =
    !!onboardingKey && manages(access, "onboarding_key:delete", onboardingKey);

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

  const [publicKey, setPublicKey] = useState(onboardingKey?.public_key);
  useEffect(
    () => setPublicKey(onboardingKey?.public_key),
    [onboardingKey?.public_key],
  );
  const savedWhitelist = onboardingKey?.cidr_whitelist ?? [];
  const [whitelist, setWhitelist] = useState<string[]>(savedWhitelist);
  // Keyed on the list's value (as JSON), not the array identity: a
  // refetch (eg. after toggling enabled) must not discard an unsaved
  // edit.
  const savedWhitelistKey = JSON.stringify(savedWhitelist);
  useEffect(
    () => setWhitelist(JSON.parse(savedWhitelistKey)),
    [savedWhitelistKey],
  );
  const whitelistChanged =
    whitelist.length !== savedWhitelist.length ||
    whitelist.some((entry, i) => entry !== savedWhitelist[i]);
  // Same shape for the groups the key hands its devices. Never a
  // joined string: group names are free text, a comma included (an
  // LDAP-style group from an OIDC claim).
  const savedGroups = onboardingKey?.groups ?? [];
  const [groups, setGroups] = useState<string[]>(savedGroups);
  const savedGroupsKey = JSON.stringify(savedGroups);
  useEffect(() => setGroups(JSON.parse(savedGroupsKey)), [savedGroupsKey]);
  const groupsChanged =
    groups.length !== savedGroups.length ||
    groups.some((entry, i) => entry !== savedGroups[i]);
  // Without onboarding_key:update on every group, the key keeps a
  // group: Core refuses one of no group (403).
  const groupsError = groups.length
    ? null
    : groupsRequired(access, "onboarding_key:update", "an onboarding key");
  // And the key max age it hands its devices.
  const savedKeyMaxAge = onboardingKey?.device_key_max_age_secs ?? 0;
  const [keyMaxAge, setKeyMaxAge] = useState(savedKeyMaxAge);
  useEffect(() => setKeyMaxAge(savedKeyMaxAge), [savedKeyMaxAge]);
  // And the delete-after-disconnect window it hands them.
  const savedDeleteAfter =
    onboardingKey?.device_delete_after_disconnect_secs ?? 0;
  const [deleteAfter, setDeleteAfter] = useState(savedDeleteAfter);
  useEffect(() => setDeleteAfter(savedDeleteAfter), [savedDeleteAfter]);
  // A key bound to a trusted issuer rule holds no key pair: its
  // issuer and rule are edited instead of a public key.
  const bound = !!onboardingKey && !onboardingKey.public_key;
  const savedIssuerId = onboardingKey?.issuer_id ?? "";
  const savedRuleId = onboardingKey?.rule_id ?? "";
  const [issuerId, setIssuerId] = useState(savedIssuerId);
  const [ruleId, setRuleId] = useState(savedRuleId);
  useEffect(() => setIssuerId(savedIssuerId), [savedIssuerId]);
  useEffect(() => setRuleId(savedRuleId), [savedRuleId]);
  const ruleChanged =
    issuerId.trim() !== savedIssuerId || ruleId.trim() !== savedRuleId;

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

          <Group>
            {bound ? (
              <>
                <Text ff="monospace">Trusted issuer rule:</Text>

                {canUpdate ? (
                  <>
                    <TrustedIssuerRuleSelector
                      value={{ issuer_id: issuerId, rule_id: ruleId }}
                      onChange={({ issuer_id, rule_id }) => {
                        setIssuerId(issuer_id);
                        setRuleId(rule_id);
                      }}
                      onboardingKeyId={onboardingKey.id}
                      selectProps={{ w: 550, maw: "90vw" }}
                    />

                    <ActionIcon
                      aria-label="Save trusted issuer rule"
                      onClick={() =>
                        updateOnboardingKey({
                          id: onboardingKey.id,
                          issuer_id: issuerId.trim(),
                          rule_id: ruleId.trim(),
                        })
                      }
                      disabled={
                        !ruleChanged || !issuerId.trim() || !ruleId.trim()
                      }
                    >
                      <Save size="1rem" />
                    </ActionIcon>
                  </>
                ) : (
                  <Text>
                    {savedIssuerId} / {savedRuleId}
                  </Text>
                )}
              </>
            ) : (
              <>
                <Text ff="monospace">Public Key:</Text>

                <TextInput
                  w={550}
                  maw="90vw"
                  value={publicKey}
                  error={publicKeyError(publicKey ?? "", "onboarding key")}
                  onChange={(e) => setPublicKey(e.target.value)}
                  readOnly={!canUpdate}
                />

                <ActionIcon
                  aria-label="Save public key"
                  onClick={() =>
                    publicKey &&
                    updateOnboardingKey({
                      id: onboardingKey.id,
                      public_key: publicKeyValue(publicKey),
                    })
                  }
                  disabled={
                    !canUpdate ||
                    !publicKey?.trim() ||
                    publicKey === onboardingKey.public_key ||
                    publicKeyError(publicKey, "onboarding key") !== null
                  }
                >
                  <Save size="1rem" />
                </ActionIcon>
              </>
            )}

            <EnableSwitch
              ml="md"
              label="Can onboard devices"
              color="green.8"
              checked={onboardingKey.enabled}
              onCheckedChange={(enabled) =>
                updateOnboardingKey({ id: onboardingKey.id, enabled })
              }
              disabled={!canUpdate}
              redDisabled
            />
          </Group>

          <Group>
            <Text ff="monospace">Groups:</Text>

            <GroupMultiSelector
              w={550}
              maw="90vw"
              value={groups}
              onChange={setGroups}
              disabled={!canUpdate}
              // Only groups the client manages: Core refuses a key
              // handing out others.
              within={managedGroups(access, "onboarding_key:update")}
              description={
                "Devices onboarded with this key join these groups, and through them the policies granting access." +
                (impliedGroupAccess.devices
                  ? " A group also reads the environment and filesystem named like it."
                  : "")
              }
              error={canUpdate && groupsChanged ? groupsError : undefined}
            />

            <ActionIcon
              aria-label="Save groups"
              onClick={() =>
                updateOnboardingKey({
                  id: onboardingKey.id,
                  groups,
                })
              }
              disabled={!canUpdate || !groupsChanged || !!groupsError}
            >
              <Save size="1rem" />
            </ActionIcon>
          </Group>

          <Group>
            <Text ff="monospace">Device key max age:</Text>

            <KeyMaxAgeSelector
              w={550}
              maw="90vw"
              value={keyMaxAge}
              saved={savedKeyMaxAge}
              onChange={setKeyMaxAge}
              disabled={!canUpdate}
              description="Devices onboarded with this key get this key max age. Devices onboarded earlier keep theirs."
            />

            <ActionIcon
              aria-label="Save device key max age"
              onClick={() =>
                updateOnboardingKey({
                  id: onboardingKey.id,
                  device_key_max_age_secs: keyMaxAge,
                })
              }
              disabled={!canUpdate || keyMaxAge === savedKeyMaxAge}
            >
              <Save size="1rem" />
            </ActionIcon>
          </Group>

          <Group>
            <Text ff="monospace">Delete devices after disconnect:</Text>

            <DeleteAfterDisconnectSelector
              w={550}
              maw="90vw"
              value={deleteAfter}
              saved={savedDeleteAfter}
              onChange={setDeleteAfter}
              disabled={!canUpdate}
              description="Ephemeral devices: Core deletes a device onboarded with this key once it has been gone this long (no websocket, no signed request). Devices onboarded earlier keep theirs."
            />

            <ActionIcon
              aria-label="Save delete devices after disconnect"
              onClick={() =>
                updateOnboardingKey({
                  id: onboardingKey.id,
                  device_delete_after_disconnect_secs: deleteAfter,
                })
              }
              disabled={!canUpdate || deleteAfter === savedDeleteAfter}
            >
              <Save size="1rem" />
            </ActionIcon>
          </Group>

          <Group>
            <Text ff="monospace">Source IPs:</Text>

            <CidrWhitelistInput
              w={550}
              maw="90vw"
              value={whitelist}
              onChange={setWhitelist}
              disabled={!canUpdate}
              description="CIDR ranges or ips this key may onboard devices from; onboarded devices inherit it unless they declare their own. Empty allows all ips."
            />

            <ActionIcon
              aria-label="Save source ips"
              onClick={() =>
                updateOnboardingKey({
                  id: onboardingKey.id,
                  cidr_whitelist: whitelist,
                })
              }
              disabled={!canUpdate || !whitelistChanged}
            >
              <Save size="1rem" />
            </ActionIcon>
          </Group>

          <LogsSection lock={{ actor: onboardingKey.id }} mt="md" />
        </EntityPage>
      )}
    </PageGuard>
  );
}
