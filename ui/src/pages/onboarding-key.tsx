import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import ConfirmDelete from "@/components/confirm-delete";
import GroupMultiSelector from "@/components/group-multi-selector";
import KeyMaxAgeSelector from "@/components/key-max-age-selector";
import LogsSection from "@/components/logs-table";
import {
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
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
  // And the key max age it hands its devices.
  const savedKeyMaxAge = onboardingKey?.device_key_max_age_secs ?? 0;
  const [keyMaxAge, setKeyMaxAge] = useState(savedKeyMaxAge);
  useEffect(() => setKeyMaxAge(savedKeyMaxAge), [savedKeyMaxAge]);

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
            onRename={async (name) =>
              await updateOnboardingKey({ id: onboardingKey.id, name })
            }
            action={
              <ConfirmDelete
                entityType="Onboarding Key"
                name={onboardingKey?.name ?? "Unknown"}
                onConfirm={async () =>
                  deleteOnboardingKey({ id: onboardingKey.id })
                }
                loading={deleteOnboardingKeyPending}
                disabled={false}
                iconOnly
              />
            }
          />

          <Group>
            <Text ff="monospace">Public Key:</Text>

            <TextInput
              w={550}
              maw="90vw"
              value={publicKey}
              error={publicKeyError(publicKey ?? "", "onboarding key")}
              onChange={(e) => setPublicKey(e.target.value)}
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
                !publicKey?.trim() ||
                publicKey === onboardingKey.public_key ||
                publicKeyError(publicKey, "onboarding key") !== null
              }
            >
              <Save size="1rem" />
            </ActionIcon>

            <EnableSwitch
              ml="md"
              label="Can onboard devices"
              color="green.8"
              checked={onboardingKey.enabled}
              onCheckedChange={(enabled) =>
                updateOnboardingKey({ id: onboardingKey.id, enabled })
              }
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
              description={
                "Devices onboarded with this key join these groups, and through them the policies granting access." +
                (impliedGroupAccess
                  ? " A group also reads the environment and filesystem named like it."
                  : "")
              }
            />

            <ActionIcon
              aria-label="Save groups"
              onClick={() =>
                updateOnboardingKey({
                  id: onboardingKey.id,
                  groups,
                })
              }
              disabled={!groupsChanged}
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
              disabled={keyMaxAge === savedKeyMaxAge}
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
              disabled={!whitelistChanged}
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
