import { useSetTitle, useUser } from "@/lib/hooks";
import {
  ActionIcon,
  Center,
  Group,
  Loader,
  PasswordInput,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Save } from "lucide-react";
import { useState } from "react";
import { ICONS } from "@/lib/icons";
import {
  EnableSwitch,
  EnrollPasskey,
  EnrollTotp,
  LinkedLogins,
  Page,
  Section,
  useLoginOptions,
  useManageAuth,
} from "mogh_ui";
import ApiKeyTable from "@/pages/profile/api-keys";
import ApiTokenTable from "@/pages/profile/api-tokens";
import SigningKeyTable from "@/pages/profile/signing-keys";

export default function ProfilePage() {
  useSetTitle("Profile");

  const user = useUser().data;

  if (!user) {
    return (
      <Center>
        <Loader size="xl" />
      </Center>
    );
  }

  return <ProfileInner user={user} />;
}

function ProfileInner({ user }: { user: Types.UserEntity }) {
  const { refetch: refetchUser } = useUser();
  const options = useLoginOptions().data;
  const [username, setUsername] = useState(user.username);
  const [password, setPassword] = useState("");
  const { mutate: updateUsername } = useManageAuth("UpdateUsername", {
    onSuccess: () => {
      notifications.show({ message: "Username updated.", color: "green" });
      refetchUser();
    },
  });
  const { mutate: updatePassword } = useManageAuth("UpdatePassword", {
    onSuccess: () => {
      notifications.show({ message: "Password updated.", color: "green" });
      setPassword("");
      refetchUser();
    },
  });
  const { mutate: updateExternalSkip2fa } = useManageAuth(
    "UpdateExternalSkip2fa",
    {
      onSuccess: () => {
        notifications.show({
          message: "External login skip 2fa mode updated.",
          color: "green",
        });
        refetchUser();
      },
    },
  );

  return (
    <Page title="Profile" icon={ICONS.User} mb="30vh">
      <Section
        title="Login"
        titleFz="h3"
        icon={<ICONS.Key size="1.2rem" />}
        withBorder
      >
        <Stack gap="0">
          <Group>
            <Text ff="monospace">Username:</Text>

            <TextInput
              placeholder="Update username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              w={250}
            />

            <ActionIcon
              onClick={() => updateUsername({ username })}
              disabled={!username || username === user.username}
            >
              <Save size="1rem" />
            </ActionIcon>
          </Group>

          {options?.local && (
            <Group mt="sm">
              <Text ff="monospace">Password:</Text>

              <PasswordInput
                placeholder="Update password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                w={250}
              />

              <ActionIcon
                onClick={() => updatePassword({ password })}
                disabled={!password}
              >
                <Save size="1rem" />
              </ActionIcon>
            </Group>
          )}
        </Stack>
      </Section>

      <LinkedLogins
        refetchUser={refetchUser}
        passwordSet={user?.password}
        // Links are per provider (any number of them), not per kind.
        linkedLogins={user?.external_logins}
      />

      <Section
        title="2FA"
        titleFz="h3"
        icon={<ICONS.Lock size="1.2rem" />}
        withBorder
      >
        <Group>
          <EnrollPasskey
            userInvalidate={refetchUser}
            passkeyEnrolled={user?.passkey}
            totpEnrolled={user?.totp}
          />
          <EnrollTotp
            userInvalidate={refetchUser}
            passkeyEnrolled={user?.passkey}
            totpEnrolled={user?.totp}
          />
          {(user.totp || user.passkey) && (
            <EnableSwitch
              label="Skip 2FA for external logins"
              checked={user.external_skip_2fa}
              onCheckedChange={(external_skip_2fa) =>
                updateExternalSkip2fa({ external_skip_2fa })
              }
            />
          )}
        </Group>
      </Section>

      <Section
        title="Signing Keys"
        titleFz="h3"
        icon={<ICONS.Key size="1.2rem" />}
        description="Authenticate by signing each request with a private key. Core only holds the public key, and the private key never leaves your machine after creation."
        withBorder
      >
        <SigningKeyTable noBorder />
      </Section>

      <Section
        title="API Keys"
        titleRight={<Text c="dimmed">(Classic)</Text>}
        titleFz="h3"
        icon={<ICONS.Key size="1.2rem" />}
        description="Authenticate with a key and secret sent in the request headers."
        withBorder
      >
        <ApiKeyTable noBorder />
      </Section>

      <Section
        title="API Tokens"
        titleFz="h3"
        icon={<ICONS.Key size="1.2rem" />}
        description="Short lived tokens minted from your api keys (CreateApiToken), which work like the key until they expire. Revoking one stops it authenticating immediately."
        withBorder
      >
        <ApiTokenTable noBorder />
      </Section>
    </Page>
  );
}
