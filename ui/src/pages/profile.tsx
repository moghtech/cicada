import { useSetTitle, useUser } from "@/lib/hooks";
import {
  ActionIcon,
  Center,
  Fieldset,
  Group,
  Loader,
  PasswordInput,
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
  useLoginOptions,
  useManageAuth,
} from "mogh_ui";
import ApiKeyTable from "@/pages/profile/api-keys";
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
    <Page title="Profile" icon={ICONS.User}>
      <Fieldset legend={<Text size="lg">Login</Text>}>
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
      </Fieldset>

      <LinkedLogins
        refetchUser={refetchUser}
        passwordSet={user?.password}
        // Links are per provider (any number of them), not per kind.
        linkedLogins={user?.external_logins}
      />

      <Fieldset legend={<Text size="lg">2FA</Text>}>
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
      </Fieldset>

      <Fieldset legend={<Text size="lg">API Keys</Text>}>
        <ApiKeyTable />
      </Fieldset>

      <Fieldset legend={<Text size="lg">Signing Keys</Text>}>
        <Text c="dimmed" size="sm" mb="md">
          Key pairs which sign each request (Terraform, the Rust client): Core
          keeps the public key, and the private key never leaves your machine
          after creation. Like api keys, they act as you.
        </Text>
        <SigningKeyTable />
      </Fieldset>
    </Page>
  );
}
