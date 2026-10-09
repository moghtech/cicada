import { useSetTitle, useUser, useWrite } from "@/lib/hooks";
import { purgeDrafts } from "@/lib/drafts";
import { Center, Group, Loader, Text } from "@mantine/core";
import { MoghAuth, Types } from "cicada_client";
import { LogOut } from "lucide-react";
import { ICONS } from "@/lib/icons";
import { AuthProfileSections, ConfirmButton, Page, Section } from "mogh_ui";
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

  return (
    <Page title="Profile" icon={ICONS.User} mb="30vh">
      {/* The username / password, the linked logins and the second
          factor are mogh_ui's, over the auth api. */}
      <AuthProfileSections
        user={{
          username: user.username,
          passwordSet: user.password,
          totpEnrolled: user.totp,
          passkeyEnrolled: user.passkey,
          externalSkip2fa: user.external_skip_2fa,
          // Links are per provider (any number of them), not per kind.
          linkedLogins: user.external_logins,
        }}
        refetchUser={refetchUser}
        loginExtra={<EndSessions userId={user.id} />}
      />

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

/** Ends every session of the user (`EndUserSessions`), this one
 * included: the UI, a Vault client's token, a workload's exchanged
 * token. Api keys, signing keys and api tokens keep working. */
export function EndSessions({ userId }: { userId: string }) {
  const { mutate, isPending } = useWrite("EndUserSessions", {
    onSuccess: () => {
      // This tab's token has ended with the others: back to the
      // login page, signed out (the user's drafts go too).
      MoghAuth.LOGIN_TOKENS.remove(userId);
      purgeDrafts([userId]);
      location.reload();
    },
  });
  return (
    <Group mt="sm">
      <ConfirmButton
        icon={<LogOut size="1rem" />}
        onClick={() => mutate({})}
        loading={isPending}
        confirmProps={{ variant: "filled", color: "red" }}
      >
        Log Out Everywhere
      </ConfirmButton>
      <Text c="dimmed" size="sm">
        Ends every login session of yours, this one included. Keys and api
        tokens keep working.
      </Text>
    </Group>
  );
}
