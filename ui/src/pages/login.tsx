import { LoginPage } from "mogh_ui";
import { useUser, useUserInvalidate } from "@/lib/hooks";

export default function Login(props: {
  passkeyIsPending?: boolean;
  totpIsPending?: boolean;
}) {
  const userInvalidate = useUserInvalidate();
  // The query result (an object) is always truthy, the
  // signed in user is its `data`.
  const user = useUser().data;
  return (
    <LoginPage
      {...props}
      alreadyLoggedIn={!!user}
      appName="CICADA"
      iconLink="/mogh-512x512.png"
      iconLinkAlt="moghtech"
      exampleConfigLink="https://github.com/moghtech/cicada/blob/main/config/core.config.toml"
      onLogin={userInvalidate}
    />
  );
}
