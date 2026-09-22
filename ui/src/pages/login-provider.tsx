import { LoginProviderPage } from "mogh_ui";
import { useParams } from "react-router-dom";
import { useSetTitle } from "@/lib/hooks";
import SuperAdminOnly from "@/pages/access/super-admin-only";

/** One external login provider, managed over the auth api. The
 * page is mogh_ui's; cicada mounts it and gates it like the
 * Login Providers tab it is reached from. */
export default function LoginProvider() {
  const { loginProvider } = useParams() as { loginProvider: string };
  useSetTitle("Login Providers");
  return (
    <SuperAdminOnly what="login providers">
      <LoginProviderPage
        id={loginProvider}
        backTo="/access?tab=login-providers"
      />
    </SuperAdminOnly>
  );
}
