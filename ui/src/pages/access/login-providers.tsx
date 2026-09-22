import { LoginProvidersTable } from "mogh_ui";
import SuperAdminOnly from "./super-admin-only";

/** The external login providers (OIDC / Github / Google) users can
 * log in with, managed over the auth api. The table is mogh_ui's:
 * the providers from the Core config are listed read only, the
 * stored ones can be edited. Their client secrets are encrypted
 * under an encryption key; which one shows on the key's page. */
export default function LoginProvidersPage() {
  return (
    <SuperAdminOnly what="login providers">
      <LoginProvidersTable description="Users can log in with these providers. Providers from the Core config are read only. A stored provider's client secret is encrypted under the default encryption key; move it from the key's page." />
    </SuperAdminOnly>
  );
}
