import type { EndpointReentry } from "@/lib/endpoint-reentry";
import { Alert, Stack, Text } from "@mantine/core";
import { ConfigSwitch } from "mogh_ui";

/**
 * A provider page's endpoint re-entry notice, at the top of its
 * Credential group (see [endpointReentry]): while the draft
 * changes an endpoint of a provider holding a credential (or a
 * Cicada provider's credential id), it says the credential is
 * needed again, and offers a super admin to send the stored
 * credential file path again. Nothing otherwise.
 */
export default function EndpointReentryNotice({
  reentry,
  credential,
  storedFiles,
  superAdmin,
  resend,
  onResend,
  resendDisabled,
  hint,
  note,
}: {
  reentry: EndpointReentry;
  /** What to enter again, eg. "Vault token". */
  credential: string;
  /** Whether the stored credential is file paths on the Core host
   * (rather than stored inline). */
  storedFiles: boolean;
  /** Only a super admin sends a credential file path. */
  superAdmin: boolean;
  resend: boolean;
  onResend: (resend: boolean) => void;
  /** The switch is off limits: an inline credential is being
   * entered, or the page is read only. */
  resendDisabled: boolean;
  /** Appended to the message while the credential is missing:
   * another way out, or what the draft's credential still lacks. */
  hint?: string;
  /** What the new endpoint gets, shown for as long as the endpoint
   * (or credential id) changes. */
  note?: string;
}) {
  if (!reentry.required) return null;
  // Why: an endpoint moves, or (Cicada) the remote api key / auth
  // mode changes, which the stored credential belongs to.
  const why = reentry.credentialIdChanged
    ? "The API key or the auth mode is changing, and the stored credential belongs to the old one"
    : "The endpoint is changing, and Core never sends the stored credential to a new endpoint";
  const files =
    storedFiles && superAdmin
      ? ", or send the credential file path again"
      : storedFiles
        ? ". The stored one is read from a file on the Core host, which only a super admin can point the provider at: enter it inline instead (it replaces the file)"
        : "";
  return (
    <Stack gap="md">
      {!reentry.satisfied && (
        <Alert color="yellow" title="Enter the credential again">
          <Text size="sm">
            {why}: enter the {credential} again below
            {files}.{hint ? ` ${hint}` : ""}
          </Text>
        </Alert>
      )}
      {note && (
        <Text size="sm" c="dimmed">
          {note}
        </Text>
      )}
      {storedFiles && superAdmin && (
        <ConfigSwitch
          label="Send the Credential File Path Again"
          description={
            reentry.credentialIdChanged
              ? "Keep reading the credential from the stored file path, which must hold the credential of the new API key or auth mode."
              : "Keep reading the credential from the stored file path(s), and send it to the new endpoint."
          }
          value={resend}
          onCheckedChange={onResend}
          disabled={resendDisabled}
        />
      )}
    </Stack>
  );
}
