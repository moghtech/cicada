import type { EndpointReentry } from "@/lib/endpoint-reentry";
import { Alert, Stack, Text } from "@mantine/core";
import { ConfigSwitch } from "mogh_ui";

/**
 * A provider page's endpoint re-entry notice, at the top of its
 * Credential group (see [endpointReentry]): while the draft
 * changes an endpoint of a provider holding a credential (or a
 * Cicada provider's credential id), it says the credential is
 * needed again, and offers a super admin to send the stored
 * credential file path again. A provider on a workload identity
 * (`identity`) holds no credential: its token file path is what
 * goes again (a super admin's), else a credential replaces the
 * identity. Nothing otherwise.
 */
export default function EndpointReentryNotice({
  reentry,
  credential,
  storedFiles,
  identity = false,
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
  /** Whether the provider authenticates with a workload identity
   * (a token file on the Core host, no credential). */
  identity?: boolean;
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
  const why = identity
    ? reentry.credentialIdChanged
      ? "The provider moves off its workload identity, which holds no credential"
      : "The endpoint is changing, and Core never presents the stored workload identity token to a new endpoint"
    : reentry.credentialIdChanged
      ? "The API key or the auth mode is changing, and the stored credential belongs to the old one"
      : "The endpoint is changing, and Core never sends the stored credential to a new endpoint";
  const what = identity
    ? `: enter a ${credential} below (it replaces the identity)`
    : `: enter the ${credential} again below`;
  const onHost = storedFiles || identity;
  const files =
    onHost && superAdmin
      ? identity
        ? reentry.credentialIdChanged
          ? ""
          : ", or send the workload identity token file path again"
        : ", or send the credential file path again"
      : onHost
        ? identity
          ? ". A workload identity token file on the Core host is a super admin's to point the provider at"
          : ". The stored one is read from a file on the Core host, which only a super admin can point the provider at: enter it inline instead (it replaces the file)"
        : "";
  return (
    <Stack gap="md">
      {!reentry.satisfied && (
        <Alert color="yellow" title="Enter the credential again">
          <Text size="sm">
            {why}
            {what}
            {files}.{hint ? ` ${hint}` : ""}
          </Text>
        </Alert>
      )}
      {note && (
        <Text size="sm" c="dimmed">
          {note}
        </Text>
      )}
      {onHost && superAdmin && !(identity && reentry.credentialIdChanged) && (
        <ConfigSwitch
          label={
            identity
              ? "Send the Workload Identity Token File Path Again"
              : "Send the Credential File Path Again"
          }
          description={
            identity
              ? "Keep presenting the workload identity token from the stored file path, and send it to the new endpoint."
              : reentry.credentialIdChanged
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
