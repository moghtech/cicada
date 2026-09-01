import { Text, Tooltip } from "@mantine/core";
import { fmtTimeUntil, StatusBadge } from "mogh_ui";

/** Time remaining until an api key expires, with the exact
 * expiry timestamp on hover. */
export default function ExpiresIn({
  expires_at,
}: {
  expires_at: string | undefined;
}) {
  if (!expires_at) {
    return (
      <Text c="dimmed" fz="sm">
        Never
      </Text>
    );
  }
  const remaining = new Date(expires_at).getTime() - Date.now();
  const label = new Date(expires_at).toLocaleString();
  return (
    <Tooltip label={label} openDelay={200}>
      {remaining <= 0 ? (
        <StatusBadge text="Expired" intent="Critical" />
      ) : (
        <Text w="fit-content">{fmtTimeUntil(remaining)}</Text>
      )}
    </Tooltip>
  );
}
