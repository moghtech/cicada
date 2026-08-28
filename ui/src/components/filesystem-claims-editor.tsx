import FilesystemSelector from "@/components/filesystem-selector";
import { ICONS } from "@/lib/icons";
import {
  ActionIcon,
  Badge,
  Button,
  Group,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";

export const EMPTY_CLAIM: Types.FilesystemClaim = {
  filesystem: "",
  subpath: "",
};

/** Sync status of one claim: the synced commit (short) and time,
 * or the last sync error. */
export function ClaimStatus({ claim }: { claim: Types.FilesystemClaim }) {
  if (claim.last_error) {
    return (
      <Tooltip label={claim.last_error} multiline maw={400}>
        <Badge color="red" variant="light">
          Sync Error
        </Badge>
      </Tooltip>
    );
  }
  if (claim.synced_commit) {
    return (
      <Tooltip
        label={
          `Commit ${claim.synced_commit}` +
          (claim.last_sync
            ? `, synced ${new Date(claim.last_sync).toLocaleString()}`
            : "")
        }
      >
        <Badge color="green.8" variant="light">
          {claim.synced_commit.slice(0, 8)}
        </Badge>
      </Tooltip>
    );
  }
  return (
    <Badge color="gray" variant="light">
      Not Synced
    </Badge>
  );
}

/** Editor for a provider's filesystem claims: which filesystems it
 * populates, each from a repo subfolder, optionally pinned to its
 * own branch / tag. */
export default function FilesystemClaimsEditor({
  value,
  onChange,
  disabled,
  showStatus,
  withinPortal = true,
}: {
  value: Types.FilesystemClaim[];
  onChange: (claims: Types.FilesystemClaim[]) => void;
  disabled?: boolean;
  /** Show each claim's sync status (provider page). */
  showStatus?: boolean;
  withinPortal?: boolean;
}) {
  const setClaim = (index: number, claim: Partial<Types.FilesystemClaim>) =>
    onChange(value.map((c, i) => (i === index ? { ...c, ...claim } : c)));
  return (
    <Stack gap="xs">
      {value.length === 0 && (
        <Text c="dimmed">No filesystems claimed.</Text>
      )}
      {value.map((claim, index) => (
        <Group key={index} gap="xs" wrap="wrap" align="center">
          <FilesystemSelector
            selected={claim.filesystem || undefined}
            onSelect={(filesystem) => setClaim(index, { filesystem })}
            disabled={disabled}
            withinPortal={withinPortal}
            targetProps={{
              variant: "default",
              w: { base: "100%", xs: 240 },
            }}
          />
          <TextInput
            value={claim.subpath ?? ""}
            onChange={(e) =>
              setClaim(index, { subpath: e.currentTarget.value })
            }
            placeholder="Subpath (repo root)"
            disabled={disabled}
            w={{ base: "100%", xs: 190 }}
          />
          <TextInput
            value={claim.git_ref ?? ""}
            onChange={(e) =>
              setClaim(index, { git_ref: e.currentTarget.value || undefined })
            }
            placeholder="Ref (provider default)"
            disabled={disabled}
            w={{ base: "100%", xs: 170 }}
          />
          {showStatus && <ClaimStatus claim={claim} />}
          {!disabled && (
            <ActionIcon
              variant="subtle"
              color="red"
              onClick={() => onChange(value.filter((_, i) => i !== index))}
              aria-label="Remove claim"
            >
              <ICONS.Clear size="1rem" />
            </ActionIcon>
          )}
        </Group>
      ))}
      {!disabled && (
        <Button
          variant="light"
          leftSection={<ICONS.Add size="1rem" />}
          onClick={() => onChange([...value, { ...EMPTY_CLAIM }])}
          w="fit-content"
        >
          Claim Filesystem
        </Button>
      )}
    </Stack>
  );
}
