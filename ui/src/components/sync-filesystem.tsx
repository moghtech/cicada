import { useInvalidate, useWrite } from "@/lib/hooks";
import { allows, useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { Button } from "@mantine/core";
import { notifications } from "@mantine/notifications";

/** Sync a sourced filesystem from its source now, instead of
 * waiting for the provider's next poll. Takes `filesystem:source`
 * on it. */
export default function SyncFilesystem({ filesystem }: { filesystem: string }) {
  const canSync = allows(useMyAccess(), "filesystem:source", filesystem);
  const inv = useInvalidate();
  const { mutate: sync, isPending } = useWrite("RefreshFilesystem", {
    onSuccess: (filesystem) => {
      inv(
        ["ListFilesystems"],
        ["GetFilesystem"],
        ["ListNodes"],
        ["FindNode"],
        ["GetNode"],
        ["FindNodeMetadata"],
        ["GetNodeInfo"],
      );
      notifications.show({
        message: `Synced filesystem '${filesystem.name}' from its source.`,
        color: "green",
      });
    },
  });
  return (
    <Button
      leftSection={<ICONS.Sync size="1rem" />}
      onClick={() => sync({ id: filesystem })}
      loading={isPending}
      disabled={!canSync}
    >
      Sync
    </Button>
  );
}
