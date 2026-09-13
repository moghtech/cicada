import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Button } from "@mantine/core";
import { notifications } from "@mantine/notifications";

/** Sync a sourced filesystem from its repository now, instead of
 * waiting for the provider's next poll. Admin only. */
export default function SyncFilesystem({ filesystem }: { filesystem: string }) {
  const isAdmin = useUser().data?.admin ?? false;
  const inv = useInvalidate();
  const { mutate: sync, isPending } = useWrite("RefreshFilesystem", {
    onSuccess: (filesystem) => {
      inv(
        ["ListFilesystems"],
        ["GetFilesystem"],
        ["ListNodes"],
        ["FindNode"],
        ["GetNode"],
      );
      notifications.show({
        message: `Synced filesystem '${filesystem.name}' from its repository.`,
        color: "green",
      });
    },
  });
  return (
    <Button
      leftSection={<ICONS.Sync size="1rem" />}
      onClick={() => sync({ id: filesystem })}
      loading={isPending}
      disabled={!isAdmin}
    >
      Sync
    </Button>
  );
}
