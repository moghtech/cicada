import { notifications } from "@mantine/notifications";

/**
 * An `onRename` (EntityHeader's) which checks Core's name rule
 * (`lib/names.ts`) before sending: a refused name is told, as Core's
 * 400 would be, and not sent.
 */
export function checkedRename(
  rule: (name: string) => string | null,
  rename: (name: string) => Promise<unknown>,
): (name: string) => Promise<void> {
  return async (name) => {
    const error = rule(name);
    if (error) {
      notifications.show({
        title: "Invalid name",
        message: error,
        color: "red",
      });
      return;
    }
    await rename(name);
  };
}
