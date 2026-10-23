import { List, Text } from "@mantine/core";
import { ReactNode, useMemo } from "react";
import ConfirmDelete from "../confirm-delete";

export interface BatchDeleteProps<T extends { id: string }> {
  /** The singular entity type, eg. "Policy". */
  entity: string;
  /** The plural entity type. Defaults to `entity` + "s". */
  plural?: string;
  /** The listed rows, which name the selected ids. */
  items: T[] | undefined;
  /** The selected row ids: only the ones `items` holds are named
   * and deleted. */
  selectedIds: string[];
  /** The list line of a selected item. Defaults to its name. */
  label?: (item: T) => ReactNode;
  /** The button / modal verb. Defaults to "Delete". */
  action?: string;
  /** The cautionary line under the list (see ConfirmDelete). */
  note?: ReactNode;
  onDelete: (ids: string[]) => Promise<unknown>;
  loading?: boolean;
  /** Disabled on top of the empty selection. */
  disabled?: boolean;
}

/**
 * The list pages' batch delete: a ConfirmDelete over the selected
 * rows, listing them by name, the entity type pluralized by the
 * selection size.
 */
export default function BatchDelete<T extends { id: string }>({
  entity,
  plural = entity + "s",
  items,
  selectedIds,
  label = (item) => (item as { name?: string }).name,
  action,
  note,
  onDelete,
  loading,
  disabled,
}: BatchDeleteProps<T>) {
  const byId = useMemo(
    () => new Map(items?.map((item) => [item.id, item])),
    [items],
  );
  // Only what the confirm can name: a selected id the listing does
  // not hold (eg. one left over from another entity's rows) is
  // never sent.
  const listed = useMemo(
    () => selectedIds.filter((id) => byId.has(id)),
    [selectedIds, byId],
  );
  return (
    <ConfirmDelete
      name=""
      action={action}
      entityType={listed.length === 1 ? entity : plural}
      note={note}
      onConfirm={async () => {
        if (listed.length) {
          await onDelete(listed);
        }
      }}
      loading={loading}
      disabled={disabled || !listed.length}
      info={
        <>
          <Text fw="bold" fz="lg">
            To Delete:
          </Text>
          <List>
            {listed.map((id) => (
              <List.Item key={id}>{label(byId.get(id)!)}</List.Item>
            ))}
          </List>
        </>
      }
    />
  );
}
