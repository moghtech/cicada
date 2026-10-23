import ConfirmDelete from "@/components/confirm-delete";
import {
  useInvalidate,
  useNodeAncestors,
  useRead,
  useWrite,
} from "@/lib/hooks";
import {
  fileAccess,
  NODE_LANDING_RULE,
  nodePath,
  useMyAccess,
} from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { nodeNameError } from "@/lib/names";
import {
  ActionIcon,
  Box,
  Center,
  Group,
  Loader,
  Menu,
  Text,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { useSingleFlight } from "mogh_ui";
import {
  Dispatch,
  MouseEvent,
  ReactNode,
  SetStateAction,
  useEffect,
  useRef,
  useState,
} from "react";

/** Suggest a copy name with ` (copy)` inserted before the file extension
 * (`config.toml` -> `config (copy).toml`), numbered to avoid
 * collisions with `siblings`. */
export function copyName(
  node: Types.NodeListItem,
  siblings: Types.NodeListItem[],
) {
  const dot =
    node.kind === Types.NodeKind.File ? node.name.lastIndexOf(".") : -1;
  const stem = dot > 0 ? node.name.slice(0, dot) : node.name;
  const ext = dot > 0 ? node.name.slice(dot) : "";
  const names = new Set(siblings.map((sibling) => sibling.name));
  let name = `${stem} (copy)${ext}`;
  for (let i = 2; names.has(name); i++) {
    name = `${stem} (copy ${i})${ext}`;
  }
  return name;
}

interface NodeContextMenuState {
  node: Types.NodeListItem;
  x: number;
  y: number;
  /** Switches the dropdown between the action list, a name input for
   * copy / rename, and the clickable parent path for move. */
  mode: "menu" | "copy" | "rename" | "move";
  input: string;
}

/**
 * Right click context menu for filesystem nodes (copy / rename /
 * move / delete), each enabled by its capabilities on the node, as
 * Core takes them: `file:create` covering where a copy lands and
 * `file:read` on its source, `file:rename` / `file:move` with
 * `file:read` on the node (a folder's contents included) and
 * `file:create` covering where it lands, `file:delete` on the node
 * and its contents. The capabilities are decided by the node's path
 * ([fileAccess]): the filesystem record marks the whole-filesystem
 * grants, the client's path entries the rest.
 *
 * Call `open` from an `onContextMenu` handler and render `element`
 * once alongside the rows.
 */
export function useNodeContextMenu(): {
  open: (node: Types.NodeListItem, e: MouseEvent) => void;
  element: ReactNode;
} {
  const [state, setState] = useState<NodeContextMenuState | null>(null);
  return {
    open: (node, e) => {
      e.preventDefault();
      setState({ node, x: e.clientX, y: e.clientY, mode: "menu", input: "" });
    },
    element: <NodeContextMenu state={state} setState={setState} />,
  };
}

function NodeContextMenu({
  state,
  setState,
}: {
  state: NodeContextMenuState | null;
  setState: Dispatch<SetStateAction<NodeContextMenuState | null>>;
}) {
  const inv = useInvalidate();
  const [deleteTarget, setDeleteTarget] = useState<Types.NodeListItem | null>(
    null,
  );

  // Used to suggest a collision free copy name; needs every
  // sibling (limit 0), or the suggestion could collide off page.
  const siblings =
    useRead(
      "ListNodes",
      {
        filesystem: state?.node.filesystem ?? "",
        parent: state?.node.parent ?? 1,
        limit: 0,
      },
      { enabled: !!state },
    ).data ?? [];

  const { mutateAsync: renameNode, isPending: renamePending } = useWrite(
    "UpdateNode",
    {
      onSuccess: () => inv(["ListNodes"], ["FindNode"], ["FindNodeMetadata"]),
    },
  );
  const { mutateAsync: deleteNode, isPending: deletePending } = useWrite(
    "DeleteNode",
    {
      onSuccess: (deleted) => {
        inv(["ListNodes"]);
        notifications.show({
          message: `Moved ${deleted.length} node${deleted.length === 1 ? "" : "s"} to the Archive.`,
          color: "green",
        });
      },
    },
  );
  const { mutateAsync: moveNode, isPending: movePending } = useWrite(
    "MoveNode",
    {
      onSuccess: () => {
        inv(["ListNodes"], ["FindNode"], ["FindNodeMetadata"]);
        notifications.show({ message: "Moved node.", color: "green" });
      },
    },
  );
  // The whole tree copies server side (folders recursively, data
  // re-encrypted per copy).
  const { mutateAsync: copyNode, isPending: copyPending } = useWrite(
    "CopyNode",
    {
      onSuccess: () => inv(["ListNodes"]),
    },
  );
  const pending = copyPending || renamePending;

  // The filesystem name labels the root entry of the move locations.
  // The node pages read the same filesystem: its name, and the
  // capabilities the client holds on the whole of it.
  const filesystem = useRead(
    "GetFilesystem",
    { id: state?.node.filesystem! },
    { enabled: !!state },
  ).data;
  const filesystemName = filesystem?.name;
  // The folders containing the node, root first (the breadcrumbs'
  // read): the node's path, and the move's locations.
  const ancestors = useNodeAncestors(state?.node);
  const chain =
    state && state.node.parent <= 1 ? [] : (ancestors.data ?? undefined);
  const parentPath = chain?.map((folder) => folder.name).join("/");
  const path =
    state && parentPath !== undefined
      ? nodePath(parentPath, state.node.name)
      : undefined;
  const access = useMyAccess();
  const files = fileAccess(access, filesystem);
  const kind = state?.node.kind ?? Types.NodeKind.File;
  // The node's own read (a folder's contents included), which a
  // copy, a rename and a move take with their own capability.
  const readable = !!state && files.subtree("file:read", path, kind);
  // A copy and a rename land in the node's folder: `file:create`
  // covering it.
  const landing = !!state && files.below("file:create", parentPath);
  const holdsRename = !!state && files.subtree("file:rename", path, kind);
  const holdsMove = !!state && files.subtree("file:move", path, kind);
  const canCopy = readable && landing;
  const canRename = holdsRename && readable && landing;
  // A move's destination is checked per location below.
  const canMove = holdsMove && readable;
  const canDelete = !!state && files.subtree("file:delete", path, kind);
  // The write's own capability held, the rest of its rule lacked:
  // the menu says what else it takes.
  const landingRule =
    (holdsRename && !canRename) ||
    (holdsMove && !canMove) ||
    (landing && !readable);

  // On entering the name input for a file, place the cursor before the
  // extension so the stem can be edited while the extension stays.
  const inputRef = useRef<HTMLInputElement>(null);
  const mode = state?.mode;
  useEffect(() => {
    const input = inputRef.current;
    if (!state || !input || mode === "menu") return;
    input.focus();
    const dot =
      state.node.kind === Types.NodeKind.File
        ? state.input.lastIndexOf(".")
        : -1;
    const cursor = dot > 0 ? dot : state.input.length;
    input.setSelectionRange(cursor, cursor);
  }, [mode]);

  // One request at a time, the rename / copy and the move alike: a
  // second Enter / click can land before React re-renders with the
  // disabled / loading flags set.
  const oneAtATime = useSingleFlight((task: () => Promise<void>) => task());

  // The typed name, as Core takes it (never `*`).
  const nameError = state && state.input ? nodeNameError(state.input) : null;

  const submit = async () => {
    if (!state || !state.input || nameError) return;
    await oneAtATime(() => submitInner(state));
  };

  const submitInner = async (state: NodeContextMenuState) => {
    if (state.mode === "rename") {
      try {
        if (state.input !== state.node.name) {
          await renameNode({ id: state.node.id, name: state.input });
        }
        setState(null);
      } catch {
        // Notified by useWrite. Keep the input open to fix the name.
      }
    } else if (state.mode === "copy") {
      try {
        await copyNode({ id: state.node.id, name: state.input });
        notifications.show({
          message: `Copied ${state.node.kind.toLowerCase()} ${state.node.name} to ${state.input}.`,
          color: "green",
        });
        setState(null);
      } catch {
        // Notified by useWrite. Keep the input open to fix the name.
      }
    }
  };

  const moveTo = async (parent: number) => {
    if (!state || parent === state.node.parent) return;
    await oneAtATime(async () => {
      try {
        // A reparent within the node's filesystem: no destination
        // `filesystem`. Core checks `file:create` at the destination
        // either way.
        await moveNode({ id: state.node.id, parent });
        setState(null);
      } catch {
        // Notified by useWrite. Keep the menu open to pick another
        // location.
      }
    });
  };

  // The move's locations: the filesystem root, then the folders
  // down to the node's, each with its path, where the move takes
  // `file:create`.
  const locations = chain && [
    { inode: 1, name: filesystemName ?? "/", path: "" },
    ...chain.map((folder, i) => ({
      ...folder,
      path: chain
        .slice(0, i + 1)
        .map((opened) => opened.name)
        .join("/"),
    })),
  ];

  return (
    <>
      <Menu
        opened={state !== null}
        onClose={() => setState(null)}
        position="bottom-start"
        shadow="md"
        closeOnItemClick={false}
      >
        <Menu.Target>
          {/* Invisible anchor placed at the cursor position of the right click. */}
          <Box pos="fixed" left={state?.x ?? 0} top={state?.y ?? 0} />
        </Menu.Target>
        <Menu.Dropdown>
          {!state || state.mode === "menu" ? (
            <>
              <Menu.Item
                leftSection={<ICONS.Copy size="1rem" />}
                disabled={!canCopy}
                onClick={() =>
                  state &&
                  setState({
                    ...state,
                    mode: "copy",
                    input: copyName(state.node, siblings),
                  })
                }
              >
                Copy
              </Menu.Item>
              <Menu.Item
                leftSection={<ICONS.Edit size="1rem" />}
                disabled={!canRename}
                onClick={() =>
                  state &&
                  setState({
                    ...state,
                    mode: "rename",
                    input: state.node.name,
                  })
                }
              >
                Rename
              </Menu.Item>
              <Menu.Item
                leftSection={<ICONS.Move size="1rem" />}
                disabled={!canMove}
                onClick={() => state && setState({ ...state, mode: "move" })}
              >
                Move
              </Menu.Item>
              <Menu.Item
                color="red"
                leftSection={<ICONS.Delete size="1rem" />}
                disabled={!canDelete}
                onClick={() => {
                  if (state) {
                    setDeleteTarget(state.node);
                    setState(null);
                  }
                }}
              >
                Delete
              </Menu.Item>
              {state && landingRule && (
                <Text c="dimmed" fz="xs" px="xs" pb={4} maw={280}>
                  {NODE_LANDING_RULE}
                </Text>
              )}
            </>
          ) : state.mode === "move" ? (
            <>
              <Menu.Label>Move {state.node.name} to</Menu.Label>
              {ancestors.error ? (
                <Text c="dimmed" fz="sm" px="xs" pb="xs">
                  Failed to load the parent folders.
                </Text>
              ) : locations === undefined ? (
                <Center p="xs">
                  <Loader size="sm" />
                </Center>
              ) : (
                locations.map((location, i) => {
                  const Icon = i === 0 ? ICONS.Filesystem : ICONS.Folder;
                  const current = location.inode === state.node.parent;
                  // The destination takes `file:create` covering it.
                  const allowed = files.below("file:create", location.path);
                  return (
                    <Menu.Item
                      key={location.inode}
                      leftSection={<Icon size="1rem" />}
                      // Indent to draw the location hierarchy.
                      pl={`${8 + i * 16}px`}
                      disabled={current || movePending || !allowed}
                      rightSection={
                        current ? (
                          <Text size="xs" c="dimmed" ml="xs">
                            current
                          </Text>
                        ) : (
                          !allowed && (
                            <Text size="xs" c="dimmed" ml="xs">
                              no file:create
                            </Text>
                          )
                        )
                      }
                      onClick={() => moveTo(location.inode)}
                    >
                      {location.name}
                    </Menu.Item>
                  );
                })
              )}
            </>
          ) : (
            <>
              <Menu.Label>
                {state.mode === "copy" ? "Copy" : "Rename"} {state.node.name}
              </Menu.Label>
              <Group gap="xs" p="xs" pt="4" wrap="nowrap" align="start">
                <TextInput
                  ref={inputRef}
                  placeholder="Enter name"
                  value={state.input}
                  onChange={(e) =>
                    setState({ ...state, input: e.target.value })
                  }
                  onKeyDown={(e) => e.key === "Enter" && submit()}
                  error={nameError}
                  disabled={pending}
                  autoFocus
                  w="260"
                />
                <ActionIcon
                  variant="filled"
                  color="blue"
                  size="lg"
                  onClick={submit}
                  loading={pending}
                  disabled={!!nameError}
                  aria-label="Save name"
                >
                  <ICONS.Save size="1rem" />
                </ActionIcon>
              </Group>
            </>
          )}
        </Menu.Dropdown>
      </Menu>

      <ConfirmDelete
        entityType={deleteTarget?.kind}
        name={deleteTarget?.name ?? ""}
        note="The item moves to the Archive, where it can be restored or permanently deleted."
        onConfirm={async () =>
          deleteTarget && (await deleteNode({ id: deleteTarget.id }))
        }
        loading={deletePending}
        opened={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
      />
    </>
  );
}
