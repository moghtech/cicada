import ConfirmDelete from "@/components/confirm-delete";
import { cicada_client, useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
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
import {
  Dispatch,
  MouseEvent,
  ReactNode,
  SetStateAction,
  useEffect,
  useRef,
  useState,
} from "react";

/** Recursively copy `source` (including folder contents) under `parent`.
 * File contents are fetched with GetNode, since list rows don't carry data. */
async function copyNodeRecursive(
  source: Types.NodeListItem,
  parent: number,
  name: string,
) {
  const data =
    source.kind === Types.NodeKind.File
      ? ((await cicada_client().read("GetNode", { id: source.id })).data ??
        undefined)
      : undefined;
  const created = await cicada_client().write("CreateNode", {
    filesystem: source.filesystem,
    parent,
    name,
    kind: source.kind,
    perm: source.perm,
    checkpointing: source.checkpointing,
    interpolation: source.interpolation,
    encryption_key: source.encryption_key ?? undefined,
    data,
  });
  if (source.kind === Types.NodeKind.Folder) {
    const children = await cicada_client().read("ListNodes", {
      filesystem: source.filesystem,
      parent: source.inode,
    });
    // Siblings copy concurrently — distinct names, independent creates.
    await Promise.all(
      children.map((child) =>
        copyNodeRecursive(child, created.inode, child.name),
      ),
    );
  }
}

/** Suggest a copy name with ` (copy)` inserted before the file extension
 * (`config.toml` -> `config (copy).toml`), numbered to avoid
 * collisions with `siblings`. */
function copyName(node: Types.NodeListItem, siblings: Types.NodeListItem[]) {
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

/** Walk up to the root to collect the folders containing `node`,
 * ordered root child first, excluding the root itself. */
async function parentChain(
  node: Types.NodeListItem,
): Promise<{ inode: number; name: string }[]> {
  const chain: { inode: number; name: string }[] = [];
  let parent = node.parent;
  while (parent > 1) {
    const ancestor = await cicada_client().read("FindNode", {
      filesystem: node.filesystem,
      inode: parent,
      interpolated: false,
    });
    chain.unshift({ inode: ancestor.inode, name: ancestor.name });
    parent = ancestor.parent;
  }
  return chain;
}

interface NodeContextMenuState {
  node: Types.NodeListItem;
  x: number;
  y: number;
  /** Switches the dropdown between the action list, a name input for
   * copy / rename, and the clickable parent path for move. */
  mode: "menu" | "copy" | "rename" | "move";
  input: string;
  /** The folders containing the node (move mode), loading while unset. */
  chain?: { inode: number; name: string }[];
}

/** Right click context menu for filesystem nodes (copy / rename / delete).
 * Call `open` from an `onContextMenu` handler
 * and render `element` once alongside the rows. */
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

  // Used to suggest a collision free copy name. Served from the query
  // cache, since whatever opened the menu already lists these nodes.
  const siblings =
    useRead(
      "ListNodes",
      {
        filesystem: state?.node.filesystem ?? "",
        parent: state?.node.parent ?? 1,
      },
      { enabled: !!state },
    ).data ?? [];

  const { mutateAsync: renameNode, isPending: renamePending } = useWrite(
    "UpdateNode",
    {
      onSuccess: () => inv(["ListNodes"], ["FindNode"]),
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
        inv(["ListNodes"], ["FindNode"]);
        notifications.show({ message: "Moved node.", color: "green" });
      },
    },
  );
  // Covers the multi request copy submit,
  // which a single mutation's isPending can't.
  const [submitPending, setSubmitPending] = useState(false);
  const pending = submitPending || renamePending;

  // The filesystem name labels the root entry of the move locations.
  const filesystemName = useRead("ListFilesystems", {}).data?.find(
    (fs) => fs.id === state?.node.filesystem,
  )?.name;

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

  // Ref guard: a second Enter / click can land before React re-renders
  // with the disabled/loading flags set.
  const inFlight = useRef(false);

  const submit = async () => {
    if (!state || !state.input) return;
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      await submitInner(state);
    } finally {
      inFlight.current = false;
    }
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
      setSubmitPending(true);
      try {
        await copyNodeRecursive(state.node, state.node.parent, state.input);
        notifications.show({
          message: `Copied ${state.node.kind.toLowerCase()} ${state.node.name} to ${state.input}.`,
          color: "green",
        });
        setState(null);
      } catch (err) {
        console.error("Copy failed:", err);
        notifications.show({
          message: `Failed to copy ${state.node.name}. See console for details.`,
          color: "red",
        });
      }
      setSubmitPending(false);
      inv(["ListNodes"]);
    }
  };

  const moveTo = async (parent: number) => {
    if (!state || parent === state.node.parent) return;
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      await moveNode({
        id: state.node.id,
        filesystem: state.node.filesystem,
        parent,
      });
      setState(null);
    } catch {
      // Notified by useWrite. Keep the menu open to pick another location.
    } finally {
      inFlight.current = false;
    }
  };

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
                onClick={() => {
                  if (!state) return;
                  const { node } = state;
                  setState({ ...state, mode: "move", chain: undefined });
                  parentChain(node)
                    .then((chain) =>
                      // Guard against the menu moving on
                      // while the chain loaded.
                      setState((s) =>
                        s && s.mode === "move" && s.node.id === node.id
                          ? { ...s, chain }
                          : s,
                      ),
                    )
                    .catch(() => {
                      notifications.show({
                        message: "Failed to load the parent folders.",
                        color: "red",
                      });
                      setState((s) =>
                        s && s.mode === "move" && s.node.id === node.id
                          ? null
                          : s,
                      );
                    });
                }}
              >
                Move
              </Menu.Item>
              <Menu.Item
                color="red"
                leftSection={<ICONS.Delete size="1rem" />}
                onClick={() => {
                  if (state) {
                    setDeleteTarget(state.node);
                    setState(null);
                  }
                }}
              >
                Delete
              </Menu.Item>
            </>
          ) : state.mode === "move" ? (
            <>
              <Menu.Label>Move {state.node.name} to</Menu.Label>
              {state.chain === undefined ? (
                <Center p="xs">
                  <Loader size="sm" />
                </Center>
              ) : (
                [
                  { inode: 1, name: filesystemName ?? "/" },
                  ...state.chain,
                ].map((location, i) => {
                  const Icon = i === 0 ? ICONS.Filesystem : ICONS.Folder;
                  const current = location.inode === state.node.parent;
                  return (
                    <Menu.Item
                      key={location.inode}
                      leftSection={<Icon size="1rem" />}
                      // Indent to draw the location hierarchy.
                      pl={`${8 + i * 16}px`}
                      disabled={current || movePending}
                      rightSection={
                        current && (
                          <Text size="xs" c="dimmed" ml="xs">
                            current
                          </Text>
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
              <Group gap="xs" p="xs" pt="4" wrap="nowrap">
                <TextInput
                  ref={inputRef}
                  placeholder="Enter name"
                  value={state.input}
                  onChange={(e) => setState({ ...state, input: e.target.value })}
                  onKeyDown={(e) => e.key === "Enter" && submit()}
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
