import ResourceSelector from "@/components/resource-selector";
import { nodePath } from "@/lib/access";
import {
  pathEntry,
  pathEntryHint,
  pathEntryOf,
  type PolicySubset,
} from "@/lib/capabilities";
import { requestErrorMessage, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { entryPathError } from "@/lib/names";
import {
  ActionIcon,
  Anchor,
  Box,
  Breadcrumbs,
  Button,
  Group,
  Loader,
  SegmentedControl,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { ChevronRight } from "lucide-react";
import { useState } from "react";

/** The two forms of a path entry, as the picker offers them. */
const COVERS = [
  { value: "below", label: "Everything below the folder" },
  { value: "node", label: "The file or folder itself" },
];

/** What each form covers, under the choice. */
const COVERS_HINTS = {
  below:
    "Everything below the folder at the path, current and future, but not the folder itself.",
  node: "The file or folder at the path alone: a folder's modes and settings, not its contents nor its name. Renaming, moving, archiving, restoring or copying a folder takes an entry on everything below it too.",
};

/**
 * A typed path as Core compares it: surrounding whitespace and `/`
 * dropped, the components kept as written (Core refuses a padded
 * one rather than trim it, [entryPathError]).
 */
export const normalizeEntryPath = (path: string) =>
  path.trim().replace(/^\/+|\/+$/g, "");

/**
 * The path entries of a policy's filesystems scope: the folders and
 * files inside the filesystems the file capabilities apply to. Each
 * shows as `<filesystem>/<path>` (the node itself) or
 * `<filesystem>/<path>/*` (everything below the folder) with a hint,
 * removable, and a form adds one: a filesystem, a path picked from
 * its tree or typed, and which of the two forms. `value` is the whole
 * scope list: the entries join the filesystem ids in it. Under the
 * subset rule (`subset`), an entry the client may not grant on is
 * refused before it is sent.
 */
export default function PathEntriesPicker({
  value,
  onChange,
  names,
  disabled,
  subset,
  withinPortal,
}: {
  value: string[];
  onChange: (scope: string[]) => void;
  /** The saved entries' names ([policyScopeNames]): a path entry's
   * reads `<filesystem name>/<path>`. */
  names?: Record<string, string>;
  disabled?: boolean;
  /** Core's subset rule over the policy draft ([policySubset]). */
  subset?: PolicySubset;
  /** The selectors' dropdown portal (off inside a popover). */
  withinPortal?: boolean;
}) {
  const entries = value.filter((entry) => pathEntry(entry) !== undefined);
  const [adding, setAdding] = useState(false);
  return (
    <Stack gap="xs">
      {entries.length > 0 && (
        <Stack gap={4} role="list" aria-label="Folders and files">
          {entries.map((entry) => (
            <PathEntryRow
              key={entry}
              entry={entry}
              name={names?.[entry]}
              onRemove={
                disabled
                  ? undefined
                  : () => onChange(value.filter((kept) => kept !== entry))
              }
            />
          ))}
        </Stack>
      )}
      {!disabled &&
        (adding ? (
          <AddPathEntry
            existing={value}
            onAdd={(entry) => onChange([...value, entry])}
            onClose={() => setAdding(false)}
            subset={subset}
            withinPortal={withinPortal}
          />
        ) : (
          <Button
            type="button"
            variant="light"
            size="xs"
            w="fit-content"
            leftSection={<ICONS.Add size="1rem" />}
            onClick={() => setAdding(true)}
          >
            Add a folder or file
          </Button>
        ))}
    </Stack>
  );
}

/**
 * One path entry: its name, what it covers, and its remove button.
 * A saved entry comes named by the record; a draft's names its
 * filesystem through a read, falling back to the id.
 */
function PathEntryRow({
  entry,
  name,
  onRemove,
}: {
  entry: string;
  name?: string;
  onRemove?: () => void;
}) {
  const parsed = pathEntry(entry)!;
  const filesystem = useRead(
    "GetFilesystem",
    { id: parsed.filesystem },
    { enabled: !name },
  ).data;
  const filesystemName =
    (name && pathEntry(name)?.filesystem) ??
    filesystem?.name ??
    parsed.filesystem;
  const label = name ?? pathEntryOf({ ...parsed, filesystem: filesystemName });
  return (
    <Group gap="xs" wrap="nowrap" role="listitem">
      <Tooltip
        label={pathEntryHint(parsed, filesystemName)}
        multiline
        maw={300}
      >
        <Group gap={6} wrap="nowrap">
          <ICONS.Filesystem size="1rem" />
          <Text fz="sm">{label}</Text>
          <Text fz="xs" c="dimmed">
            {parsed.descendants ? "everything below" : "this node"}
          </Text>
        </Group>
      </Tooltip>
      {onRemove && (
        <ActionIcon
          variant="subtle"
          color="gray"
          size="sm"
          aria-label={`Remove ${label}`}
          onClick={onRemove}
        >
          <ICONS.Clear size="0.9rem" />
        </ActionIcon>
      )}
    </Group>
  );
}

/**
 * The form adding a path entry: the filesystem, the path (picked
 * from the filesystem's tree, or typed) and whether the entry covers
 * everything below the folder or the node itself. The path is
 * validated as Core validates it ([entryPathError]) before the entry
 * is added, and refused where the subset rule refuses it. Adding
 * keeps the form open for the next one.
 */
function AddPathEntry({
  existing,
  onAdd,
  onClose,
  subset,
  withinPortal,
}: {
  existing: string[];
  onAdd: (entry: string) => void;
  onClose: () => void;
  subset?: PolicySubset;
  withinPortal?: boolean;
}) {
  const [filesystem, setFilesystem] = useState<string>();
  const [path, setPath] = useState("");
  const [descendants, setDescendants] = useState(true);
  const normalized = normalizeEntryPath(path);
  const pathError = entryPathError(normalized);
  const entry =
    filesystem && !pathError
      ? pathEntryOf({ filesystem, path: normalized, descendants })
      : undefined;
  const listed = !!entry && existing.includes(entry);
  const refused = !!entry && !!subset && !subset.mayPick("filesystems", entry);
  const addable = !!entry && !listed && !refused;
  const add = () => {
    if (!addable) return;
    onAdd(entry);
    setPath("");
  };
  return (
    <Stack
      gap="xs"
      p="sm"
      role="group"
      aria-label="Add a folder or file"
      style={{
        border: "1px solid var(--mantine-color-default-border)",
        borderRadius: "var(--mantine-radius-sm)",
      }}
    >
      <ResourceSelector
        type="Filesystem"
        label="Filesystem"
        selected={filesystem}
        onSelect={setFilesystem}
        withinPortal={withinPortal}
        targetProps={{ w: { base: "100%", sm: "400" } }}
      />
      <TextInput
        label="Path"
        description="A path inside the filesystem, like certs or certs/ca.pem. It need not exist yet: pick one below, or type it."
        placeholder="certs/ca.pem"
        value={path}
        onChange={(e) => setPath(e.currentTarget.value)}
        error={path ? pathError : undefined}
        onKeyDown={(e) => {
          // Enter adds the entry, never submits the form around.
          if (e.key === "Enter") {
            e.preventDefault();
            add();
          }
        }}
        w={{ base: "100%", sm: "400" }}
      />
      {filesystem && (
        <NodeTreeBrowser
          filesystem={filesystem}
          onPick={(picked, node) => {
            setPath(picked);
            // Nothing lies below a file.
            if (node.kind === Types.NodeKind.File) setDescendants(false);
          }}
        />
      )}
      <SegmentedControl
        aria-label="Covers"
        value={descendants ? "below" : "node"}
        onChange={(covers) => setDescendants(covers === "below")}
        data={COVERS}
        size="xs"
        w="fit-content"
      />
      <Text c="dimmed" fz="xs">
        {COVERS_HINTS[descendants ? "below" : "node"]}
      </Text>
      {refused && (
        <Text c="red" fz="sm">
          You can grant only what you hold: you lack what the policy grants on
          this filesystem, on this path, or on a folder above it.
        </Text>
      )}
      {listed && (
        <Text c="dimmed" fz="sm">
          Already listed.
        </Text>
      )}
      <Group gap="xs">
        <Button type="button" size="xs" onClick={add} disabled={!addable}>
          Add
        </Button>
        <Button type="button" size="xs" variant="subtle" onClick={onClose}>
          Close
        </Button>
      </Group>
    </Stack>
  );
}

/**
 * The filesystem's tree, browsed folder by folder (`ListNodes`, what
 * the client may list of it): the folders down from the root as
 * breadcrumbs, and the browsed folder's children, each picked by its
 * name (a folder opened by the chevron beside it), handing its path
 * (`certs/ca.pem`) and the node itself to `onPick`. The node `picked`
 * (by id) shows as such. A folder Core lists nothing of says so.
 */
export function NodeTreeBrowser({
  filesystem,
  onPick,
  picked,
}: {
  filesystem: string;
  onPick: (path: string, node: Types.NodeListItem) => void;
  picked?: string;
}) {
  // The folders opened down from the root, each by inode and name.
  const [chain, setChain] = useState<{ inode: number; name: string }[]>([]);
  // Another filesystem starts at its root (derived during render).
  const [browsed, setBrowsed] = useState(filesystem);
  if (browsed !== filesystem) {
    setBrowsed(filesystem);
    setChain([]);
  }
  const folder = chain.length ? chain[chain.length - 1].inode : 1;
  const folderPath = chain.map((opened) => opened.name).join("/");
  const name = useRead("GetFilesystem", { id: filesystem }).data?.name;
  const {
    data: children,
    error,
    isPending,
  } = useRead("ListNodes", { filesystem, parent: folder, limit: 0 });
  return (
    <Stack gap={4}>
      <Breadcrumbs separator="/" fz="sm">
        <Anchor
          component="button"
          type="button"
          fz="sm"
          onClick={() => setChain([])}
        >
          {name ?? "Filesystem"}
        </Anchor>
        {chain.map((opened, i) => (
          <Anchor
            key={opened.inode}
            component="button"
            type="button"
            fz="sm"
            onClick={() => setChain(chain.slice(0, i + 1))}
          >
            {opened.name}
          </Anchor>
        ))}
      </Breadcrumbs>
      {error ? (
        <Text c="dimmed" fz="sm">
          {requestErrorMessage(error, "Cannot list this folder.")}
        </Text>
      ) : isPending ? (
        <Loader size="xs" />
      ) : !children?.length ? (
        <Text c="dimmed" fz="sm">
          Nothing to pick here.
        </Text>
      ) : (
        <Box mah={200} style={{ overflowY: "auto" }}>
          <Stack gap={2}>
            {children.map((node) => {
              const Icon = ICONS[node.kind];
              return (
                <Group key={node.id} gap={4} wrap="nowrap">
                  <Button
                    type="button"
                    variant={node.id === picked ? "light" : "subtle"}
                    size="compact-xs"
                    leftSection={<Icon size="0.9rem" />}
                    aria-label={`Pick ${node.name}`}
                    aria-pressed={
                      picked === undefined ? undefined : node.id === picked
                    }
                    onClick={() =>
                      onPick(nodePath(folderPath, node.name), node)
                    }
                  >
                    {node.name}
                  </Button>
                  {node.kind === Types.NodeKind.Folder && (
                    <ActionIcon
                      variant="subtle"
                      size="sm"
                      aria-label={`Open ${node.name}`}
                      onClick={() =>
                        setChain([
                          ...chain,
                          { inode: node.inode, name: node.name },
                        ])
                      }
                    >
                      <ChevronRight size="0.9rem" />
                    </ActionIcon>
                  )}
                </Group>
              );
            })}
          </Stack>
        </Box>
      )}
    </Stack>
  );
}
