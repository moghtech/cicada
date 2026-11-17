import { useNodeAncestors, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Button,
  Group,
  NumberInput,
  type NumberInputProps,
  Stack,
  Text,
} from "@mantine/core";
import { useEffect, useState } from "react";

/*
 * Checkpoint retention: how many unnamed checkpoints a secret or a
 * file keeps (a named checkpoint is never pruned and not counted).
 * Each layer may set its own count, 0 keeping every checkpoint, or
 * leave it empty to inherit: a secret from its environment, a file
 * from the nearest folder above setting one, then the filesystem;
 * the last layer is Cicada's `default_checkpoint_retention`, which
 * GetCoreInfo gives.
 */

/** Core's `MAX_CHECKPOINT_RETENTION`: the largest count a layer may
 * set (Core refuses more, 400). */
export const MAX_CHECKPOINT_RETENTION = 100_000;

/** The value of an empty retention field: the setting is inherited.
 * A Config's confirm dialog shows it as it is. */
export const INHERIT = "Inherit";

/** A retention setting as a field holds it: a count, or [INHERIT]. */
export type RetentionValue = number | typeof INHERIT;

/** A record's stored retention as a field's value (none: inherited). */
export const retentionValue = (
  stored: number | null | undefined,
): RetentionValue => stored ?? INHERIT;

/** The fields of an update request that change a retention. */
export interface RetentionUpdate {
  checkpoint_retention?: number;
  clear_checkpoint_retention?: boolean;
}

/**
 * The update fields of a retention edit (`undefined`: not edited). A
 * count sets the layer's own; an emptied field goes back to
 * inheriting, which Core takes as `clear_checkpoint_retention`, never
 * together with a count (400).
 */
export function retentionUpdate(
  value: RetentionValue | undefined,
): RetentionUpdate {
  if (value === undefined) return {};
  return value === INHERIT
    ? { clear_checkpoint_retention: true }
    : { checkpoint_retention: value };
}

/** A count for display: 0 keeps every checkpoint. */
export const fmtRetention = (count: number) =>
  count === 0 ? "0 (keep all)" : String(count);

/**
 * Why a client holding the update capability of a retention's layer,
 * but not `checkpoint:delete` there, may only set 0 (keep all): any
 * other count, and inheriting (a lower value may come from above),
 * lets the next write remove checkpoints, which Core takes
 * `checkpoint:delete` for, where the native delete of the layer's
 * checkpoints is checked (decision C-B-4). The same value again is no
 * change. One sentence, shown beside the setting.
 */
export const KEEP_ALL_ONLY =
  "Only 0 (keep all) can be set here: another count, or inheriting, takes checkpoint:delete.";

/** The setting as text: a count, or what an inherited one takes. */
function RetentionText({
  value,
  inherit,
}: {
  value: RetentionValue;
  inherit: string;
}) {
  return value === INHERIT ? (
    <Text c="dimmed">{inherit}</Text>
  ) : (
    <Text>{fmtRetention(value)}</Text>
  );
}

/**
 * The setting of a client that may only set 0 ([KEEP_ALL_ONLY]): the
 * current value as text, a "Keep all" button setting 0 where it is not
 * 0 already, and the sentence saying why nothing else is offered. No
 * count to type, and no clear: Core would refuse them (403).
 */
function KeepAllOnly({
  value,
  inherit,
  onKeepAll,
  disabled,
  loading,
}: {
  value: RetentionValue;
  inherit: string;
  onKeepAll: () => void;
  disabled?: boolean;
  loading?: boolean;
}) {
  return (
    <Stack gap={4}>
      <Group gap="sm">
        <RetentionText value={value} inherit={inherit} />
        {value !== 0 && (
          <Button
            size="xs"
            variant="light"
            disabled={disabled}
            loading={loading}
            onClick={onKeepAll}
          >
            Keep all
          </Button>
        )}
      </Group>
      <Text size="xs" c="dimmed">
        {KEEP_ALL_ONLY}
      </Text>
    </Stack>
  );
}

/** What an empty field takes where no layer above sets a count,
 * while Cicada's default is unknown (GetCoreInfo loading, or a Core
 * that does not give it). */
export const INHERIT_DEFAULT = "Inherit: Cicada's default";

/** What an empty field takes where no layer above sets a count:
 * Cicada's `default_checkpoint_retention`, by its count where known. */
export function defaultRetentionInherit(count: number | undefined): string {
  if (count === undefined) return INHERIT_DEFAULT;
  return count === 0
    ? "Inherit: keeps every checkpoint (Cicada's default)"
    : `Inherit: ${count} (Cicada's default)`;
}

/** Cicada's `default_checkpoint_retention` (GetCoreInfo, which the
 * app reads anyway), undefined while unknown. */
export function useDefaultRetention(): number | undefined {
  return useRead("GetCoreInfo", {}).data?.default_checkpoint_retention;
}

/** [defaultRetentionInherit] with Cicada's default as Core gives it:
 * the placeholder of a layer nothing above sets (an environment, a
 * filesystem). */
export function useDefaultRetentionInherit(): string {
  return defaultRetentionInherit(useDefaultRetention());
}

const inheritFrom = (count: number, layer: string) =>
  `Inherit: ${fmtRetention(count)} from ${layer}`;

/** What a secret's empty field inherits, as its placeholder: its
 * environment's count, else Cicada's default (`defaultCount`, by
 * [defaultRetentionInherit]). `environment` is undefined while
 * unknown. */
export function secretRetentionInherit(
  environment: { checkpoint_retention?: number | null } | undefined,
  defaultCount: number | undefined,
): string {
  if (!environment) {
    return "Inherit: the environment's, else Cicada's default";
  }
  return environment.checkpoint_retention != null
    ? inheritFrom(environment.checkpoint_retention, "the environment")
    : defaultRetentionInherit(defaultCount);
}

/** What a file's or folder's empty field inherits, as its
 * placeholder: the count of the nearest folder above setting one,
 * else the filesystem's, else Cicada's default (`defaultCount`, by
 * [defaultRetentionInherit]). `ancestors` (the folders containing
 * the node, the root's child first) and `filesystem` are undefined
 * while unknown. */
export function nodeRetentionInherit(
  ancestors:
    { name: string; checkpoint_retention?: number | null }[] | undefined,
  filesystem: { checkpoint_retention?: number | null } | undefined,
  defaultCount: number | undefined,
): string {
  if (!ancestors || !filesystem) {
    return "Inherit: a folder above, the filesystem or Cicada's default";
  }
  for (const folder of [...ancestors].reverse()) {
    if (folder.checkpoint_retention != null) {
      return inheritFrom(
        folder.checkpoint_retention,
        `the folder ${folder.name}`,
      );
    }
  }
  return filesystem.checkpoint_retention != null
    ? inheritFrom(filesystem.checkpoint_retention, "the filesystem")
    : defaultRetentionInherit(defaultCount);
}

/** [nodeRetentionInherit] for `node`, from the ancestor folders the
 * page reads for its path and breadcrumbs anyway (the same query): no
 * read of its own. */
export function useNodeRetentionInherit(
  node: { filesystem: string; inode: number; parent: number } | undefined,
  filesystem: { checkpoint_retention?: number | null } | undefined,
): string {
  const { data } = useNodeAncestors(node);
  const defaultCount = useDefaultRetention();
  // A node in the root has no folder above it.
  const ancestors = node && Number(node.parent) <= 1 ? [] : data;
  return nodeRetentionInherit(ancestors, filesystem, defaultCount);
}

/**
 * What a retention input's change commits: a whole count in 0 ..=
 * [MAX_CHECKPOINT_RETENTION], [INHERIT] for an emptied field, else
 * `undefined` (partial input stays in the input). NumberInput passes
 * a string for an emptied field and for text it keeps as typed.
 */
export function committedRetention(
  input: number | string,
): RetentionValue | undefined {
  if (typeof input === "string" && input.trim() === "") return INHERIT;
  const count = Number(input);
  return Number.isSafeInteger(count) &&
    count >= 0 &&
    count <= MAX_CHECKPOINT_RETENTION
    ? count
    : undefined;
}

export interface CheckpointRetentionInputProps extends Omit<
  NumberInputProps,
  | "value"
  | "onChange"
  | "min"
  | "max"
  | "allowDecimal"
  | "allowNegative"
  | "placeholder"
> {
  value: RetentionValue;
  /** Called with a committed value ([committedRetention]) differing
   * from `value`. */
  onChange: (value: RetentionValue) => void;
  /** What an empty field inherits: its placeholder. */
  inherit: string;
  /** The client holds the update capability here but not
   * `checkpoint:delete`: it may only set 0 ([KEEP_ALL_ONLY]). */
  keepAllOnly?: boolean;
}

/**
 * A checkpoint retention input: a whole count up to
 * [MAX_CHECKPOINT_RETENTION], empty to inherit (the placeholder says
 * what). Its accessible name is "Checkpoint Retention" unless given.
 * With `keepAllOnly`, the value and a "Keep all" button instead.
 */
export function CheckpointRetentionInput({
  value,
  onChange,
  inherit,
  onBlur,
  keepAllOnly,
  ...props
}: CheckpointRetentionInputProps) {
  // The text while it is no value to commit.
  const [draft, setDraft] = useState<string>();
  if (keepAllOnly) {
    return (
      <KeepAllOnly
        value={value}
        inherit={inherit}
        onKeepAll={() => onChange(0)}
        disabled={props.disabled}
      />
    );
  }
  return (
    <NumberInput
      aria-label="Checkpoint Retention"
      {...props}
      value={draft ?? (value === INHERIT ? "" : value)}
      placeholder={inherit}
      onChange={(input) => {
        const committed = committedRetention(input);
        setDraft(committed === undefined ? String(input) : undefined);
        if (committed !== undefined && committed !== value) {
          onChange(committed);
        }
      }}
      onBlur={(e) => {
        setDraft(undefined);
        onBlur?.(e);
      }}
      min={0}
      max={MAX_CHECKPOINT_RETENTION}
      allowDecimal={false}
      allowNegative={false}
      clampBehavior="strict"
    />
  );
}

/**
 * A record's checkpoint retention with its own Save, for those who
 * may change it; the setting as text otherwise.
 *
 * The draft ends when the record's count changes (a save here, or
 * anyone else's), so the input follows the record again; a failed
 * save keeps it to retry.
 */
export function CheckpointRetentionSetting({
  stored,
  inherit,
  editable,
  keepAllOnly,
  onSave,
  saving,
}: {
  /** The record's own count, none while it inherits. */
  stored: number | null | undefined;
  /** What an empty field inherits ([secretRetentionInherit], ...). */
  inherit: string;
  editable: boolean;
  /** Editable, but without `checkpoint:delete` here: only 0 can be
   * set ([KEEP_ALL_ONLY]). */
  keepAllOnly?: boolean;
  /** Rejects when the save fails (the write's notification says why). */
  onSave: (update: RetentionUpdate) => Promise<unknown>;
  saving?: boolean;
}) {
  const [draft, setDraft] = useState<RetentionValue>();
  useEffect(() => setDraft(undefined), [stored]);
  const current = retentionValue(stored);

  if (!editable) {
    return <RetentionText value={current} inherit={inherit} />;
  }
  if (keepAllOnly) {
    return (
      <KeepAllOnly
        value={current}
        inherit={inherit}
        loading={saving}
        onKeepAll={() => {
          if (!saving) onSave({ checkpoint_retention: 0 }).catch(() => {});
        }}
      />
    );
  }

  const changed = draft !== undefined && draft !== current;
  const save = () => {
    if (changed && !saving) onSave(retentionUpdate(draft)).catch(() => {});
  };

  return (
    <Group align="flex-end">
      <CheckpointRetentionInput
        value={draft ?? current}
        onChange={setDraft}
        inherit={inherit}
        description="0 keeps every checkpoint."
        onKeyDown={(e) => e.key === "Enter" && save()}
        w={{ base: "100%", xs: 400 }}
      />
      <Button
        leftSection={<ICONS.Save size="1rem" />}
        disabled={!changed}
        loading={saving}
        onClick={save}
      >
        Save
      </Button>
    </Group>
  );
}
