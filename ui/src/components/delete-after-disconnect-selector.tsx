import { formatDuration } from "@/lib/format";
import { Select, SelectProps } from "@mantine/core";

const MINUTE_SECS = 60;
const HOUR_SECS = 60 * MINUTE_SECS;
const DAY_SECS = 24 * HOUR_SECS;

/** The delete-after-disconnect presets, in seconds: 0 keeps the
 * device, the rest start at ten minutes (Core's minimum: past a
 * healthy device's longest reconnect gap). */
const PRESETS = [
  0,
  10 * MINUTE_SECS,
  15 * MINUTE_SECS,
  30 * MINUTE_SECS,
  HOUR_SECS,
  6 * HOUR_SECS,
  DAY_SECS,
  7 * DAY_SECS,
  30 * DAY_SECS,
];

/** A delete-after-disconnect window for display: `Never` for 0. */
export function fmtDeleteAfterDisconnect(secs: number): string {
  return secs ? formatDuration(secs) : "Never";
}

/** The select options (values are the seconds as strings), shortest
 * first: the presets plus any `extra` window that isn't one (eg. a
 * value set through the api). */
export function deleteAfterDisconnectOptions(...extra: (number | undefined)[]) {
  const windows = new Set(PRESETS);
  for (const secs of extra) {
    if (secs !== undefined) windows.add(secs);
  }
  return [...windows]
    .sort((a, b) => a - b)
    .map((secs) => ({
      value: String(secs),
      label: fmtDeleteAfterDisconnect(secs),
    }));
}

/** A select's restored value (a form's draft): `value` when it is a
 * preset, else `Never`. */
export function deleteAfterDisconnectOption(value: unknown): string {
  return deleteAfterDisconnectOptions().some((option) => option.value === value)
    ? (value as string)
    : "0";
}

export interface DeleteAfterDisconnectSelectorProps extends Omit<
  SelectProps,
  "data" | "value" | "defaultValue" | "onChange"
> {
  /** The window in seconds, 0: the device is kept. */
  value: number;
  /** The saved window, kept among the options while another one is
   * picked, so a non preset window can be picked back. */
  saved?: number;
  onChange: (secs: number) => void;
}

/** Pick how long a device may be gone before Core deletes it: the
 * presets (Never, 10 minutes ... 30 days) plus the current / saved
 * window when it's not one of them. */
export default function DeleteAfterDisconnectSelector({
  value,
  saved,
  onChange,
  ...props
}: DeleteAfterDisconnectSelectorProps) {
  return (
    <Select
      value={String(value)}
      data={deleteAfterDisconnectOptions(value, saved)}
      onChange={(value) => value !== null && onChange(Number(value))}
      allowDeselect={false}
      {...props}
    />
  );
}
