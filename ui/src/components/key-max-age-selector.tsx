import { formatDuration } from "@/lib/format";
import { Select, SelectProps } from "@mantine/core";

const DAY_SECS = 24 * 60 * 60;

/** The device key max age presets, in seconds. 0: keys never
 * expire. */
const PRESETS = [
  0,
  DAY_SECS,
  7 * DAY_SECS,
  30 * DAY_SECS,
  90 * DAY_SECS,
  365 * DAY_SECS,
];

/** A device key max age for display: `Never` for 0. */
export function fmtKeyMaxAge(secs: number): string {
  return secs ? formatDuration(secs) : "Never";
}

/** The key max age select options (values are the seconds as
 * strings), shortest first: the presets plus any `extra` age that
 * isn't one (eg. a value set through the api). */
export function keyMaxAgeOptions(...extra: (number | undefined)[]) {
  const ages = new Set(PRESETS);
  for (const age of extra) {
    if (age !== undefined) ages.add(age);
  }
  return [...ages]
    .sort((a, b) => a - b)
    .map((secs) => ({ value: String(secs), label: fmtKeyMaxAge(secs) }));
}

export interface KeyMaxAgeSelectorProps extends Omit<
  SelectProps,
  "data" | "value" | "defaultValue" | "onChange"
> {
  /** The key max age in seconds, 0: never expires. */
  value: number;
  /** The saved age, kept among the options while another one is
   * picked, so a non preset age can be picked back. */
  saved?: number;
  onChange: (secs: number) => void;
}

/** Pick a device key max age: the presets (Never, 1 day ... 1 year)
 * plus the current / saved age when it's not one of them. */
export default function KeyMaxAgeSelector({
  value,
  saved,
  onChange,
  ...props
}: KeyMaxAgeSelectorProps) {
  return (
    <Select
      value={String(value)}
      data={keyMaxAgeOptions(value, saved)}
      onChange={(value) => value !== null && onChange(Number(value))}
      allowDeselect={false}
      {...props}
    />
  );
}
