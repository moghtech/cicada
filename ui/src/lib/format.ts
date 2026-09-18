const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"];

/** A byte count as a short human readable size: `0 B`, `512 B`,
 * `1.5 KB`, `12.3 MB`. Whole bytes stay exact; larger units show
 * one decimal. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "";
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const rendered = unit === 0 ? String(value) : value.toFixed(1);
  return `${rendered} ${BYTE_UNITS[unit]}`;
}

const DURATION_UNITS: [number, string][] = [
  [365 * 24 * 60 * 60, "year"],
  [24 * 60 * 60, "day"],
  [60 * 60, "hour"],
  [60, "minute"],
  [1, "second"],
];

/** A second count as a readable, exact duration: `1 hour`,
 * `7 days`, `1 year 35 days` (a year is 365 days). */
export function formatDuration(secs: number): string {
  const parts: string[] = [];
  let rest = Math.floor(secs);
  for (const [unit, name] of DURATION_UNITS) {
    const count = Math.floor(rest / unit);
    if (count) {
      parts.push(`${count} ${name}${count === 1 ? "" : "s"}`);
      rest -= count * unit;
    }
  }
  return parts.join(" ") || "0 seconds";
}
