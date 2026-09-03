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
