import { useElementSize } from "@mantine/hooks";
import {
  Box,
  Group,
  Paper,
  ScrollArea,
  SegmentedControl,
  Stack,
  Table,
  Text,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";

/** The stacked series of a day, bottom to top. Reads and writes
 * are identity hues (validated as a categorical pair in both
 * themes); errors wear the Critical status color, as everywhere
 * else in the UI. */
export const ACTIVITY_SERIES: {
  key: "reads" | "writes" | "errors";
  label: string;
  color: string;
}[] = [
  { key: "reads", label: "Reads", color: "#3B82F6" },
  { key: "writes", label: "Writes", color: "#0D9488" },
  { key: "errors", label: "Errors", color: "#EF0044" },
];

const MARGIN = { top: 12, right: 8, bottom: 26, left: 44 };
const MAX_BAR = 24;
const GAP = 2;
const HEIGHT = 220;

/** `YYYY-MM-DD` as a local calendar date (never through
 * `Date.parse`, which would read it as UTC midnight and shift the
 * label a day west of Greenwich). */
function parseDay(date: string): Date {
  const [y, m, d] = date.split("-").map(Number);
  return new Date(y, m - 1, d);
}

const DAY_FORMAT = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
});
const FULL_DAY_FORMAT = new Intl.DateTimeFormat(undefined, {
  weekday: "short",
  month: "short",
  day: "numeric",
  year: "numeric",
});

/** Clean axis ticks: 0, and up to four steps of 1 / 2 / 5 × 10^n
 * that cover the maximum. */
function ticks(max: number): number[] {
  if (max <= 0) return [0];
  const raw = max / 4;
  // Counts are integers: never step below 1, or a 1-2 request day
  // gets a 0.5 step whose last tick sits under the maximum.
  const power = Math.max(1, Math.pow(10, Math.floor(Math.log10(raw))));
  const step =
    [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw) ?? power;
  const out = [];
  for (let v = 0; v <= max + step - 1; v += step) out.push(v);
  return out;
}

/** A rect with only its top corners rounded: stacked segments are
 * square where they meet, the bar's data end is rounded. */
function topRounded(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, h, w / 2);
  return [
    `M${x},${y + h}`,
    `V${y + r}`,
    `Q${x},${y} ${x + r},${y}`,
    `H${x + w - r}`,
    `Q${x + w},${y} ${x + w},${y + r}`,
    `V${y + h}`,
    "Z",
  ].join(" ");
}

export interface ActivityChartProps {
  buckets: Types.ActivityBucket[];
}

/** One stacked column per day: successful reads, successful
 * writes, and failed requests. Hover a day for its figures; the
 * table view carries the same numbers for reading them off. */
export default function ActivityChart({ buckets }: ActivityChartProps) {
  const [view, setView] = useState<"chart" | "table">("chart");
  return (
    <Stack gap="xs">
      <Group justify="space-between" align="center">
        <Group gap="md">
          {ACTIVITY_SERIES.map((series) => (
            <Group key={series.key} gap={6}>
              <Box
                w={10}
                h={10}
                bdrs={2}
                style={{ backgroundColor: series.color }}
              />
              <Text fz="sm" c="dimmed">
                {series.label}
              </Text>
            </Group>
          ))}
        </Group>
        <SegmentedControl
          size="xs"
          value={view}
          onChange={(v) => setView(v as "chart" | "table")}
          data={[
            { label: "Chart", value: "chart" },
            { label: "Table", value: "table" },
          ]}
        />
      </Group>
      {view === "chart" ? (
        <Columns buckets={buckets} />
      ) : (
        <BucketTable buckets={buckets} />
      )}
    </Stack>
  );
}

function Columns({ buckets }: ActivityChartProps) {
  const { ref, width } = useElementSize();
  const [hover, setHover] = useState<number | undefined>();

  const layout = useMemo(() => {
    const plotW = Math.max(0, width - MARGIN.left - MARGIN.right);
    const plotH = HEIGHT - MARGIN.top - MARGIN.bottom;
    const max = Math.max(
      0,
      ...buckets.map((b) => b.reads + b.writes + b.errors),
    );
    const yTicks = ticks(max);
    const top = yTicks[yTicks.length - 1] || 1;
    const slot = buckets.length ? plotW / buckets.length : 0;
    const bar = Math.min(MAX_BAR, slot * 0.7);
    const y = (v: number) => MARGIN.top + plotH - (v / top) * plotH;
    // Label every n-th day so labels never collide (~56px each).
    const every = Math.max(1, Math.ceil(56 / (slot || 1)));
    return { plotW, plotH, yTicks, top, slot, bar, y, every };
  }, [width, buckets]);

  const { plotW, plotH, yTicks, slot, bar, y, every } = layout;
  const hovered = hover === undefined ? undefined : buckets[hover];
  const gridColor = "var(--mantine-color-default-border)";
  const textColor = "var(--mantine-color-dimmed)";

  return (
    <Box ref={ref} pos="relative" w="100%">
      <svg
        width="100%"
        height={HEIGHT}
        role="img"
        aria-label="Requests per day"
        onMouseLeave={() => setHover(undefined)}
      >
        {/* Gridlines + y ticks */}
        {yTicks.map((tick) => (
          <g key={tick}>
            <line
              x1={MARGIN.left}
              x2={MARGIN.left + plotW}
              y1={y(tick)}
              y2={y(tick)}
              stroke={gridColor}
              strokeWidth={1}
            />
            <text
              x={MARGIN.left - 8}
              y={y(tick)}
              dy="0.35em"
              textAnchor="end"
              fontSize={11}
              fill={textColor}
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {tick.toLocaleString()}
            </text>
          </g>
        ))}
        {/* Columns */}
        {buckets.map((bucket, i) => {
          const cx = MARGIN.left + slot * i + slot / 2;
          const x = cx - bar / 2;
          let base = 0;
          const segments = ACTIVITY_SERIES.map((series) => {
            const value = bucket[series.key];
            const y0 = y(base);
            const y1 = y(base + value);
            base += value;
            return { series, value, y0, y1 };
          }).filter((s) => s.value > 0);
          const last = segments.length - 1;
          const labelled = i % every === 0;
          return (
            <g key={bucket.date}>
              {hover === i && (
                <rect
                  x={MARGIN.left + slot * i}
                  y={MARGIN.top}
                  width={slot}
                  height={plotH}
                  fill="var(--mantine-color-default-hover)"
                />
              )}
              {segments.map((segment, j) => {
                // A 2px surface gap between stacked segments,
                // taken from the lower segment's top.
                const gap = j < last ? GAP : 0;
                const h = Math.max(0, segment.y0 - segment.y1 - gap);
                const top = segment.y0 - h;
                return j === last ? (
                  <path
                    key={segment.series.key}
                    d={topRounded(x, top, bar, h)}
                    fill={segment.series.color}
                  />
                ) : (
                  <rect
                    key={segment.series.key}
                    x={x}
                    y={top}
                    width={bar}
                    height={h}
                    fill={segment.series.color}
                  />
                );
              })}
              {labelled && (
                <text
                  x={cx}
                  y={HEIGHT - 8}
                  textAnchor="middle"
                  fontSize={11}
                  fill={textColor}
                >
                  {DAY_FORMAT.format(parseDay(bucket.date))}
                </text>
              )}
              {/* Hit target: the whole slot, full height */}
              <rect
                x={MARGIN.left + slot * i}
                y={MARGIN.top}
                width={slot}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHover(i)}
              />
            </g>
          );
        })}
      </svg>
      {hovered && hover !== undefined && (
        <Paper
          shadow="md"
          withBorder
          p="xs"
          pos="absolute"
          top={MARGIN.top}
          style={{
            pointerEvents: "none",
            // Flip to the left of the column past the middle so the
            // tooltip never leaves the chart.
            ...(hover < buckets.length / 2
              ? { left: MARGIN.left + slot * (hover + 1) + 4 }
              : { right: MARGIN.right + slot * (buckets.length - hover) + 4 }),
          }}
        >
          <Text fz="sm" fw={600} mb={4}>
            {FULL_DAY_FORMAT.format(parseDay(hovered.date))}
          </Text>
          {ACTIVITY_SERIES.map((series) => (
            <Group key={series.key} gap={6} justify="space-between">
              <Group gap={6}>
                <Box
                  w={8}
                  h={8}
                  bdrs={2}
                  style={{ backgroundColor: series.color }}
                />
                <Text fz="sm" c="dimmed">
                  {series.label}
                </Text>
              </Group>
              <Text fz="sm" style={{ fontVariantNumeric: "tabular-nums" }}>
                {hovered[series.key].toLocaleString()}
              </Text>
            </Group>
          ))}
        </Paper>
      )}
    </Box>
  );
}

function BucketTable({ buckets }: ActivityChartProps) {
  return (
    <ScrollArea.Autosize mah={HEIGHT + 24}>
      <Table fz="sm" striped highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Day</Table.Th>
            {ACTIVITY_SERIES.map((series) => (
              <Table.Th key={series.key} ta="right">
                {series.label}
              </Table.Th>
            ))}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {[...buckets].reverse().map((bucket) => (
            <Table.Tr key={bucket.date}>
              <Table.Td>
                {FULL_DAY_FORMAT.format(parseDay(bucket.date))}
              </Table.Td>
              {ACTIVITY_SERIES.map((series) => (
                <Table.Td
                  key={series.key}
                  ta="right"
                  style={{ fontVariantNumeric: "tabular-nums" }}
                >
                  {bucket[series.key].toLocaleString()}
                </Table.Td>
              ))}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </ScrollArea.Autosize>
  );
}
