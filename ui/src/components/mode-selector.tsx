import {
  Badge,
  Center,
  HoverCard,
  Select,
  type SelectProps,
  Text,
} from "@mantine/core";
import { type ReactNode } from "react";

export interface ModeSelectorProps<M extends string> extends Omit<
  SelectProps,
  "data" | "onChange"
> {
  /** Hide the `inheritMode` option (a filesystem, which has nothing
   * to inherit from). */
  excludeInherit?: boolean;
  /** The mode an `inheritMode` choice resolves to, shown with it. */
  inherit?: M;
  onChange?: (mode: M) => void;
}

/**
 * A select of a mode which a file may inherit from its filesystem
 * (checkpointing, interpolation): `modes` labelled by `labels` (the
 * mode itself by default), the `inheritMode` option naming what it
 * inherits (`inheritLabels`, else the label), and `icon` with its
 * `title` on hover.
 */
export function ModeSelector<M extends string>({
  modes,
  inheritMode,
  labels,
  inheritLabels,
  icon,
  title,
  excludeInherit,
  inherit,
  onChange,
  ...props
}: ModeSelectorProps<M> & {
  modes: M[];
  inheritMode: M;
  labels?: Partial<Record<M, string>>;
  inheritLabels?: Partial<Record<M, string>>;
  icon: ReactNode;
  title: string;
}) {
  const label = (mode: M) => labels?.[mode] ?? mode;
  const data = modes
    .filter((mode) => !excludeInherit || mode !== inheritMode)
    .map((mode) => ({
      value: mode,
      label:
        mode === inheritMode && inherit
          ? `${label(inheritMode)}: ${inheritLabels?.[inherit] ?? label(inherit)}`
          : label(mode),
    }));
  return (
    <Select
      leftSection={
        <HoverCard position="bottom-start" offset={12}>
          <HoverCard.Target>
            <Badge px="0.15rem" py="0.1rem">
              <Center>{icon}</Center>
            </Badge>
          </HoverCard.Target>
          <HoverCard.Dropdown>
            <Text>{title}</Text>
          </HoverCard.Dropdown>
        </HoverCard>
      }
      data={data}
      onChange={(value) => value && onChange?.(value as M)}
      {...props}
    />
  );
}
