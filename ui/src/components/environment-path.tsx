import { splitPath } from "@/lib/environment";
import { Text, TextProps } from "@mantine/core";

/** The indentation per level of nesting in tree-like listings. */
const INDENT_REM = 1.25;

/**
 * The left indentation of a row nested `levels` deep in a tree-like
 * listing (see [listedAncestors]), `undefined` at the left edge.
 */
export function indentFor(levels: number): string | undefined {
  return levels > 0 ? `${levels * INDENT_REM}rem` : undefined;
}

export interface EnvironmentPathProps extends TextProps {
  /** The environment's path (`app/prod`). */
  path: string;
}

/**
 * An environment's path with the ancestors dimmed and the leaf
 * name in normal weight, so `app/prod` reads as "prod, under app".
 */
export default function EnvironmentPath({
  path,
  ...props
}: EnvironmentPathProps) {
  const { ancestors, leaf } = splitPath(path);
  return (
    <Text span {...props}>
      {ancestors.map((ancestor, i) => (
        <Text span c="dimmed" key={i}>
          {ancestor}/
        </Text>
      ))}
      <Text span fw={500}>
        {leaf}
      </Text>
    </Text>
  );
}
