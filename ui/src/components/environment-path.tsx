import { splitPath } from "@/lib/environment";
import { Text, TextProps } from "@mantine/core";

/** The indentation per level of nesting in tree-like listings. */
const INDENT_REM = 1.25;

/**
 * The left indentation of a path in a tree-like listing: one step
 * per ancestor (a root is not indented), `undefined` for roots.
 */
export function pathIndent(path: string): string | undefined {
  const { depth } = splitPath(path);
  return depth > 1 ? `${(depth - 1) * INDENT_REM}rem` : undefined;
}

export interface EnvironmentPathProps extends TextProps {
  /** The environment's path (`app/prod`). */
  path: string;
  /**
   * Indent by depth, for a path-ordered listing that reads as a
   * tree. Only indents the text: a link with an icon indents its
   * whole row with [pathIndent] instead.
   */
  indent?: boolean;
}

/**
 * An environment's path with the ancestors dimmed and the leaf
 * name in normal weight, so `app/prod` reads as "prod, under app".
 */
export default function EnvironmentPath({
  path,
  indent,
  ...props
}: EnvironmentPathProps) {
  const { ancestors, leaf } = splitPath(path);
  return (
    <Text span pl={indent ? pathIndent(path) : undefined} {...props}>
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
