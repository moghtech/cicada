import { Button, Group, type GroupProps } from "@mantine/core";
import { type ReactNode, useState } from "react";

/**
 * A row of items showing the first `max`, with a button for the
 * rest. A long list (a grant over many environments, a policy for
 * every user) stays one glance, and the rest is a click away. The
 * items carry their own keys.
 */
export default function CappedGroup({
  items,
  max = 8,
  ...props
}: {
  items: ReactNode[];
  /** How many show before the button. */
  max?: number;
} & GroupProps) {
  const [expanded, setExpanded] = useState(false);
  const hidden = items.length - max;
  return (
    <Group gap="xs" {...props}>
      {expanded || hidden <= 0 ? items : items.slice(0, max)}
      {hidden > 0 && (
        <Button
          variant="subtle"
          size="compact-xs"
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? "Show less" : `Show ${hidden} more`}
        </Button>
      )}
    </Group>
  );
}
