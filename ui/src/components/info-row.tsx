import { Group, Text } from "@mantine/core";
import { ReactNode } from "react";

/** One label / value row of a resource page's details. */
export function InfoRow({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <Group gap="md" wrap="nowrap" align="baseline">
      <Text c="dimmed" size="sm" w="10rem" style={{ flexShrink: 0 }}>
        {label}
      </Text>
      {typeof children === "string" ? <Text>{children}</Text> : children}
    </Group>
  );
}
