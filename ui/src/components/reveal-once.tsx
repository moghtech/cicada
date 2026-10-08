import { Button, Group, Stack, Text, TextInput } from "@mantine/core";
import { CircleCheckBig } from "lucide-react";
import { CopyButton } from "mogh_ui";
import type { ReactNode } from "react";

/** A value a create form shows once. */
export type RevealedValue = {
  /** Its row label (also the input's accessible name, and what the
   * copy notification names). */
  label: string;
  value: string;
  /** Key material reads monospace. */
  monospace?: boolean;
};

/**
 * A create form's last step: what Core shows only once (a new
 * secret, private key or key material), each value read only with a
 * copy button, then `Done`. Read only rather than disabled: the value
 * stays selectable for a manual copy, and isn't greyed out.
 */
export default function RevealOnce({
  message,
  values,
  children,
  onDone,
}: {
  /** Why to save it now: it can't be retrieved again. */
  message: ReactNode;
  values: RevealedValue[];
  /** Below the values: how to use them. */
  children?: ReactNode;
  onDone: () => void;
}) {
  return (
    <Stack>
      <Text>{message}</Text>
      {values.map(({ label, value, monospace }) => (
        <Group key={label} gap="sm" wrap="nowrap">
          <Text w={130} style={{ flexShrink: 0 }}>
            {label}
          </Text>
          <TextInput
            value={value}
            w="100%"
            readOnly
            aria-label={label}
            styles={
              monospace ? { input: { fontFamily: "monospace" } } : undefined
            }
          />
          <CopyButton content={value} label={label.toLowerCase()} />
        </Group>
      ))}
      {children}
      <Button leftSection={<CircleCheckBig size="1rem" />} onClick={onDone}>
        Done
      </Button>
    </Stack>
  );
}
