import { Code, type CodeProps } from "@mantine/core";
import type { ReactNode } from "react";

export interface InlineCodeProps extends Omit<CodeProps, "block"> {
  children: ReactNode;
}

/** Code inside a line of text. mogh_ui's theme pads every `Code` for
 * blocks (`p="md"`), which makes inline code cover the lines above and
 * below it. This pads it only sideways, so it stays inside its line
 * even in the tight line height of input descriptions. Blocks stay
 * `<Code block>`. */
export default function InlineCode({ children, ...props }: InlineCodeProps) {
  return (
    <Code p="0 5px" {...props}>
      {children}
    </Code>
  );
}
