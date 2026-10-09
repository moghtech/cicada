import { ActionIcon, Textarea, type TextareaProps } from "@mantine/core";
import { Eye, EyeOff } from "lucide-react";
import { useState, type CSSProperties } from "react";

/**
 * How a hidden value reads: dots where the browser can draw them in a
 * textarea (`-webkit-text-security`, which every current engine but
 * older Firefox has), else blurred.
 */
function maskStyle(): CSSProperties {
  const dots =
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("-webkit-text-security", "disc");
  return dots
    ? ({ WebkitTextSecurity: "disc" } as CSSProperties)
    : { filter: "blur(5px)" };
}

/**
 * A secret value of any shape (a PEM, pretty JSON, a multi-line env
 * value): a monospace textarea, hidden until its eye button reveals
 * it. A `PasswordInput` would hide it too, but it is a single line
 * input: the browser drops the line breaks of what is pasted into it,
 * and the value would reach Core on one line.
 */
export default function SecretTextarea(
  props: Omit<TextareaProps, "styles" | "rightSection" | "rightSectionProps">,
) {
  const [revealed, setRevealed] = useState(false);
  return (
    <Textarea
      autosize
      minRows={2}
      maxRows={10}
      spellCheck={false}
      autoComplete="off"
      autoCorrect="off"
      autoCapitalize="off"
      {...props}
      data-revealed={revealed || undefined}
      rightSection={
        <ActionIcon
          variant="subtle"
          color="gray"
          onClick={() => setRevealed((revealed) => !revealed)}
          aria-label={revealed ? "Hide value" : "Show value"}
          aria-pressed={revealed}
        >
          {revealed ? <EyeOff size="1rem" /> : <Eye size="1rem" />}
        </ActionIcon>
      }
      rightSectionProps={{ style: { alignItems: "flex-start", paddingTop: 4 } }}
      styles={{
        input: {
          fontFamily: "monospace",
          ...(revealed ? undefined : maskStyle()),
        },
      }}
    />
  );
}
