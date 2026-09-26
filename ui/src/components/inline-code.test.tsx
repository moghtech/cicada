import { installDomShims } from "@/test/render";
import { Code } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { ThemeProvider } from "mogh_ui";
import { beforeAll, describe, expect, it } from "vitest";
import InlineCode from "./inline-code";

beforeAll(installDomShims);

describe("InlineCode", () => {
  it("drops the theme's block padding", () => {
    render(
      <ThemeProvider>
        <InlineCode>inline</InlineCode>
        <Code block>block</Code>
      </ThemeProvider>,
    );
    // The theme pads Code by `md` (for blocks); inline code covering
    // the lines around it was the bug.
    const block = screen.getByText("block");
    expect(block.style.padding).toContain("--mantine-spacing-md");
    const inline = screen.getByText("inline");
    expect(inline.tagName).toBe("CODE");
    expect(inline.style.padding).not.toContain("--mantine-spacing-md");
    expect(inline.style.padding).toMatch(/^0(rem)? /);
  });
});
