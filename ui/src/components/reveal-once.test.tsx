import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import RevealOnce from "./reveal-once";

beforeAll(installDomShims);

describe("RevealOnce", () => {
  it("shows each value read only, never disabled, then is done", () => {
    const onDone = vi.fn();
    renderApp(
      <RevealOnce
        message="Save the api key and secret."
        values={[
          { label: "Key", value: "K_a_K" },
          { label: "Secret", value: "S_b_S", monospace: true },
        ]}
        onDone={onDone}
      >
        <p>how to use it</p>
      </RevealOnce>,
    );
    for (const [label, value] of [
      ["Key", "K_a_K"],
      ["Secret", "S_b_S"],
    ]) {
      const input = screen.getByLabelText(label);
      expect(input).toHaveValue(value);
      expect(input).toHaveAttribute("readonly");
      expect(input).toBeEnabled();
    }
    expect(screen.getByText("how to use it")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(onDone).toHaveBeenCalledTimes(1);
  });
});
