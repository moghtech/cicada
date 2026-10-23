import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { Types } from "cicada_client";
import { beforeAll, describe, expect, it, vi } from "vitest";
import CheckpointingModeSelector from "../checkpointing-mode-selector";
import InterpolationModeSelector from "../interpolation-mode-selector";

beforeAll(installDomShims);

/** The options the select lists once opened. */
function options(current: string) {
  fireEvent.click(screen.getByDisplayValue(current));
  return screen.getAllByRole("option").map((option) => option.textContent);
}

describe("mode selectors", () => {
  it("name the inherited checkpointing mode", () => {
    renderApp(
      <CheckpointingModeSelector
        value={Types.CheckpointingMode.Inherit}
        inherit={Types.CheckpointingMode.Enabled}
        comboboxProps={{ withinPortal: false }}
      />,
    );
    expect(options("Inherit: Enabled")).toEqual([
      "Enabled",
      "Inherit: Enabled",
      "Disabled",
    ]);
  });

  it("label the interpolation modes by their references", () => {
    const onChange = vi.fn();
    renderApp(
      <InterpolationModeSelector
        value={Types.InterpolationMode.Inherit}
        inherit={Types.InterpolationMode.EnvVar}
        onChange={onChange}
        comboboxProps={{ withinPortal: false }}
      />,
    );
    expect(options("Inherit: ${SECRET}")).toContain(
      "Curly Brackets: {{SECRET}}",
    );
    fireEvent.click(screen.getByRole("option", { name: "Disabled" }));
    expect(onChange).toHaveBeenCalledWith(Types.InterpolationMode.Disabled);
  });

  it("leave Inherit out where nothing is inherited", () => {
    renderApp(
      <InterpolationModeSelector
        value={Types.InterpolationMode.Brackets}
        excludeInherit
        comboboxProps={{ withinPortal: false }}
      />,
    );
    expect(options("Brackets: [[SECRET]]")).not.toContain("Inherit");
  });
});
