import { installDomShims } from "@/test/render";
import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  CheckpointRetentionInput,
  CheckpointRetentionSetting,
  committedRetention,
  defaultRetentionInherit,
  INHERIT,
  INHERIT_DEFAULT,
  KEEP_ALL_ONLY,
  MAX_CHECKPOINT_RETENTION,
  nodeRetentionInherit,
  type RetentionValue,
  retentionUpdate,
  retentionValue,
  secretRetentionInherit,
} from "./index";

beforeAll(installDomShims);

const input = () =>
  screen.getByRole("textbox", {
    name: "Checkpoint Retention",
  }) as HTMLInputElement;

describe("retention values", () => {
  it("holds a stored count, an inherited one as Inherit", () => {
    expect(retentionValue(5)).toBe(5);
    // 0 is a count: keep every checkpoint.
    expect(retentionValue(0)).toBe(0);
    expect(retentionValue(undefined)).toBe(INHERIT);
    expect(retentionValue(null)).toBe(INHERIT);
  });

  /** Core takes a count, or the clear, never both (400). */
  it("sends a count, or the clear of an emptied field", () => {
    expect(retentionUpdate(undefined)).toEqual({});
    expect(retentionUpdate(5)).toEqual({ checkpoint_retention: 5 });
    expect(retentionUpdate(0)).toEqual({ checkpoint_retention: 0 });
    expect(retentionUpdate(INHERIT)).toEqual({
      clear_checkpoint_retention: true,
    });
  });

  it("commits whole counts in Core's bound, Inherit for an emptied field", () => {
    expect(committedRetention(10)).toBe(10);
    expect(committedRetention(0)).toBe(0);
    expect(committedRetention(MAX_CHECKPOINT_RETENTION)).toBe(100_000);
    expect(committedRetention("")).toBe(INHERIT);
    expect(committedRetention(" ")).toBe(INHERIT);
    expect(committedRetention("007")).toBe(7);
    expect(committedRetention(MAX_CHECKPOINT_RETENTION + 1)).toBeUndefined();
    expect(committedRetention(-1)).toBeUndefined();
    expect(committedRetention(1.5)).toBeUndefined();
    expect(committedRetention("-")).toBeUndefined();
  });
});

describe("what an empty retention inherits", () => {
  /** GetCoreInfo's `default_checkpoint_retention`, the last layer. */
  it("names Cicada's default by its count where known", () => {
    expect(defaultRetentionInherit(10)).toBe("Inherit: 10 (Cicada's default)");
    expect(defaultRetentionInherit(0)).toBe(
      "Inherit: keeps every checkpoint (Cicada's default)",
    );
    // Loading, or a Core that does not give it.
    expect(defaultRetentionInherit(undefined)).toBe(INHERIT_DEFAULT);
    expect(INHERIT_DEFAULT).toBe("Inherit: Cicada's default");
  });

  it("names a secret's environment, else Cicada's default", () => {
    expect(secretRetentionInherit({ checkpoint_retention: 3 }, 10)).toBe(
      "Inherit: 3 from the environment",
    );
    expect(secretRetentionInherit({ checkpoint_retention: 0 }, 10)).toBe(
      "Inherit: 0 (keep all) from the environment",
    );
    expect(secretRetentionInherit({}, 10)).toBe(
      "Inherit: 10 (Cicada's default)",
    );
    expect(secretRetentionInherit({}, undefined)).toBe(INHERIT_DEFAULT);
    expect(secretRetentionInherit(undefined, 10)).toBe(
      "Inherit: the environment's, else Cicada's default",
    );
  });

  it("names a node's nearest folder setting one, else the filesystem, else Cicada's default", () => {
    const folders = [
      { name: "apps", checkpoint_retention: 20 },
      { name: "api", checkpoint_retention: 4 },
      { name: "conf" },
    ];
    expect(nodeRetentionInherit(folders, { checkpoint_retention: 7 }, 10)).toBe(
      "Inherit: 4 from the folder api",
    );
    // A folder's 0 is a count: the walk stops there.
    expect(
      nodeRetentionInherit(
        [{ name: "apps", checkpoint_retention: 0 }, { name: "conf" }],
        { checkpoint_retention: 7 },
        10,
      ),
    ).toBe("Inherit: 0 (keep all) from the folder apps");
    expect(
      nodeRetentionInherit([{ name: "conf" }], { checkpoint_retention: 7 }, 10),
    ).toBe("Inherit: 7 from the filesystem");
    expect(nodeRetentionInherit([], {}, 10)).toBe(
      "Inherit: 10 (Cicada's default)",
    );
    expect(nodeRetentionInherit([], {}, 0)).toBe(
      "Inherit: keeps every checkpoint (Cicada's default)",
    );
    expect(nodeRetentionInherit([], {}, undefined)).toBe(INHERIT_DEFAULT);
    // The folders above still loading, or not readable.
    expect(
      nodeRetentionInherit(undefined, { checkpoint_retention: 7 }, 10),
    ).toBe("Inherit: a folder above, the filesystem or Cicada's default");
  });
});

function Field({
  initial,
  onChange,
}: {
  initial: RetentionValue;
  onChange: (value: RetentionValue) => void;
}) {
  const [value, setValue] = useState(initial);
  return (
    <CheckpointRetentionInput
      value={value}
      onChange={(value) => {
        onChange(value);
        setValue(value);
      }}
      inherit="Inherit: 3 from the environment"
    />
  );
}

const renderField = (initial: RetentionValue) => {
  const onChange = vi.fn();
  render(
    <MantineProvider env="test">
      <Field initial={initial} onChange={onChange} />
    </MantineProvider>,
  );
  return onChange;
};

describe("CheckpointRetentionInput", () => {
  it("shows an inherited value empty, saying what it inherits", () => {
    renderField(INHERIT);
    expect(input().value).toBe("");
    expect(input()).toHaveAttribute(
      "placeholder",
      "Inherit: 3 from the environment",
    );
  });

  it("commits a typed count, and Inherit once emptied", () => {
    const onChange = renderField(INHERIT);
    fireEvent.change(input(), { target: { value: "25" } });
    expect(onChange).toHaveBeenLastCalledWith(25);
    fireEvent.change(input(), { target: { value: "0" } });
    expect(onChange).toHaveBeenLastCalledWith(0);
    fireEvent.change(input(), { target: { value: "" } });
    expect(onChange).toHaveBeenLastCalledWith(INHERIT);
    expect(input().value).toBe("");
  });

  it("writes nothing for the same value", () => {
    const onChange = renderField(10);
    expect(input().value).toBe("10");
    fireEvent.focus(input());
    fireEvent.blur(input());
    fireEvent.change(input(), { target: { value: "10" } });
    expect(onChange).not.toHaveBeenCalled();
  });

  it("keeps to whole counts up to Core's bound", () => {
    const onChange = renderField(10);
    fireEvent.change(input(), { target: { value: "-5" } });
    fireEvent.change(input(), { target: { value: "1.5" } });
    fireEvent.change(input(), { target: { value: "100001" } });
    for (const [value] of onChange.mock.calls) {
      expect(Number.isInteger(value) && value >= 0 && value <= 100_000).toBe(
        true,
      );
    }
  });
});

describe("CheckpointRetentionSetting", () => {
  const renderSetting = (
    stored: number | undefined,
    editable = true,
    onSave = vi.fn(async () => {}),
  ) => {
    render(
      <MantineProvider env="test">
        <CheckpointRetentionSetting
          stored={stored}
          inherit={INHERIT_DEFAULT}
          editable={editable}
          onSave={onSave}
        />
      </MantineProvider>,
    );
    return onSave;
  };
  const save = () => screen.getByRole("button", { name: "Save" });

  it("saves a count", () => {
    const onSave = renderSetting(undefined);
    expect(save()).toBeDisabled();
    fireEvent.change(input(), { target: { value: "30" } });
    fireEvent.click(save());
    expect(onSave).toHaveBeenCalledWith({ checkpoint_retention: 30 });
  });

  it("saves an emptied field as the clear, back to inheriting", () => {
    const onSave = renderSetting(5);
    expect(input().value).toBe("5");
    fireEvent.change(input(), { target: { value: "" } });
    fireEvent.click(save());
    expect(onSave).toHaveBeenCalledWith({ clear_checkpoint_retention: true });
  });

  it("saves nothing while the field holds the record's value", () => {
    renderSetting(5);
    fireEvent.change(input(), { target: { value: "6" } });
    fireEvent.change(input(), { target: { value: "5" } });
    expect(save()).toBeDisabled();
  });

  it("shows the setting to a client that may not change it", () => {
    renderSetting(0, false);
    expect(screen.getByText("0 (keep all)")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("shows what an inherited setting takes to a client that may not change it", () => {
    renderSetting(undefined, false);
    expect(screen.getByText(INHERIT_DEFAULT)).toBeInTheDocument();
  });
});

/** A client holding the update capability but not `checkpoint:delete`
 * may only set 0 (decision C-B-4): no count to type, no clear, the
 * value, a "Keep all" button and why. */
describe("keep all only", () => {
  it("is one sentence naming the capability", () => {
    expect(KEEP_ALL_ONLY).toBe(
      "Only 0 (keep all) can be set here: another count, or inheriting, takes checkpoint:delete.",
    );
  });

  it("sets 0 from the input, and offers nothing else", () => {
    const onChange = vi.fn();
    render(
      <MantineProvider env="test">
        <CheckpointRetentionInput
          value={INHERIT}
          onChange={onChange}
          inherit="Inherit: 3 from the environment"
          keepAllOnly
        />
      </MantineProvider>,
    );
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(
      screen.getByText("Inherit: 3 from the environment"),
    ).toBeInTheDocument();
    expect(screen.getByText(KEEP_ALL_ONLY)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep all" }));
    expect(onChange).toHaveBeenCalledWith(0);
  });

  it("saves 0 from the setting, and nothing once it is 0", () => {
    const onSave = vi.fn(async () => {});
    const { rerender } = render(
      <MantineProvider env="test">
        <CheckpointRetentionSetting
          stored={5}
          inherit={INHERIT_DEFAULT}
          editable
          keepAllOnly
          onSave={onSave}
        />
      </MantineProvider>,
    );
    expect(screen.getByText("5")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Keep all" }));
    expect(onSave).toHaveBeenCalledWith({ checkpoint_retention: 0 });

    rerender(
      <MantineProvider env="test">
        <CheckpointRetentionSetting
          stored={0}
          inherit={INHERIT_DEFAULT}
          editable
          keepAllOnly
          onSave={onSave}
        />
      </MantineProvider>,
    );
    expect(screen.getByText("0 (keep all)")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Keep all" })).toBeNull();
  });
});
