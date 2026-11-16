import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { validateFilesystemName } from "@/lib/names";
import CreateFilesystem from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      write: mocks.write,
      getUser: async () => ({ id: "admin", admin: true }),
    }),
  };
});
// The provider selector as two buttons, one per provider kind.
vi.mock("@/components/resource-selector", async () => {
  const { createElement, Fragment } = await import("react");
  return {
    default: ({
      type,
      onSelect,
    }: {
      type: string;
      onSelect: (id: string) => void;
    }) =>
      type === "Provider"
        ? createElement(
            Fragment,
            null,
            ["fp-git", "fp-cicada"].map((id) =>
              createElement(
                "button",
                { key: id, type: "button", onClick: () => onSelect(id) },
                id,
              ),
            ),
          )
        : null,
  };
});

describe("validateFilesystemName", () => {
  // `+` and `&` split nothing a filesystem name appears in. A `=` or
  // a bare `*` stays legal too: mount specs take either as a name,
  // though a hook selects such a filesystem by its mountpoint.
  it.each(["app", "my-app.v2", "  padded  ", "c++", "a&b", "a=b", "*"])(
    "accepts %j",
    (name) => {
      expect(validateFilesystemName(name)).toBeNull();
    },
  );

  it.each([
    ["", "empty"],
    ["   ", "empty"],
    [".", "'.' or '..'"],
    ["..", "'.' or '..'"],
    ["app/config", "'/'"],
    ["a\0b", "NUL"],
    // The separators of mount specs, hook selectors and cicada paths.
    ["a,b", "','"],
    ["a|b", "'|'"],
    ["a;b", "';'"],
    ["a?b", "'?'"],
    // Line breaks, and the other control characters Core refuses in
    // a new name.
    ["a\nb", "line breaks"],
    ["a\tb", "control characters"],
    ["a\u001bb", "control characters"],
    ["a\u009bb", "control characters"],
  ])("refuses %j", (name, fragment) => {
    const error = validateFilesystemName(name);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});

describe("CreateFilesystem sources", () => {
  beforeAll(installDomShims);
  afterEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  /** Opens the form and picks a provider of `kind` as the source. */
  async function openSourced(provider: "fp-git" | "fp-cicada") {
    mocks.read.mockImplementation(async (type, params) => {
      if (type === "GetProvider") {
        const { id } = params as { id: string };
        return { id, kind: id === "fp-git" ? "Git" : "Cicada" };
      }
      throw new Error(`unexpected read ${type}`);
    });
    mocks.write.mockResolvedValue({ id: "fs1", name: "configs" });
    renderApp(<CreateFilesystem />);
    fireEvent.click(screen.getByRole("button", { name: "Create Filesystem" }));
    fireEvent.change(await screen.findByLabelText(/^Name/), {
      target: { value: "configs" },
    });
    const source = screen
      .getAllByDisplayValue("Local")
      .find((input) => input.getAttribute("type") !== "hidden")!;
    fireEvent.click(source);
    fireEvent.click(await screen.findByRole("option", { name: "Provider" }));
    fireEvent.click(await screen.findByRole("button", { name: provider }));
  }

  /** Types a remote environment into the tags input (which takes
   * input only while focused) and adds it. */
  const addEnvironment = (environment: string) => {
    const input = screen
      .getAllByLabelText(/^Remote Environments/)
      .find((element) => element.tagName === "INPUT")!;
    input.focus();
    fireEvent.change(input, { target: { value: environment } });
    fireEvent.keyDown(input, { key: "Enter" });
  };

  const submit = () =>
    screen
      .getAllByRole("button", { name: "Create Filesystem" })
      .find((button) => button.getAttribute("type") === "submit")!;

  it("sends a rendered Cicada source's remote environments", async () => {
    await openSourced("fp-cicada");
    const repo = await screen.findByLabelText(/^Remote Filesystem/);
    // No git ref for a remote Cicada filesystem.
    expect(screen.queryByLabelText(/^Ref/)).not.toBeInTheDocument();
    fireEvent.change(repo, { target: { value: "fs_abc" } });
    fireEvent.click(screen.getByLabelText("Rendered remotely"));
    expect(
      await screen.findByText(
        /Rendered files hold the resolved remote secrets/,
      ),
    ).toBeVisible();
    // Rendered needs the environments to render with.
    expect(submit()).toBeDisabled();
    addEnvironment("app/prod");
    addEnvironment("env_x");
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateFilesystem", {
        name: "configs",
        encryption_key: undefined,
        provider: "fp-cicada",
        repo: "fs_abc",
        git_ref: undefined,
        subpath: undefined,
        source_environments: ["app/prod", "env_x"],
      }),
    );
  });

  it("refuses an invalid remote environment", async () => {
    await openSourced("fp-cicada");
    fireEvent.change(await screen.findByLabelText(/^Remote Filesystem/), {
      target: { value: "fs_abc" },
    });
    fireEvent.click(screen.getByLabelText("Rendered remotely"));
    await screen.findAllByLabelText(/^Remote Environments/);
    addEnvironment("app//prod");
    expect(await screen.findByText(/segment cannot be empty/)).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("sends no environments for raw Cicada contents", async () => {
    await openSourced("fp-cicada");
    fireEvent.change(await screen.findByLabelText(/^Remote Filesystem/), {
      target: { value: "configs" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateFilesystem",
        expect.objectContaining({
          repo: "configs",
          git_ref: undefined,
          source_environments: undefined,
        }),
      ),
    );
  });

  it("sends a git source's ref, and no environments", async () => {
    await openSourced("fp-git");
    fireEvent.change(await screen.findByLabelText(/^Repository/), {
      target: { value: "org/configs" },
    });
    fireEvent.change(screen.getByLabelText(/^Ref/), {
      target: { value: "main" },
    });
    expect(screen.queryByText("Contents")).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateFilesystem",
        expect.objectContaining({
          provider: "fp-git",
          repo: "org/configs",
          git_ref: "main",
          source_environments: undefined,
        }),
      ),
    );
  });
});
