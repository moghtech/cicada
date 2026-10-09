import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateEnvironment from "./environment";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return { ...actual, CicadaClient: () => ({ read: mocks.read }) };
});

const KEY = { id: "k1", name: "key-one", initialized: true, default: true };

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "ListEnvironments":
        return [];
      case "ListEncryptionKeys":
        return [KEY];
      case "GetEncryptionKey":
        return KEY;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  renderApp(<CreateEnvironment />);
  fireEvent.click(screen.getByRole("button", { name: "Create Environment" }));
  return await screen.findByLabelText("Name");
}

/** The form's submit button (the popover target shares its name). */
const submit = () =>
  screen
    .getAllByRole("button", { name: "Create Environment" })
    .find((button) => button.getAttribute("type") === "submit")!;

describe("CreateEnvironment", () => {
  it("shows the name rule's message as the name is typed", async () => {
    const name = await openForm();

    fireEvent.change(name, { target: { value: "app/prod" } });
    expect(await screen.findByText("Name cannot contain '/'")).toBeVisible();
    expect(submit()).toBeDisabled();

    // The environment list separators are refused too.
    fireEvent.change(name, { target: { value: "blue+green" } });
    expect(await screen.findByText(/^Name cannot contain '\+'/)).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(name, { target: { value: "prod" } });
    expect(
      screen.queryByText("Name cannot contain '/'"),
    ).not.toBeInTheDocument();
    expect(submit()).toBeEnabled();
  });

  it("previews the location only for a valid name", async () => {
    const name = await openForm();

    // Refused, not nested: no `app/prod` location.
    fireEvent.change(name, { target: { value: "app/prod" } });
    expect(await screen.findByText("<name>")).toBeInTheDocument();
    expect(screen.queryByText("app/prod")).not.toBeInTheDocument();

    fireEvent.change(name, { target: { value: " prod " } });
    expect(await screen.findByText("prod")).toBeInTheDocument();
  });
});
