import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { validateSecretName } from "@/lib/names";
import CreateSecret from "./secret";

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

const KEY = { id: "k1", name: "key-one", initialized: true, default: true };

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

/** Opens the form as an admin, with no environment picked: the
 * inline environment create shows. */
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
  vi.spyOn(console, "log").mockImplementation(() => {});
  renderApp(<CreateSecret />);
  fireEvent.click(screen.getByRole("button", { name: "Create Secret" }));
  fireEvent.change(await screen.findByLabelText("Name"), {
    target: { value: "DB_URL" },
  });
  return await screen.findByLabelText("New Environment Name");
}

/** The form's submit button (the popover target shares its name). */
const submit = () =>
  screen
    .getAllByRole("button", { name: "Create Secret" })
    .find((button) => button.getAttribute("type") === "submit")!;

describe("CreateSecret inline environment", () => {
  it("applies the environment name rule", async () => {
    const environment = await openForm();

    fireEvent.change(environment, { target: { value: "app/prod" } });
    expect(await screen.findByText("Name cannot contain '/'")).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(environment, { target: { value: ".." } });
    expect(await screen.findByText("Name cannot be '.' or '..'")).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(environment, { target: { value: "app" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("creates no secret when the environment create fails", async () => {
    mocks.write.mockRejectedValue({
      status: 409,
      result: { error: "Environment 'app' already exists" },
    });
    const environment = await openForm();

    fireEvent.change(environment, { target: { value: "app" } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEnvironment",
        expect.objectContaining({ name: "app" }),
      ),
    );
    // The rejection is handled (vitest fails the run on an unhandled
    // one), and no secret goes out for the missing environment.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(mocks.write).toHaveBeenCalledTimes(1);
  });
});

describe("CreateSecret data", () => {
  it("sends a multi-line value with its line breaks", async () => {
    mocks.write.mockImplementation(async (type) =>
      type === "CreateEnvironment" ? { id: "e1" } : {},
    );
    const environment = await openForm();
    fireEvent.change(environment, { target: { value: "app" } });
    const pem =
      "-----BEGIN PRIVATE KEY-----\nMIIEv\n-----END PRIVATE KEY-----\n";
    fireEvent.change(screen.getByLabelText("Data"), {
      target: { value: pem },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateSecret", {
        name: "DB_URL",
        environment: "e1",
        data: pem,
      }),
    );
  });

  it("hides the value until it is revealed", async () => {
    await openForm();
    const data = screen.getByLabelText("Data");
    expect(data.tagName).toBe("TEXTAREA");
    expect(data).not.toHaveAttribute("data-revealed");
    fireEvent.click(screen.getByRole("button", { name: "Show value" }));
    expect(data).toHaveAttribute("data-revealed");
    fireEvent.click(screen.getByRole("button", { name: "Hide value" }));
    expect(data).not.toHaveAttribute("data-revealed");
  });
});

describe("validateSecretName", () => {
  it.each(["DB_URL", "app/db", "DATABASE.URL", "  padded  ", "a]b", "a}b"])(
    "accepts %j",
    (name) => {
      expect(validateSecretName(name)).toBeNull();
    },
  );

  it.each([
    ["", "empty"],
    ["   ", "empty"],
    ["A=B", "'='"],
    ["A\nB", "line breaks"],
    ["#A", "'#'"],
    ["export A", "'export '"],
    ["\uFEFFA", "byte order mark"],
    [" \uFEFF A", "byte order mark"],
    ["db:url", "':'"],
    ["DB_URL:-x", "':'"],
  ])("refuses %j", (name, fragment) => {
    const error = validateSecretName(name);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});

describe("CreateSecret name", () => {
  it("applies the secret name rule as the name is typed", async () => {
    await openForm();
    const name = screen.getByLabelText("Name");
    // A valid environment name, so only the secret name decides.
    fireEvent.change(screen.getByLabelText("New Environment Name"), {
      target: { value: "app" },
    });

    fireEvent.change(name, { target: { value: "db:url" } });
    expect(await screen.findByText(/Name cannot contain ':'/)).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(name, { target: { value: "DB_URL" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });
});
