import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateEnvironment from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** Core's implied group access, for users and devices alike. */
  implied: true,
  /** The keys the client holds `encryption_key:attach` on. */
  attach: [] as string[],
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

const KEY = { id: "k1", name: "key-one", initialized: true, default: true };

const {
  EnvironmentAttach,
  EnvironmentList,
  EnvironmentUpdate,
  MappingList,
  SecretList,
  SecretRead,
} = Types.Capability;

/** An environment the parent picker lists, the client holding
 * `capabilities` on it. */
const environment = (
  id: string,
  path: string,
  capabilities: Types.Capability[],
) => ({ id, name: path, path, capabilities });

/** The environments: one the client nests under whatever the
 * configuration (it holds the reader role there), two only while
 * implied group access is off (it cannot read its secrets, or reads
 * them without the lists a group of the new path would get), and two
 * it may not nest under at all. */
const ENVIRONMENTS = [
  environment("env-team", "team", [
    EnvironmentAttach,
    SecretList,
    SecretRead,
    EnvironmentList,
    MappingList,
  ]),
  environment("env-values", "values", [
    EnvironmentAttach,
    SecretList,
    SecretRead,
  ]),
  environment("env-blind", "blind", [EnvironmentAttach]),
  environment("env-read", "read-only", [SecretList, SecretRead]),
  environment("env-edit", "edit-only", [EnvironmentUpdate, SecretRead]),
];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.implied = true;
  mocks.attach = [];
});

async function openForm() {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetCoreInfo":
        return {
          title: "Cicada",
          implied_group_access: mocks.implied,
          user_implied_group_access: mocks.implied,
          device_implied_group_access: mocks.implied,
        };
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            { capability: "environment:create", all: true, ids: [] },
            {
              capability: "encryption_key:attach",
              all: false,
              ids: mocks.attach,
            },
          ],
        };
      case "ListEnvironments":
        return ENVIRONMENTS;
      case "GetEnvironment":
        return ENVIRONMENTS.find(
          (env) => env.id === (params as { environment: string }).environment,
        );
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

/** Opens the parent picker. */
async function openParents() {
  fireEvent.click(await screen.findByRole("button", { name: /^Parent/ }));
}

/** The parent picker's options, by their paths. */
const parentOptions = () =>
  screen.queryAllByRole("option").map((option) => option.textContent);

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

    // And a control character, as Core refuses it in a new name.
    fireEvent.change(name, { target: { value: "pr\tod" } });
    expect(
      await screen.findByText(
        "Name cannot contain control characters (line breaks, tabs, escapes)",
      ),
    ).toBeVisible();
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

describe("CreateEnvironment parent", () => {
  /** A child serves its parent's secrets, and a group named like the
   * new path gets the reader role there: Core takes both on the
   * parent (the naming rule: every capability the group gets, not the
   * value read alone). */
  it("offers the parents with environment:attach and the reader role while implied group access is on", async () => {
    await openForm();
    await openParents();
    await waitFor(() => expect(parentOptions()).toEqual(["team"]));
  });

  it("offers the parents with environment:attach alone while implied group access is off", async () => {
    mocks.implied = false;
    await openForm();
    await openParents();
    await waitFor(() =>
      expect(parentOptions()).toEqual(["team", "values", "blind"]),
    );
  });

  it("previews the location under a picked parent", async () => {
    const name = await openForm();
    fireEvent.change(name, { target: { value: "prod" } });
    await openParents();
    await waitFor(() => expect(parentOptions()).toEqual(["team"]));
    fireEvent.click(screen.getByRole("option", { name: "team" }));
    expect(await screen.findByText("team/prod")).toBeInTheDocument();
  });
});

describe("CreateEnvironment encryption key", () => {
  /** Core's default needs no `encryption_key:attach` when no key is
   * sent: a client that may not attach it sends none, and the field
   * says the default is used. */
  it("sends no key where the client may not attach Core's default", async () => {
    mocks.write.mockResolvedValue({ id: "e1" });
    fireEvent.change(await openForm(), { target: { value: "prod" } });
    expect(
      await screen.findByRole("button", {
        name: "Encryption Key Default key: key-one",
      }),
    ).toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEnvironment",
        expect.anything(),
      ),
    );
    const params = mocks.write.mock.calls[0][1];
    expect(JSON.parse(JSON.stringify(params))).not.toHaveProperty(
      "encryption_key",
    );
  });

  it("sends Core's default where the client may attach it", async () => {
    mocks.attach = ["k1"];
    mocks.write.mockResolvedValue({ id: "e1" });
    fireEvent.change(await openForm(), { target: { value: "prod" } });
    // Picked once the client's access is known.
    expect(
      await screen.findByRole("button", { name: "Encryption Key key-one" }),
    ).toBeInTheDocument();
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateEnvironment",
        expect.objectContaining({ encryption_key: "k1" }),
      ),
    );
  });
});
