import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateSigningKey from "./signing-key";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  manage: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
// mogh_ui's `useManageAuth` posts through the auth client.
vi.mock("mogh_auth_client", async () => ({
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
  MoghAuthClient: () => ({ manage: mocks.manage }),
  isReauthenticationRequired: () => false,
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
      getUser: async () => ({ id: "user", admin: false, super_admin: false }),
    }),
  };
});

// A throwaway X25519 pair, and Core's.
const PRIVATE =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";
const PUBLIC = "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";
const CORE_PUBLIC =
  "MCowBQYDK2VuAyEAzeht0snXPC7NAZFi+Q4/JN8XPi57G0mbXQmHQDgnEmA=";

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") {
      return { title: "Cicada", public_key: CORE_PUBLIC };
    }
    throw new Error(`unexpected read ${type}`);
  });
  renderApp(<CreateSigningKey />);
  fireEvent.click(screen.getByRole("button", { name: "Create Signing Key" }));
  fireEvent.change(await screen.findByLabelText(/^Name/), {
    target: { value: "terraform" },
  });
}

/** The form's submit button (the popover's target shares its name). */
const submit = () =>
  screen.getAllByRole("button", { name: "Create Signing Key" }).at(-1)!;

const publicKeyInput = () => screen.getByLabelText("Public key");

describe("CreateSigningKey", () => {
  it("shows a generated private key once, with Core's key and the snippet", async () => {
    mocks.manage.mockResolvedValue({ private_key: PRIVATE });
    await openForm();
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith("CreateSigningKey", {
        name: "terraform",
        expires: expect.any(Number),
        cidr_whitelist: [],
        public_key: "",
      }),
    );
    expect(await screen.findByLabelText("Private key")).toHaveValue(PRIVATE);
    expect(await screen.findByLabelText("Core public key")).toHaveValue(
      CORE_PUBLIC,
    );
    expect(screen.getByText(/It cannot be retrieved again/)).toBeVisible();
    const snippet = screen.getByTestId("signing-key-snippet");
    expect(snippet).toHaveTextContent(
      'export CICADA_ADDRESS="http://cicada.test"',
    );
    expect(snippet).toHaveTextContent(`CICADA_SIGNING_KEY="${PRIVATE}"`);
    expect(snippet).toHaveTextContent(
      `CICADA_CORE_PUBLIC_KEY="${CORE_PUBLIC}"`,
    );

    fireEvent.click(screen.getByRole("radio", { name: "Terraform" }));
    expect(screen.getByTestId("signing-key-snippet")).toHaveTextContent(
      `core_public_key = "${CORE_PUBLIC}"`,
    );
  });

  it("sends a pasted public key, and shows no private key", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: ` ${PUBLIC}\n` } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: PUBLIC }),
      ),
    );
    expect(
      await screen.findByText(/Core stored your public key/),
    ).toBeVisible();
    expect(screen.queryByLabelText("Private key")).not.toBeInTheDocument();
    expect(screen.getByTestId("signing-key-snippet")).toHaveTextContent(
      'CICADA_SIGNING_KEY="$(cat cicada.key)"',
    );
  });

  it("never sends a private key pasted as the public key", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: PRIVATE } });

    expect(await screen.findByText(/^This is a private key/)).toBeVisible();
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(mocks.manage).not.toHaveBeenCalled();
  });
});
