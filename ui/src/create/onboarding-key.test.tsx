import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateOnboardingKey from "./onboarding-key";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async () => ({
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
      getUser: async () => ({ id: "me", admin: true }),
    }),
  };
});

// The example Ed25519 key of RFC 8410, base64 PKCS#8 (what
// `openssl genpkey -algorithm ed25519` holds inside its PEM).
const PKCS8 =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListGroups":
        return [];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue({ private_key: "", created: {} });
  renderApp(<CreateOnboardingKey />);
  fireEvent.click(
    screen.getByRole("button", { name: "Create Onboarding Key" }),
  );
  fireEvent.change(await screen.findByLabelText("Name"), {
    target: { value: "fleet" },
  });
}

/** The form's submit button (the popover's target shares its name). */
const submit = () =>
  screen.getAllByRole("button", { name: "Create Onboarding Key" }).at(-1)!;

const privateKeyInput = () =>
  screen.getByLabelText(/^Pre-existing Key/) as HTMLInputElement;

describe("CreateOnboardingKey pre-existing key", () => {
  it.each([
    ["a base64 PKCS#8 Ed25519 key", PKCS8, PKCS8],
    // The single line field drops the line breaks Core's PEM reader
    // needs: the body goes instead.
    [
      "a PEM Ed25519 key",
      `-----BEGIN PRIVATE KEY-----\n${PKCS8}\n-----END PRIVATE KEY-----`,
      PKCS8,
    ],
    [
      "a raw key shorter than 32 characters",
      "fleet-onboarding-key",
      "fleet-onboarding-key",
    ],
    [
      "a raw key of 32 characters",
      "O_abcdefghijklmnopqrstuvwxyz12_O",
      "O_abcdefghijklmnopqrstuvwxyz12_O",
    ],
  ])("sends %s", async (_, key, sent) => {
    await openForm();
    fireEvent.change(privateKeyInput(), { target: { value: key } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({ name: "fleet", private_key: sent }),
      ),
    );
  });

  it.each([
    ["a longer value which is no key", "this is not a private key at all, no"],
    [
      "a public key",
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
    ],
    [
      "an X25519 key",
      "MC4CAQAwBQYDK2VuBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
    ],
  ])("refuses %s", async (_, key) => {
    await openForm();
    fireEvent.change(privateKeyInput(), { target: { value: key } });
    await waitFor(() => expect(submit()).toBeDisabled());
  });

  it("hides the typed key", async () => {
    await openForm();
    expect(privateKeyInput()).toHaveAttribute("type", "password");
  });
});
