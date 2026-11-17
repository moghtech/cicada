import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { DataTable } from "mogh_ui";
import { Text } from "@mantine/core";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  batchDeleteMessage,
  countOf,
  ListToolbar,
  useEntityList,
} from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  show: vi.fn(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: mocks.show },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const ROWS = [
  { id: "fs1", name: "configs" },
  { id: "fs2", name: "certs" },
];

/** A list page over filesystems (an archiving delete) or devices. */
function Example({ archives }: { archives: boolean }) {
  const list = useEntityList({
    list: archives ? "ListFilesystems" : "ListDevices",
    tableKey: "example-table",
    batchDelete: archives ? "BatchDeleteFilesystems" : "BatchDeleteDevices",
    noun: { singular: archives ? "Filesystem" : "Device" },
    archives,
  });
  return (
    <>
      <ListToolbar
        list={list}
        deleteNote={archives ? "Their files stay put." : undefined}
      />
      <DataTable
        {...list.table}
        columns={[{ header: "Name", accessorKey: "name" }]}
      />
    </>
  );
}

/** Selects every listed row and confirms the batch delete. */
async function deleteAll(button: string) {
  await screen.findByText("configs");
  for (const select of screen.getAllByRole("checkbox", {
    name: "Select row",
  })) {
    fireEvent.click(select);
  }
  fireEvent.click(screen.getByRole("button", { name: button }));
  const dialog = await screen.findByRole("dialog");
  return {
    dialog,
    confirm: () =>
      fireEvent.click(within(dialog).getByRole("button", { name: button })),
  };
}

describe("countOf / batchDeleteMessage", () => {
  it("counts the noun", () => {
    expect(countOf({ singular: "Secret" }, 1)).toBe("1 secret");
    expect(countOf({ singular: "Secret Provider" }, 3)).toBe(
      "3 secret providers",
    );
    expect(countOf({ singular: "Policy", plural: "Policies" }, 2)).toBe(
      "2 policies",
    );
  });

  it("says where archived rows went, never 'Deleted'", () => {
    expect(batchDeleteMessage({ singular: "Environment" }, 2, true)).toBe(
      "Moved 2 environments to the Archive.",
    );
    expect(batchDeleteMessage({ singular: "Device" }, 1, false)).toBe(
      "Deleted 1 device.",
    );
  });

  /** Core leaves out the ids the client may not act on: the toast
   * says how many of how many, and why where the page knows. */
  it("says how many of the selected rows the delete left out", () => {
    expect(
      batchDeleteMessage({ singular: "Device" }, 2, false, {
        selected: 3,
        note: "a trusted issuer's review device takes an admin",
      }),
    ).toBe(
      "Deleted 2 of 3 devices: the other is out of your reach (a trusted issuer's review device takes an admin).",
    );
    expect(
      batchDeleteMessage({ singular: "Secret" }, 1, true, { selected: 3 }),
    ).toBe(
      "Moved 1 of 3 secrets to the Archive: the others are out of your reach.",
    );
    // Every one acted on: the plain toast.
    expect(
      batchDeleteMessage({ singular: "Device" }, 2, false, { selected: 2 }),
    ).toBe("Deleted 2 devices.");
  });
});

describe("useEntityList + ListToolbar", () => {
  it("archives the selected rows, saying so", async () => {
    mocks.read.mockResolvedValue(ROWS);
    mocks.write.mockResolvedValue(ROWS);
    renderApp(<Example archives />);
    const { dialog, confirm } = await deleteAll("Delete Filesystems");
    expect(
      within(dialog).getByText(
        "The filesystems move to the Archive, where they can be restored or permanently deleted. Their files stay put.",
      ),
    ).toBeInTheDocument();
    confirm();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteFilesystems", {
        ids: ["fs1", "fs2"],
      }),
    );
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Moved 2 filesystems to the Archive.",
        }),
      ),
    );
    // The list is read again (the Archive too, were it shown).
    await waitFor(() =>
      expect(
        mocks.read.mock.calls.filter(([type]) => type === "ListFilesystems"),
      ).toHaveLength(2),
    );
  });

  it("deletes for good, saying so", async () => {
    mocks.read.mockResolvedValue(ROWS);
    mocks.write.mockResolvedValue(ROWS);
    renderApp(<Example archives={false} />);
    const { dialog, confirm } = await deleteAll("Delete Devices");
    expect(
      within(dialog).getByText("This cannot be undone."),
    ).toBeInTheDocument();
    confirm();
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: "Deleted 2 devices." }),
      ),
    );
  });

  /** Core answers with the rows it acted on, leaving out the ones the
   * client may not delete (a review device for a client which is no
   * admin, D-C2): the toast says so, and the row left out stays
   * selected. */
  it("says which selected rows the delete left out, keeping them selected", async () => {
    mocks.read.mockResolvedValue(ROWS);
    mocks.write.mockResolvedValue(ROWS.slice(0, 1));
    renderApp(<Example archives={false} />);
    const { confirm } = await deleteAll("Delete Devices");
    confirm();
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Deleted 1 of 2 devices: the other is out of your reach.",
          color: "yellow",
        }),
      ),
    );
    const selected = () =>
      screen
        .getAllByRole("checkbox", { name: "Select row" })
        .map((box) => (box as HTMLInputElement).checked);
    await waitFor(() => expect(selected()).toEqual([false, true]));
  });
});

/** A `List*` read as Core answers it: a 400 past its bounds on
 * `terms` (10 terms of at most 256 characters), else the rows whose
 * name holds every term. */
async function coreList(_type: string, params: unknown) {
  const terms = (params as { terms?: string[] }).terms ?? [];
  if (
    terms.length > 10 ||
    terms.some((term) => Array.from(term).length > 256)
  ) {
    throw Object.assign(new Error("400 Bad Request"), { status: 400 });
  }
  return ROWS.filter((row) => terms.every((term) => row.name.includes(term)));
}

describe("ListToolbar search", () => {
  it("searches past 10 terms with the first 10, as typed", async () => {
    mocks.read.mockImplementation(coreList);
    renderApp(<Example archives={false} />);
    await screen.findByText("certs");
    // Ten terms "configs" holds, then two more: Core takes the ten.
    const typed = "c o n f i g s co on fi zz yy";
    const input = screen.getByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: typed } });
    expect(input).toHaveValue("c o n f i g s co on fi ");
    // The search went through: not the old rows kept after a 400.
    await waitFor(() =>
      expect(screen.queryByText("certs")).not.toBeInTheDocument(),
    );
    expect(screen.getByText("configs")).toBeInTheDocument();
  });

  it("searches a term past 256 characters with its first 256", async () => {
    mocks.read.mockImplementation(coreList);
    renderApp(<Example archives={false} />);
    await screen.findByText("configs");
    const input = screen.getByPlaceholderText("search...");
    fireEvent.change(input, { target: { value: "x".repeat(300) } });
    expect(input).toHaveValue("x".repeat(256));
    await waitFor(() =>
      expect(mocks.read).toHaveBeenLastCalledWith(
        "ListDevices",
        expect.objectContaining({ terms: ["x".repeat(256)] }),
      ),
    );
    // Nothing matches: the rows of the unsearched table are gone.
    await waitFor(() =>
      expect(screen.queryByText("configs")).not.toBeInTheDocument(),
    );
  });
});

/** A list page over a read answering an object (ListSecrets: the
 * page beside the mappings it could not read). */
function ObjectExample() {
  const list = useEntityList({
    list: "ListSecrets",
    rows: (response) => response.secrets,
    tableKey: "object-example-table",
    batchDelete: "BatchDeleteSecrets",
    noun: { singular: "Secret" },
    archives: true,
  });
  return (
    <>
      <ListToolbar list={list} />
      <Text>Unread: {list.response?.unread_mappings?.length ?? 0}</Text>
      <DataTable
        {...list.table}
        columns={[{ header: "Name", accessorKey: "name" }]}
      />
    </>
  );
}

describe("useEntityList object answer", () => {
  it("takes the rows `rows` names, and hands the whole answer", async () => {
    mocks.read.mockResolvedValue({
      secrets: ROWS,
      unread_mappings: [{ mapping: "m1" }],
    });
    mocks.write.mockResolvedValue(ROWS);
    renderApp(<ObjectExample />);
    expect(await screen.findByText("certs")).toBeInTheDocument();
    expect(screen.getByText("Unread: 1")).toBeInTheDocument();
    const { confirm } = await deleteAll("Delete Secrets");
    confirm();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteSecrets", {
        ids: ["fs1", "fs2"],
      }),
    );
  });
});

describe("useEntityList refusal", () => {
  /** Eg. ListEncryptionKeys without `encryption_key:list`: no empty
   * table which reads as "there are none". */
  it("shows a refused listing as the refusal, never as No results", async () => {
    mocks.read.mockRejectedValue({
      status: 403,
      result: {
        error: "Permission denied: this needs the 'device:list' capability",
        trace: [],
      },
    });
    renderApp(<Example archives={false} />);
    expect(
      await screen.findByText(
        "Permission denied: this needs the 'device:list' capability",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText("No results")).not.toBeInTheDocument();
  });

  it("names the listing when the refusal says nothing", async () => {
    mocks.read.mockRejectedValue({ status: 502, result: {} });
    renderApp(<Example archives />);
    expect(
      await screen.findByText("Failed to list filesystems."),
    ).toBeInTheDocument();
    expect(screen.queryByText("No results")).not.toBeInTheDocument();
  });

  it("shows an empty listing as No results", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<Example archives={false} />);
    expect(await screen.findByText("No results")).toBeInTheDocument();
  });
});
