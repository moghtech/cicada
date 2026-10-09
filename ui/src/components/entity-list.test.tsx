import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { DataTable } from "mogh_ui";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  batchDeleteMessage,
  countOf,
  ListToolbar,
  useEntityList,
} from "./entity-list";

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
    mocks.write.mockResolvedValue(ROWS.slice(0, 1));
    renderApp(<Example archives={false} />);
    const { dialog, confirm } = await deleteAll("Delete Devices");
    expect(
      within(dialog).getByText("This cannot be undone."),
    ).toBeInTheDocument();
    confirm();
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: "Deleted 1 device." }),
      ),
    );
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
