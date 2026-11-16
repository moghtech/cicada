import { keepPreviousData } from "@tanstack/react-query";
import {
  CredentialKeysTable,
  type CredentialKeyColumn,
  SortableHeader,
} from "mogh_ui";
import { TablePagination } from "@/components/pagination";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import CreateApiKey from "@/create/api-key";

/** The api key itself (`K_…_K`), sorted by the server. */
const KEY_COLUMN: CredentialKeyColumn<Types.ApiKeyRecord> = {
  header: ({ column }) => <SortableHeader column={column} title="Key" />,
  id: Types.ApiKeySortBy.Key,
  accessorKey: "key",
};

/** The profile page's api keys list: the current user's keys. */
export default function ApiKeyTable({ noBorder }: { noBorder?: boolean }) {
  const inv = useInvalidate();

  const list = useListPage({
    tableKey: "api-key-table-v2",
    sortKeys: Object.values(Types.ApiKeySortBy),
  });
  const { data } = useRead("ListApiKeys", list.params, {
    placeholderData: keepPreviousData,
  });

  // The api tokens table beside it shows each token's key by name,
  // and Core deletes a key's tokens with it (cascade): both writes
  // refresh it too.
  const { mutateAsync: update } = useWrite("UpdateApiKey", {
    onSuccess: () => {
      inv(["ListApiKeys"], ["ListApiTokens"]);
    },
  });

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteApiKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} api key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      // The dashboard counts api keys too.
      inv(["ListApiKeys"], ["ListApiTokens"], ["GetCounts"]);
    },
  });

  return (
    <CredentialKeysTable
      entity="Api Key"
      tableKey="api-key-table-v2"
      noBorder={noBorder}
      data={data}
      keyColumn={KEY_COLUMN}
      // Paged, sorted and searched by Core.
      sortBy={Types.ApiKeySortBy}
      tableSortProps={list.tableSortProps}
      selection={list.selectOptions.state}
      search={{ value: list.search, onSearch: list.setSearch }}
      toolbar={
        <TablePagination
          page={list.page}
          setPage={list.setPage}
          count={data?.length}
        />
      }
      update={update}
      onDelete={(ids) => batchDelete({ ids })}
      create={<CreateApiKey />}
    />
  );
}
