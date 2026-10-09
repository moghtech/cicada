import { useRead, useUser } from "@/lib/hooks";
import { capSearchChars } from "@/lib/search";
import { ICONS } from "@/lib/icons";
import {
  spotlight,
  SpotlightActionData,
  SpotlightActionGroupData,
} from "@mantine/spotlight";
import { Types } from "cicada_client";
import { LayoutDashboard } from "lucide-react";
import { useDebouncedValue } from "@mantine/hooks";
import { useCallback, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";

const ITEM_LIMIT = 7;

/** The fewest letters or digits in a row a search term needs: the
 * server ignores a term without such a run (its trigram index matches
 * nothing shorter, nor punctuation), so a query without one finds
 * nothing. */
export const MIN_SEARCH_TERM_LENGTH = 3;

/** A run of {@link MIN_SEARCH_TERM_LENGTH} letters or digits (Core's
 * `char::is_alphanumeric`: alphabetic or numeric). */
const SEARCHABLE_RUN = new RegExp(
  `[\\p{Alphabetic}\\p{N}]{${MIN_SEARCH_TERM_LENGTH},}`,
  "u",
);

/** Whether the server searches the query (Core's
 * `searchable_keyword`): a whitespace separated term holds a run of
 * {@link MIN_SEARCH_TERM_LENGTH} letters or digits. `---` or `a-b`
 * search nothing; `db_password` or `v1.2.3` do. */
export function searchable(query: string) {
  return query.split(/\s+/).some((term) => SEARCHABLE_RUN.test(term));
}

export function useOmniSearch(): {
  search: string;
  setSearch: (value: string) => void;
  actions: SpotlightActionGroupData[];
  /** A query too short to search: the list hints at the minimum. */
  tooShort: boolean;
} {
  const navigate = useNavigate();
  const nav = useCallback(
    (to: string) => {
      navigate(to);
      spotlight.close();
    },
    [navigate],
  );

  const [search, setSearchState] = useState("");
  // Never over Core's cap on the keyword (256 characters): typing
  // past it stops, as an input's maxLength would.
  const setSearch = useCallback(
    (value: string) => setSearchState(capSearchChars(value)),
    [],
  );
  const searchTerms = useMemo(
    () =>
      search
        .toLowerCase()
        .split(" ")
        .filter((term) => term),
    [search],
  );

  // Debounced like useListPage / useSelectorSearch, so a request
  // fires per pause rather than per keystroke, and never for a
  // query the server would not search.
  const [debounced] = useDebouncedValue(search, 200);
  const tooShort = !!search.trim() && !searchable(search);
  const { data: found } = useRead(
    "Search",
    {
      keyword: debounced,
    },
    { enabled: searchable(debounced) },
  );
  // Not the results of a longer query the debounce still holds.
  const data = tooShort ? undefined : found;

  // Names the found files' filesystems: read only while files were
  // found, not on every page the topbar is on.
  const filesystems = useRead(
    "ListFilesystems",
    { limit: 0 },
    { enabled: !!data?.nodes?.length },
  ).data;
  // The access pages (and their search categories) are admin only,
  // like the sidebar links.
  const isAdmin = useUser().data?.admin ?? false;

  const _actions = useMemo(() => {
    return [
      {
        group: "",
        actions: [
          {
            id: "Home",
            label: "Home",
            leftSection: <LayoutDashboard size="1.3rem" />,
            onClick: () => nav("/"),
          },
          {
            id: "Environments",
            label: "Environments",
            leftSection: <ICONS.Environment size="1.3rem" />,
            onClick: () => nav("/environments"),
          },
          {
            id: "Secret Providers",
            label: "Secret Providers",
            leftSection: <ICONS.SecretProvider size="1.3rem" />,
            onClick: () => nav("/secret-providers"),
          },
          {
            id: "Filesystems",
            label: "Filesystems",
            leftSection: <ICONS.Filesystem size="1.3rem" />,
            onClick: () => nav("/filesystems"),
          },
          {
            id: "File Providers",
            label: "File Providers",
            leftSection: <ICONS.FilesystemProvider size="1.3rem" />,
            onClick: () => nav("/filesystem-providers"),
          },
          {
            id: "Encryption",
            label: "Encryption Keys",
            leftSection: <ICONS.EncryptionKey size="1.3rem" />,
            onClick: () => nav("/encryption-keys"),
          },
          {
            id: "Key Providers",
            label: "Key Providers",
            leftSection: <ICONS.KeyProvider size="1.3rem" />,
            onClick: () => nav("/key-providers"),
          },
          isAdmin && {
            id: "Login",
            label: "Login",
            leftSection: <ICONS.LoginProvider size="1.3rem" />,
            onClick: () => nav("/logins"),
          },
          isAdmin && {
            id: "Users",
            label: "Users",
            leftSection: <ICONS.User size="1.3rem" />,
            onClick: () => nav("/users"),
          },
          isAdmin && {
            id: "Devices",
            label: "Devices",
            leftSection: <ICONS.Device size="1.3rem" />,
            onClick: () => nav("/devices"),
          },
          isAdmin && {
            id: "Onboarding Keys",
            label: "Onboarding Keys",
            leftSection: <ICONS.OnboardingKey size="1.3rem" />,
            onClick: () => nav("/onboarding-keys"),
          },
          isAdmin && {
            id: "Policies",
            label: "Policies",
            leftSection: <ICONS.Policy size="1.3rem" />,
            onClick: () => nav("/policies"),
          },
          isAdmin && {
            id: "Logs",
            label: "Logs",
            leftSection: <ICONS.Log size="1.3rem" />,
            onClick: () => nav("/logs"),
          },
          {
            id: "Archive",
            label: "Archive",
            leftSection: <ICONS.Archive size="1.3rem" />,
            onClick: () => nav("/archive"),
          },
          isAdmin && {
            id: "Supporter",
            label: "Supporter",
            leftSection: <ICONS.Supporter size="1.3rem" />,
            onClick: () => nav("/supporter"),
          },
          {
            id: "Profile",
            label: "Profile",
            leftSection: <ICONS.User size="1.3rem" />,
            onClick: () => nav("/profile"),
          },
        ].filter((item) => {
          if (!item) return;
          const label = item.label.toLowerCase();
          return (
            searchTerms.length === 0 ||
            searchTerms.every((term) => label.includes(term))
          );
        }) as SpotlightActionData[],
      },

      {
        group: "Filesystems",
        actions:
          data?.filesystems?.map((filesystem) => ({
            id: filesystem.id,
            label: filesystem.name,
            onClick: () => nav(`/filesystems/${filesystem.id}`),
            leftSection: <ICONS.Filesystem size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Files",
        actions:
          data?.nodes?.map((node) => ({
            id: node.id,
            label: node.name,
            onClick: () => nav(`/filesystems/${node.filesystem}/${node.inode}`),
            leftSection:
              node.kind === Types.NodeKind.Folder ? (
                <ICONS.Folder size="1.3rem" />
              ) : (
                <ICONS.File size="1.3rem" />
              ),
            description: `Filesystem: ${filesystems?.find((fs) => fs.id === node.filesystem)?.name}`,
          })) ?? [],
      },

      {
        group: "Environments",
        actions:
          data?.environments?.map((environment) => ({
            id: environment.id,
            label: environment.path ?? environment.name,
            onClick: () => nav(`/environments/${environment.id}`),
            leftSection: <ICONS.Environment size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Secrets",
        actions:
          data?.secrets?.map((secret) => ({
            id: secret.id,
            label: secret.name,
            // The environment's path tells apart the same name
            // defined at several levels of the tree.
            description: secret.environment_name
              ? `Environment: ${secret.environment_name}`
              : undefined,
            onClick: () => nav(`/secrets/${secret.id}`),
            leftSection: <ICONS.Secret size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Providers",
        actions:
          data?.secret_providers?.map((provider) => ({
            id: provider.id,
            label: provider.name,
            onClick: () => nav(`/secret-providers/${provider.id}`),
            leftSection: <ICONS.SecretProvider size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Mappings",
        actions:
          data?.secret_mappings?.map((mapping) => ({
            id: mapping.id,
            label: mapping.name,
            description: mapping.environment_name
              ? `Environment: ${mapping.environment_name}`
              : undefined,
            onClick: () => nav(`/secret-mappings/${mapping.id}`),
            leftSection: <ICONS.SecretMapping size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "File Providers",
        actions:
          data?.filesystem_providers?.map((provider) => ({
            id: provider.id,
            label: provider.name,
            onClick: () => nav(`/filesystem-providers/${provider.id}`),
            leftSection: <ICONS.FilesystemProvider size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Encryption",
        actions:
          data?.encryption_keys?.map((encryptionKey) => ({
            id: encryptionKey.id,
            label: encryptionKey.name,
            onClick: () => nav(`/encryption-keys/${encryptionKey.id}`),
            leftSection: <ICONS.EncryptionKey size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Key Providers",
        actions:
          data?.key_providers?.map((provider) => ({
            id: provider.id,
            label: provider.name,
            onClick: () => nav(`/key-providers/${provider.id}`),
            leftSection: <ICONS.KeyProvider size="1.3rem" />,
          })) ?? [],
      },

      // The admin only categories: the server returns them empty
      // for everyone else.
      {
        group: "Devices",
        actions:
          data?.devices?.map((device) => ({
            id: device.id,
            label: device.name,
            onClick: () => nav(`/devices/${device.id}`),
            leftSection: <ICONS.Device size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Onboarding Keys",
        actions:
          data?.onboarding_keys?.map((key) => ({
            id: key.id,
            label: key.name,
            onClick: () => nav(`/onboarding-keys/${key.id}`),
            leftSection: <ICONS.OnboardingKey size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Policies",
        actions:
          data?.policies?.map((policy) => ({
            id: policy.id,
            label: policy.name,
            onClick: () => nav(`/policies/${policy.id}`),
            leftSection: <ICONS.Policy size="1.3rem" />,
          })) ?? [],
      },

      {
        group: "Users",
        actions:
          data?.users?.map((user) => ({
            id: user.id,
            label: user.username,
            onClick: () => nav(`/users/${user.id}`),
            leftSection: <ICONS.User size="1.3rem" />,
          })) ?? [],
      },
    ];
  }, [data, filesystems, isAdmin, nav, searchTerms]);

  // LIMIT the action count for performance.
  let count = 0;
  const actions: SpotlightActionGroupData[] = [];
  for (const group of _actions) {
    const groupActions = [];
    for (const action of group.actions) {
      groupActions.push(action);
      count += 1;
      if (count >= ITEM_LIMIT) {
        break;
      }
    }
    if (groupActions.length) {
      actions.push({ group: group.group, actions: groupActions });
    }
    if (count >= ITEM_LIMIT) {
      break;
    }
  }

  return {
    search,
    setSearch,
    actions,
    tooShort,
  };
}
