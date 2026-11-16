import { useRead } from "@/lib/hooks";
import { holds, mayOpen, useMyAccess } from "@/lib/access";
import { openSettingsTabs, settingsPath } from "@/lib/settings";
import { capSearchChars } from "@/lib/search";
import { ICONS } from "@/lib/icons";
import { kindLabel } from "@/kinds/provider";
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
  /** A query the client may not search (no `search:read`): only the
   * pages match it. */
  searchDenied: boolean;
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
  // The search takes `search:read`; the pages match without it.
  const access = useMyAccess();
  const canSearch = holds(access, "search:read");
  const searchDenied = !canSearch && !!search.trim() && !tooShort;
  const { data: found } = useRead(
    "Search",
    {
      keyword: debounced,
    },
    { enabled: canSearch && searchable(debounced) },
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
  // The content and access pages show as the sidebar links do, and
  // the settings tabs as the Settings page shows them: each to the
  // clients holding what its listing takes. Their search categories
  // come back empty to the others.
  const page = (requires: Parameters<typeof mayOpen>[1]) =>
    mayOpen(access, requires);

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
          page("environment:list") && {
            id: "Environments",
            label: "Environments",
            leftSection: <ICONS.Environment size="1.3rem" />,
            onClick: () => nav("/environments"),
          },
          page("filesystem:list") && {
            id: "Filesystems",
            label: "Filesystems",
            leftSection: <ICONS.Filesystem size="1.3rem" />,
            onClick: () => nav("/filesystems"),
          },
          page("encryption_key:list") && {
            id: "Encryption",
            label: "Encryption Keys",
            leftSection: <ICONS.EncryptionKey size="1.3rem" />,
            onClick: () => nav("/encryption-keys"),
          },
          page("user:read") && {
            id: "Users",
            label: "Users",
            leftSection: <ICONS.User size="1.3rem" />,
            onClick: () => nav("/users"),
          },
          page("device:list") && {
            id: "Devices",
            label: "Devices",
            leftSection: <ICONS.Device size="1.3rem" />,
            onClick: () => nav("/devices"),
          },
          page("onboarding_key:list") && {
            id: "Onboarding Keys",
            label: "Onboarding Keys",
            leftSection: <ICONS.OnboardingKey size="1.3rem" />,
            onClick: () => nav("/onboarding-keys"),
          },
          page("policy:read") && {
            id: "Policies",
            label: "Policies",
            leftSection: <ICONS.Policy size="1.3rem" />,
            onClick: () => nav("/policies"),
          },
          page("role:read") && {
            id: "Roles",
            label: "Roles",
            leftSection: <ICONS.Role size="1.3rem" />,
            onClick: () => nav("/roles"),
          },
          page("log:read") && {
            id: "Logs",
            label: "Logs",
            leftSection: <ICONS.Log size="1.3rem" />,
            onClick: () => nav("/logs"),
          },
          page("archive:list") && {
            id: "Archive",
            label: "Archive",
            leftSection: <ICONS.Archive size="1.3rem" />,
            onClick: () => nav("/archive"),
          },
          openSettingsTabs(access).length > 0 && {
            id: "Settings",
            label: "Settings",
            leftSection: <ICONS.Settings size="1.3rem" />,
            onClick: () => nav("/settings"),
          },
          // Each settings tab by its own name too.
          ...openSettingsTabs(access).map(({ view, label, icon: Icon }) => ({
            id: label,
            label,
            leftSection: <Icon size="1.3rem" />,
            onClick: () => nav(settingsPath(view)),
          })),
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
          data?.nodes?.map((node) => {
            // Unknown while the listing loads, or for good when it
            // fails or leaves the filesystem out: no description then.
            const filesystem = filesystems?.find(
              (fs) => fs.id === node.filesystem,
            )?.name;
            return {
              id: node.id,
              label: node.name,
              onClick: () =>
                nav(`/filesystems/${node.filesystem}/${node.inode}`),
              leftSection:
                node.kind === Types.NodeKind.Folder ? (
                  <ICONS.Folder size="1.3rem" />
                ) : (
                  <ICONS.File size="1.3rem" />
                ),
              description: filesystem ? `Filesystem: ${filesystem}` : undefined,
            };
          }) ?? [],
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
        group: "Providers",
        actions:
          data?.providers?.map((provider) => ({
            id: provider.id,
            label: provider.name,
            description: kindLabel(provider.kind),
            onClick: () => nav(`/providers/${provider.id}`),
            leftSection: <ICONS.Provider size="1.3rem" />,
          })) ?? [],
      },

      // The access categories: the server returns them empty to the
      // clients without their listing's capability.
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
  }, [data, filesystems, access, nav, searchTerms]);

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
    searchDenied,
  };
}
