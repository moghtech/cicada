import { ActionIcon, Badge, Button, Group, Switch, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { Spotlight, spotlight } from "@mantine/spotlight";
import { MIN_SEARCH_TERM_LENGTH, useOmniSearch } from "./hooks";
import { ICONS } from "@/lib/icons";
import { useShiftKeyListener } from "mogh_ui";
import classes from "./index.module.scss";

/** The buttons opening the search: an icon below the lg breakpoint,
 * the labelled button above. The search itself is
 * [OmniSearchSpotlight], mounted once. */
export default function OmniSearch() {
  return (
    <>
      <ActionIcon
        variant="subtle"
        onClick={() => spotlight.open()}
        hiddenFrom="lg"
        size="xl"
        aria-label="Search"
      >
        <ICONS.Search size="1.3rem" />
      </ActionIcon>

      <Button
        justify="space-between"
        rightSection={
          <Badge color="accent.9" tt="lowercase" style={{ cursor: "pointer" }}>
            shift + s
          </Badge>
        }
        onClick={() => spotlight.open()}
        w={{ lg: 230, xl: 300, xl4: 400 }}
        visibleFrom="lg"
      >
        <Group>
          <ICONS.Search size="1rem" />
          Search
        </Group>
      </Button>
    </>
  );
}

/** The search (and its shift + S shortcut). Mount it once: every
 * Spotlight follows Mantine's one default store, so a second would
 * open with the first, stacked under it. */
export function OmniSearchSpotlight() {
  const { search, setSearch, actions, tooShort, searchDenied } =
    useOmniSearch();
  useShiftKeyListener("S", () => spotlight.open());
  // Whether closing the search empties its query, remembered per
  // browser.
  const [clearOnClose, setClearOnClose] = useLocalStorage({
    key: "omnisearch.clearOnClose",
    defaultValue: true,
  });
  return (
    <Spotlight.Root
      query={search}
      onQueryChange={setSearch}
      clearQueryOnClose={clearOnClose}
      radius="sm"
    >
      <Spotlight.Search
        leftSection={<ICONS.Search size="1.3rem" />}
        placeholder="search..."
      />
      <Group justify="flex-end" p="0.5rem 1rem">
        <Switch
          label="Clear on close"
          labelPosition="left"
          checked={clearOnClose}
          onChange={(e) => setClearOnClose(e.currentTarget.checked)}
        />
      </Group>
      <Spotlight.ActionsList>
        {tooShort && (
          <Text c="dimmed" size="sm" px="md" py="xs">
            Type at least {MIN_SEARCH_TERM_LENGTH} letters or digits in a row to
            search.
          </Text>
        )}
        {searchDenied && (
          <Text c="dimmed" size="sm" px="md" py="xs">
            Searching the resources takes search:read: only the pages match.
          </Text>
        )}
        {actions.map((group) => (
          <Spotlight.ActionsGroup key={group.group} label={group.group}>
            {group.actions.map((action) => (
              <Spotlight.Action
                key={action.id}
                className={classes["spotlight-action"]}
                {...action}
              />
            ))}
          </Spotlight.ActionsGroup>
        ))}
        {actions.length === 0 && !tooShort && (
          <Spotlight.Empty>Nothing found...</Spotlight.Empty>
        )}
      </Spotlight.ActionsList>
    </Spotlight.Root>
  );
}
