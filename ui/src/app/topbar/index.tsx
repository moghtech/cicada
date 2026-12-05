import { AppShell, Box, Burger, Center, Flex, Group } from "@mantine/core";
import {
  SupporterBadge,
  SupporterHomeButton,
  ThemeToggle,
  useSupporterBrand,
} from "mogh_ui";
import UserDropdown from "./user-dropdown";
import TopbarNotifications from "./notifications";
import { CICADA_BASE_URL } from "@/lib/base-url";
import { useRead } from "@/lib/hooks";
import { SUPPORTER_APP, SUPPORTER_ROOT_KEYS } from "@/lib/supporter";
import TopbarLink from "./link";
import OmniSearch, { OmniSearchSpotlight } from "./omni-search";

/** Cicada's logo on the home button (32 pixels high, the button's
 * default). */
const LOGO = <img src="/mogh-512x512.png" width={32} alt="moghtech" />;

const SUPPORTED_TEXT = "Thank you for supporting Cicada.";
const UNSUPPORTED_TEXT =
  "Cicada is free and open source software. Supporters fund continued development.";

export default function Topbar({
  opened,
  toggle,
}: {
  opened: boolean;
  toggle: () => void;
}) {
  const version = useRead("GetVersion", {}, { refetchInterval: 30_000 }).data
    ?.version;
  // The supporter key in use, verified in the browser once per page
  // load against the date of this build, and the branding of an
  // organization's key: its icon on the badge, or its icon and name
  // in place of the CICADA home button (`homeBrand`). An icon which
  // includes the name shows alone (`hideName`).
  const { supporter, branding, homeBrand } = useSupporterBrand({
    app: SUPPORTER_APP,
    releaseDate: __RELEASE_DATE__,
    rootKeys: SUPPORTER_ROOT_KEYS,
  });
  return (
    <AppShell.Header
      // With the search in the middle (lg), the two sides share the
      // room next to it equally, which centers it. A right side which
      // needs more than its share (the supporter badge, a long
      // username) takes it from the left, and the search moves over
      // instead of being covered. Without it, the left side has all
      // the room the right side leaves.
      renderRoot={(props) => <Flex align="center" gap="md" {...props} />}
      style={(theme) => ({
        borderColor: theme.colors["accent-border"][1],
      })}
      bg="accent.1"
      pl="1.3rem"
      pr="2rem"
      py="0rem"
    >
      {/** LEFT AREA */}
      <Group gap="xs" wrap="nowrap" miw={0} flex="1 1 0">
        <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" />

        {/* Cicada's home button, or in its place the brand of a
            supporting organization's key (mogh_ui's rules: its icon
            at the height the branding sets, its name in capitals or
            hidden as the branding says). */}
        <SupporterHomeButton
          compact
          brand={homeBrand}
          wordmark="CICADA"
          logo={LOGO}
          hiddenFrom="md"
        />
        <SupporterHomeButton
          brand={homeBrand}
          wordmark="CICADA"
          logo={LOGO}
          visibleFrom="md"
        />

        <SupporterBadge
          ml="26px"
          supporter={supporter}
          branding={branding}
          supportedText={SUPPORTED_TEXT}
          unsupportedText={UNSUPPORTED_TEXT}
          visibleFrom="sm"
        />
      </Group>

      {/** OMNI SEARCH: a button per breakpoint, one search. */}
      <Center visibleFrom="lg">
        <OmniSearch />
      </Center>
      <OmniSearchSpotlight />

      {/** RIGHT AREA */}
      <Group
        gap="0"
        wrap="nowrap"
        justify="flex-end"
        miw="max-content"
        flex={{ base: "0 0 auto", lg: "1 1 0" }}
      >
        <Box hiddenFrom="lg">
          <OmniSearch />
        </Box>
        {/* Core's api docs: on Core, which in dev isn't this origin. */}
        <TopbarLink to={`${CICADA_BASE_URL}/docs`}>API</TopbarLink>
        <TopbarLink to="https://docs.mogh.tech/cicada/docs/intro">
          Docs
        </TopbarLink>
        {version && (
          <TopbarLink to="https://github.com/moghtech/cicada/releases">
            v{version}
          </TopbarLink>
        )}
        <TopbarNotifications />
        <ThemeToggle />
        <UserDropdown />
      </Group>
    </AppShell.Header>
  );
}
