import { mayOpen, type PageRequirement, useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { openSettingsTabs } from "@/lib/settings";
import { Button, ButtonProps, Divider, ScrollArea, Stack } from "@mantine/core";
import { Fragment, ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";

interface SidebarPage {
  label: string;
  to: string;
  icon: (props: { size: string }) => ReactNode;
  /** The roots (first path segments) of the pages reached from
   * this one, which keep its link selected. */
  children?: string[];
}

/** The dashboard, shown to every client. */
const DASHBOARD_PAGE: SidebarPage = {
  label: "Dashboard",
  to: "/",
  icon: ICONS.Dashboard,
};

/** The content pages (environments, filesystems, keys), each shown
 * to the clients holding what its listing takes. */
const CONTENT_PAGES: (SidebarPage & { requires: PageRequirement })[] = [
  {
    label: "Environments",
    to: "/environments",
    icon: ICONS.Environment,
    children: ["/secrets", "/secret-mappings"],
    requires: "environment:list",
  },
  {
    label: "Filesystems",
    to: "/filesystems",
    icon: ICONS.Filesystem,
    requires: "filesystem:list",
  },
  {
    label: "Encryption Keys",
    to: "/encryption-keys",
    icon: ICONS.EncryptionKey,
    requires: "encryption_key:list",
  },
];

/** The access pages, each shown to the clients holding what its
 * listing takes. */
const ACCESS_PAGES: (SidebarPage & { requires: PageRequirement })[] = [
  { label: "Users", to: "/users", icon: ICONS.User, requires: "user:read" },
  {
    label: "Devices",
    to: "/devices",
    icon: ICONS.Device,
    requires: "device:list",
  },
  {
    label: "Onboard",
    to: "/onboarding-keys",
    icon: ICONS.OnboardingKey,
    requires: "onboarding_key:list",
  },
  {
    label: "Policies",
    to: "/policies",
    icon: ICONS.Policy,
    requires: "policy:read",
  },
  { label: "Roles", to: "/roles", icon: ICONS.Role, requires: "role:read" },
  { label: "Logs", to: "/logs", icon: ICONS.Log, requires: "log:read" },
];

const ARCHIVE_PAGE: SidebarPage = {
  label: "Archive",
  to: "/archive",
  icon: ICONS.Archive,
};

/** The Settings page, shown to the clients who may open one of its
 * tabs (`SETTINGS_TABS`). The pages of the entities its tabs list
 * keep it selected. */
const SETTINGS_PAGE: SidebarPage = {
  label: "Settings",
  to: "/settings",
  icon: ICONS.Settings,
  children: ["/providers", "/login-providers", "/trusted-issuers"],
};

export default function Sidebar({ close }: { close: () => void }) {
  const access = useMyAccess();
  const { pathname } = useLocation();

  // "/environments/prod" => "/environments", "/" => "/"
  const root = "/" + pathname.split("/")[1];
  const opens = (page: { requires: PageRequirement }) =>
    mayOpen(access, page.requires);
  // The last group: the archive and the settings.
  const lastPages = [
    ...(mayOpen(access, "archive:list") ? [ARCHIVE_PAGE] : []),
    ...(openSettingsTabs(access).length ? [SETTINGS_PAGE] : []),
  ];
  // One link per page, in groups split by dividers: the dashboard,
  // the content, the access pages, then the archive and settings.
  const groups = [
    [DASHBOARD_PAGE],
    CONTENT_PAGES.filter(opens),
    ACCESS_PAGES.filter(opens),
    lastPages,
  ].filter((pages) => pages.length);

  return (
    <Stack
      justify="space-between"
      gap="md"
      h="96%"
      m="xl"
      mt="24"
      mb="24"
      mr="md"
    >
      {/* TOP AREA (scrolling) */}
      <ScrollArea scrollbars="y">
        <Stack gap="0.15rem" mr="md">
          {groups.map((pages, i) => (
            <Fragment key={pages[0].to}>
              {i > 0 && <Divider my="xs" />}
              {pages.map((page) => (
                <SidebarLink
                  key={page.to}
                  selected={root === page.to || !!page.children?.includes(root)}
                  to={page.to}
                  icon={page.icon}
                  close={close}
                >
                  {page.label}
                </SidebarLink>
              ))}
            </Fragment>
          ))}
        </Stack>
      </ScrollArea>

      {/* BOTTOM AREA */}
      <Stack gap="0.15rem" mr="md"></Stack>
    </Stack>
  );
}

function SidebarLink({
  to,
  children,
  selected,
  icon: Icon,
  close,
  unselectedVariant,
}: {
  to: string;
  children: ReactNode;
  selected: boolean;
  icon: (props: { size: string }) => ReactNode;
  close: () => void;
  unselectedVariant?: ButtonProps["variant"];
}) {
  return (
    <Button
      component={Link}
      to={to}
      onClick={close}
      variant={selected ? "default" : (unselectedVariant ?? "subtle")}
      leftSection={<Icon size="1rem" />}
      className="hover-underline"
      justify="flex-start"
      fullWidth
    >
      {children}
    </Button>
  );
}
