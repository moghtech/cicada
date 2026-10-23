import { holds, holdsArea, type MyAccess, useMyAccess } from "@/lib/access";
import type { AreaName, CapabilityName } from "@/lib/capabilities";
import { ICONS } from "@/lib/icons";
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

/** One link per page, in groups split by dividers: the content
 * (environments, filesystems, keys), then the providers backing it. */
const PAGES: SidebarPage[][] = [
  [{ label: "Dashboard", to: "/", icon: ICONS.Dashboard }],
  [
    {
      label: "Environments",
      to: "/environments",
      icon: ICONS.Environment,
      children: ["/secrets", "/secret-mappings"],
    },
    { label: "Filesystems", to: "/filesystems", icon: ICONS.Filesystem },
    {
      label: "Encryption Keys",
      to: "/encryption-keys",
      icon: ICONS.EncryptionKey,
    },
  ],
  [{ label: "Providers", to: "/providers", icon: ICONS.Provider }],
];

/** What a page takes: the capability its listing needs, any
 * capability of an area (`{ area }`: the device and onboarding key
 * listings, which any of theirs opens), or an admin (the admin-only
 * pages: login providers, trusted issuers, the supporter key). */
export type PageRequirement = CapabilityName | { area: AreaName } | "admin";

/** Whether the client may open a page requiring `requires`. The
 * router 404s the others, and the sidebar and the search leave them
 * out. */
export function mayOpen(access: MyAccess, requires: PageRequirement) {
  if (requires === "admin") return access.admin;
  if (typeof requires === "object") return holdsArea(access, requires.area);
  return holds(access, requires);
}

/** The access pages, each shown to the clients holding what its
 * listing takes. */
const ACCESS_PAGES: (SidebarPage & { requires: PageRequirement })[] = [
  { label: "Users", to: "/users", icon: ICONS.User, requires: "user:read" },
  {
    label: "Login",
    to: "/logins",
    icon: ICONS.LoginProvider,
    children: ["/login-providers", "/trusted-issuers"],
    requires: "admin",
  },
  {
    label: "Devices",
    to: "/devices",
    icon: ICONS.Device,
    requires: { area: "device" },
  },
  {
    label: "Onboard",
    to: "/onboarding-keys",
    icon: ICONS.OnboardingKey,
    requires: { area: "onboarding_key" },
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

export default function Sidebar({ close }: { close: () => void }) {
  const access = useMyAccess();
  const { pathname } = useLocation();

  // "/environments/prod" => "/environments", "/" => "/"
  const root = "/" + pathname.split("/")[1];
  const accessPages = ACCESS_PAGES.filter((page) =>
    mayOpen(access, page.requires),
  );
  const groups = accessPages.length ? [...PAGES, accessPages] : PAGES;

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
          {mayOpen(access, "archive:list") && (
            <>
              <Divider my="xs" />
              <SidebarLink
                selected={root === "/archive"}
                to="/archive"
                icon={ICONS.Archive}
                close={close}
              >
                Archive
              </SidebarLink>
            </>
          )}
          {mayOpen(access, "admin") && (
            <SidebarLink
              selected={root === "/supporter"}
              to="/supporter"
              icon={ICONS.Supporter}
              close={close}
            >
              Supporter
            </SidebarLink>
          )}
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
