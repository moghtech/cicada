import { useUser } from "@/lib/hooks";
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

/** One link per page, in groups split by dividers. */
const PAGES: SidebarPage[][] = [
  [{ label: "Dashboard", to: "/", icon: ICONS.Dashboard }],
  [
    {
      label: "Environments",
      to: "/environments",
      icon: ICONS.Environment,
      children: ["/secrets", "/secret-mappings"],
    },
    {
      label: "Secret Providers",
      to: "/secret-providers",
      icon: ICONS.SecretProvider,
    },
  ],
  [
    { label: "Filesystems", to: "/filesystems", icon: ICONS.Filesystem },
    {
      label: "File Providers",
      to: "/filesystem-providers",
      icon: ICONS.FilesystemProvider,
    },
  ],
  [
    {
      label: "Encryption Keys",
      to: "/encryption-keys",
      icon: ICONS.EncryptionKey,
    },
    { label: "Key Providers", to: "/key-providers", icon: ICONS.KeyProvider },
  ],
];

/** The access pages list admin-only resources (the router 404s
 * them for everyone else). */
const ADMIN_PAGES: SidebarPage[] = [
  { label: "Users", to: "/users", icon: ICONS.User },
  {
    label: "Login",
    to: "/logins",
    icon: ICONS.LoginProvider,
    children: ["/login-providers", "/trusted-issuers"],
  },
  { label: "Devices", to: "/devices", icon: ICONS.Device },
  {
    label: "Onboard",
    to: "/onboarding-keys",
    icon: ICONS.OnboardingKey,
  },
  { label: "Policies", to: "/policies", icon: ICONS.Policy },
  { label: "Logs", to: "/logs", icon: ICONS.Log },
];

export default function Sidebar({ close }: { close: () => void }) {
  const isAdmin = useUser().data?.admin ?? false;
  const { pathname } = useLocation();

  // "/environments/prod" => "/environments", "/" => "/"
  const root = "/" + pathname.split("/")[1];
  const groups = isAdmin ? [...PAGES, ADMIN_PAGES] : PAGES;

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
          <Divider my="xs" />
          <SidebarLink
            selected={root === "/archive"}
            to="/archive"
            icon={ICONS.Archive}
            close={close}
          >
            Archive
          </SidebarLink>
          {isAdmin && (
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
