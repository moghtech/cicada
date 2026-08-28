import FilesystemTree from "@/components/filesystem-tree";
import { useRead, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Button,
  ButtonProps,
  Divider,
  Group,
  ScrollArea,
  Stack,
  Text,
} from "@mantine/core";
import { filterBySplit, SearchInput } from "mogh_ui";
import { ReactNode, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

export default function Sidebar({ close }: { close: () => void }) {
  const isAdmin = useUser().data?.admin ?? false;

  const accessPage =
    location.pathname.startsWith("/access") ||
    location.pathname.startsWith("/users") ||
    location.pathname.startsWith("/devices") ||
    location.pathname.startsWith("/onboarding-keys") ||
    location.pathname.startsWith("/policies");
  const encryptionPage = location.pathname.startsWith("/encryption-keys");
  const secretPage = location.pathname.startsWith("/secrets");
  const providerPage = location.pathname.startsWith("/secret-providers");
  const filesystemProviderPage = location.pathname.startsWith(
    "/filesystem-providers",
  );
  const filesystemPage = location.pathname.startsWith("/filesystems");
  const archivePage = location.pathname.startsWith("/archive");
  const logsPage = location.pathname.startsWith("/logs");
  const { filesystem: selectedFilesystem, inode: _selectedInode } =
    useParams() as {
      filesystem?: string;
      inode?: string;
    };

  const [search, setSearch] = useState("");
  const filesystems = useRead("ListFilesystems", { limit: 0 }).data;
  const filteredFs = useMemo(
    () => filterBySplit(filesystems, search, (fs) => fs.name),
    [search, filesystems],
  );

  const nSelectedInode = _selectedInode ? Number(_selectedInode) : undefined;
  const selectedInode = nSelectedInode ? nSelectedInode : undefined;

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
      <ScrollArea>
        <Stack gap="0.15rem" mr="md">
          <SidebarLink
            selected={filesystemPage}
            to="/filesystems"
            icon={ICONS.Filesystem}
            close={close}
          >
            Filesystems
          </SidebarLink>
          <SidebarLink
            selected={secretPage}
            to="/secrets"
            icon={ICONS.Secret}
            close={close}
          >
            Secrets
          </SidebarLink>
          <SidebarLink
            selected={providerPage}
            to="/secret-providers"
            icon={ICONS.SecretProvider}
            close={close}
          >
            Providers
          </SidebarLink>
          <SidebarLink
            selected={filesystemProviderPage}
            to="/filesystem-providers"
            icon={ICONS.FilesystemProvider}
            close={close}
          >
            File Providers
          </SidebarLink>
          <SidebarLink
            selected={encryptionPage}
            to="/encryption-keys"
            icon={ICONS.EncryptionKey}
            close={close}
          >
            Encryption
          </SidebarLink>
          {isAdmin && (
            <SidebarLink
              selected={accessPage}
              to="/access"
              icon={ICONS.Access}
              close={close}
            >
              Access
            </SidebarLink>
          )}
          {isAdmin && (
            <SidebarLink
              selected={logsPage}
              to="/logs"
              icon={ICONS.Log}
              close={close}
            >
              Logs
            </SidebarLink>
          )}

          <Divider
            label={
              <Group gap="sm" opacity={0.7} wrap="nowrap">
                <ICONS.Folder size="1rem" />
                <Text>Filesystems</Text>
              </Group>
            }
          />

          <SearchInput
            value={search}
            onSearch={setSearch}
            w="100%"
            mt="0.2rem"
            mb="0.2rem"
          />

          {filteredFs?.map((filesystem) => (
            <FilesystemTree
              key={filesystem.id}
              filesystem={filesystem.id}
              selectedFilesystem={selectedFilesystem}
              selectedInode={selectedInode}
            />
          ))}
        </Stack>
      </ScrollArea>

      {/* BOTTOM AREA */}
      <Stack gap="0.15rem" mr="md">
        <SidebarLink
          selected={archivePage}
          to="/archive"
          icon={ICONS.Archive}
          close={close}
          unselectedVariant="outline"
        >
          Archive
        </SidebarLink>
      </Stack>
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
