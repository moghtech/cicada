import { useRead, useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { FancyCard, Page } from "mogh_ui";
import { Group, SimpleGrid, Text } from "@mantine/core";
import { Link } from "react-router-dom";
import { type LucideIcon } from "lucide-react";

export default function HomePage() {
  useSetTitle(undefined);

  const { data: counts } = useRead("GetCounts", {});

  const sections: {
    title: string;
    icon: LucideIcon;
    path: string;
    count: number | undefined;
    description: string;
  }[] = [
    {
      title: "Filesystems",
      icon: ICONS.Filesystem,
      path: "/filesystems",
      count: counts?.filesystems,
      description: "Manage filesystems and browse files",
    },
    {
      title: "Secrets",
      icon: ICONS.Secret,
      path: "/secrets",
      count: counts?.secrets,
      description: "Manage encrypted secrets",
    },
    {
      title: "Secret Providers",
      icon: ICONS.SecretProvider,
      path: "/secret-providers",
      count: counts?.secret_providers,
      description: "Resolve secrets from external managers",
    },
    {
      title: "Filesystem Providers",
      icon: ICONS.FilesystemProvider,
      path: "/filesystem-providers",
      count: counts?.filesystem_providers,
      description: "Sync filesystems from git repositories",
    },
    {
      title: "Encryption Keys",
      icon: ICONS.EncryptionKey,
      path: "/encryption-keys",
      count: counts?.encryption_keys,
      description: "Manage encryption keys",
    },
    {
      title: "Access",
      icon: ICONS.Access,
      path: "/access",
      count: undefined,
      description: "Users, devices, onboarding keys, and policies",
    },
  ];

  return (
    <Page title="Dashboard" icon={ICONS.Info}>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        {sections.map((section) => (
          <FancyCard
            key={section.path}
            renderRoot={(props) => <Link to={section.path} {...props} />}
            p="md"
            bdrs="md"
          >
            <Group mb="6" gap="sm">
              <section.icon size="1.4rem" />
              <Text fw={600} size="lg">
                {section.title}
              </Text>
              {section.count !== undefined && (
                <Text c="dimmed" size="sm" ml="auto">
                  {section.count}
                </Text>
              )}
            </Group>
            <Text c="dimmed" size="sm">
              {section.description}
            </Text>
          </FancyCard>
        ))}
      </SimpleGrid>
    </Page>
  );
}
