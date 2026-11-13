import NotFound from "@/components/not-found";
import { useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import {
  openSettingsTabs,
  SETTINGS_TABS,
  settingsPath,
  type SettingsView,
} from "@/lib/settings";
import { Center, Loader } from "@mantine/core";
import { MobileFriendlyTabs, Page } from "mogh_ui";
import type { ReactNode } from "react";
import { useNavigate, useParams } from "react-router-dom";
import SettingsLogin from "./login";
import SettingsProviders from "./providers";
import SettingsSupporter from "./supporter";

const CONTENT: Record<SettingsView, () => ReactNode> = {
  providers: SettingsProviders,
  login: SettingsLogin,
  supporter: SettingsSupporter,
};

/**
 * The Settings page: one tab per settings area, each shown to the
 * clients holding what it takes (`SETTINGS_TABS`). The tab is the
 * url's (`/settings/<view>`), so a link opens one directly, and
 * `/settings` itself opens the first tab the client may open.
 *
 * A tab the client may not open 404s like a page of its own (and so
 * does the whole page for a client who may open none): its content
 * is never mounted, so none of its requests are made. While
 * `GetMyAccess` is on its way, a tab it may grant waits rather than
 * 404s.
 */
export default function Settings() {
  const access = useMyAccess();
  const nav = useNavigate();
  const { view } = useParams();

  const open = openSettingsTabs(access);
  const tab = view ? SETTINGS_TABS.find((tab) => tab.view === view) : open[0];

  if (!tab || !open.some((openTab) => openTab.view === tab.view)) {
    // No capability grants an admin's tab, and none an unknown one.
    const mayBeGranted = view ? !!tab && tab.requires !== "admin" : true;
    if (!access.loaded && mayBeGranted) {
      return (
        <Center mt="30vh">
          <Loader size="xl" />
        </Center>
      );
    }
    return <NotFound />;
  }

  return (
    <Page title="Settings" icon={ICONS.Settings}>
      <MobileFriendlyTabs
        value={tab.view}
        onValueChange={(view) => nav(settingsPath(view as SettingsView))}
        tabsProps={{ color: "green" }}
        // Only the tabs the client may open: the content of another
        // is never built.
        tabs={open.map(({ view, label, icon }) => {
          const Content = CONTENT[view];
          return { value: view, label, icon, content: <Content /> };
        })}
      />
    </Page>
  );
}
