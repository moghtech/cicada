import React from "react";
import ReactDOM from "react-dom/client";
import { QueryClientProvider } from "@tanstack/react-query";
import { Router } from "@/router";
import { Notifications } from "@mantine/notifications";
import { setAuthUrl, setSupporterUrl, ThemeProvider } from "mogh_ui";
import { CICADA_BASE_URL } from "@/lib/base-url";
import { newQueryClient } from "@/lib/query-client";
import { purgeLegacyDrafts } from "@/lib/drafts";

import "@mantine/core/styles.css";
// ‼️ import notifications styles after core package styles
import "@mantine/notifications/styles.css";
import "@mantine/spotlight/styles.css";
// Import local css after to avoid mantine default body color flash.
import "./index.scss";
// Import mogh_ui scss
import "mogh_ui/index.scss";

const client = newQueryClient();

// Older versions kept drafts for whoever used the browser: drafts are
// the signed in user's now (`lib/drafts.ts`).
purgeLegacyDrafts();

setAuthUrl(CICADA_BASE_URL + "/auth");
setSupporterUrl(CICADA_BASE_URL + "/supporter");

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <QueryClientProvider client={client}>
      <ThemeProvider>
        <Router />
        <Notifications />
      </ThemeProvider>
    </QueryClientProvider>
  </React.StrictMode>,
);
