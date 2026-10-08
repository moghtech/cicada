import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render } from "@testing-library/react";
import type { ReactNode } from "react";
import {
  MemoryRouter,
  Route,
  Routes,
  useNavigate,
  type NavigateFunction,
} from "react-router-dom";

/**
 * The browser APIs Mantine uses that jsdom lacks. Call once per
 * component test file (eg. in `beforeAll`).
 */
export function installDomShims() {
  window.matchMedia ??= ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  Element.prototype.scrollIntoView ??= () => {};
  // An autosizing Textarea resizes once the web fonts load.
  if (!document.fonts) {
    Object.defineProperty(document, "fonts", {
      configurable: true,
      value: { addEventListener: () => {}, removeEventListener: () => {} },
    });
  }
}

/**
 * Renders `ui` as the app does (a fresh query client without
 * retries, Mantine in test mode: no transitions, no portals), at
 * `at` on a router where `path` routes to it.
 *
 * The component's reads go through `cicada_client`, which the test
 * file mocks.
 *
 * `navigate` moves the router as a link (or the omni search) would:
 * a location matching the same `path` keeps the routed element, as
 * the app's routes do for another entity of the same type.
 */
export function renderApp(
  ui: ReactNode,
  { path = "/", at = "/" }: { path?: string; at?: string } = {},
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  let navigateTo: NavigateFunction | undefined;
  const CaptureNavigate = () => {
    navigateTo = useNavigate();
    return null;
  };
  const result = render(
    <QueryClientProvider client={client}>
      <MantineProvider env="test">
        <MemoryRouter initialEntries={[at]}>
          <CaptureNavigate />
          <Routes>
            <Route path={path} element={ui} />
          </Routes>
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
  const navigate = (to: string) =>
    act(() => {
      navigateTo!(to);
    });
  return { ...result, navigate };
}
