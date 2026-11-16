import { QueryClient } from "@tanstack/react-query";

/**
 * The app's query client (the tests render with one too). Reads
 * aren't retried: Core's answer stands, and a refused token must not
 * be sent again (`lib/session.ts`).
 *
 * A write's params and response can be secret material: a provider
 * credential, a secret's value, a private key or key material shown
 * once. React Query keeps a finished mutation for 5 minutes by
 * default, so an unobserved one is dropped at once instead: nothing
 * reads a finished write later, and `useWrite` lets go of a settled
 * one as soon as its callbacks ran (mogh_ui's `useSecretMutation`,
 * which sets the same `gcTime` on its own mutations; the default
 * here covers any other mutation too).
 */
export function newQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { gcTime: 0 },
    },
  });
}
