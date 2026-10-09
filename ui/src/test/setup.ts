import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// Not in `globals` mode, so testing-library cannot register its own
// per-test cleanup.
afterEach(() => {
  cleanup();
  // Not in the node environment (the vite config's own test).
  globalThis.localStorage?.clear();
});
