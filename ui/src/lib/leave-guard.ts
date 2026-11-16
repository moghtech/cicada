import { useEffect } from "react";

/**
 * Has the browser ask before the page unloads (a reload, a closed
 * tab, a typed url, a link out of the app) while `unsaved` holds: an
 * editor's draft which lives only in memory (file contents, a secret
 * value, a provider's credential), which no draft in localStorage
 * brings back. The handler is registered only while there is
 * something to lose, and removed once it is saved, reset or the
 * editor unmounts.
 *
 * In-app navigation (a link, the sidebar, the back button within the
 * app) is not guarded: `BrowserRouter` offers no blocker.
 */
export function useLeaveGuard(unsaved: boolean) {
  useEffect(() => {
    if (!unsaved) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      // What browsers before the standard (Chrome < 119) look for.
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [unsaved]);
}
