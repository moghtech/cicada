import type { AccountChange } from "mogh_ui";
import { useEffect } from "react";

/** How many editors hold an unsaved edit now ([useLeaveGuard]). */
let unsavedEdits = 0;

/**
 * Set once the user agreed, in the account menu, to drop the unsaved
 * edits ([confirmAccountChange]): the reload which follows goes through
 * without the browser asking a second time. The page is going away, so
 * it is never set back.
 */
let leaving = false;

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
 * app) is not guarded: `BrowserRouter` offers no blocker. The account
 * menu, whose switch and log out reload the page, asks through
 * [confirmAccountChange].
 */
export function useLeaveGuard(unsaved: boolean) {
  useEffect(() => {
    if (!unsaved) return;
    unsavedEdits++;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (leaving) return;
      e.preventDefault();
      // What browsers before the standard (Chrome < 119) look for.
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      unsavedEdits--;
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, [unsaved]);
}

/**
 * mogh_ui's `AccountsMenu` `confirmAccountChange`: switching accounts,
 * or logging this tab's account out, reloads the page, which drops an
 * unsaved edit. While an editor holds one ([useLeaveGuard]) the user
 * confirms first; without one the menu goes on at once. Confirmed, the
 * guards let the reload which follows through, so the browser does not
 * ask again.
 */
export function confirmAccountChange(change: AccountChange): boolean {
  if (unsavedEdits === 0) return true;
  const action = change.action === "switch" ? "switch accounts" : "log out";
  if (
    !window.confirm(
      `This page has unsaved changes. Discard them and ${action}?`,
    )
  ) {
    return false;
  }
  leaving = true;
  return true;
}
