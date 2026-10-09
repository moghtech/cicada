import { AccountsMenu } from "mogh_ui";
import { purgeDrafts } from "@/lib/drafts";
import { useRead, useUser } from "@/lib/hooks";

/**
 * The topbar's account menu (mogh_ui's `AccountsMenu`): this tab's
 * user, every signed in account to switch to or sign out, adding an
 * account, the profile, and "Log Out All". A signed out account's
 * form drafts go with it, and "Log Out All" removes every account's
 * (`purgeDrafts`).
 */
export default function UserDropdown() {
  const user = useUser().data;
  return (
    <AccountsMenu
      user={
        user && {
          id: user.id,
          username: user.username,
          avatar: user.avatar || undefined,
        }
      }
      useAccountInfo={useAccountInfo}
      onSignOut={purgeDrafts}
    />
  );
}

/** How the menu shows another signed in account: its name and
 * avatar, as Core gives them to any user (`GetUsername`). */
function useAccountInfo(userId: string) {
  return useRead("GetUsername", { user_id: userId }).data;
}
