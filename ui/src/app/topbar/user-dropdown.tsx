import { AccountsMenu } from "mogh_ui";
import { useQuery } from "@tanstack/react-query";
import { MoghAuth } from "cicada_client";
import { purgeDrafts } from "@/lib/drafts";
import { cicada_client, useUser } from "@/lib/hooks";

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

/**
 * How the menu shows another signed in account: its name and
 * avatar, read with that account's own token (`GetUsername` answers
 * the caller's own without any capability). An account whose token
 * Core refused stays unnamed, and unlisted, until it signs in again.
 */
function useAccountInfo(userId: string) {
  const jwt = MoghAuth.LOGIN_TOKENS.accounts().find(
    (account) => account.user_id === userId,
  )?.jwt;
  return useQuery({
    queryKey: ["GetUsername", "account", userId],
    queryFn: () =>
      cicada_client(jwt).read("GetUsername", { user_id: userId }),
    enabled: !!jwt,
  }).data;
}
