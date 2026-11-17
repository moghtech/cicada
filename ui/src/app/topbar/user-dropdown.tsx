import { AccountsMenu } from "mogh_ui";
import { useQuery } from "@tanstack/react-query";
import { CicadaClient, MoghAuth } from "cicada_client";
import { CICADA_BASE_URL } from "@/lib/base-url";
import { purgeDrafts } from "@/lib/drafts";
import { cicada_client, useUser } from "@/lib/hooks";
import { confirmAccountChange } from "@/lib/leave-guard";

/**
 * The topbar's account menu (mogh_ui's `AccountsMenu`): this tab's
 * user, every signed in account to switch to or sign out, adding an
 * account, the profile, and "Log Out All". A signed out account's
 * form drafts go with it, and "Log Out All" removes every account's
 * (`purgeDrafts`). A switch or a log out of this tab's account reloads
 * the page: with an unsaved edit on it, the user confirms first
 * (`confirmAccountChange`).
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
      confirmAccountChange={confirmAccountChange}
    />
  );
}

/**
 * How the menu shows a signed in account: its name and avatar, read
 * with that account's own token (`GetUsername` answers the caller's
 * own without any capability).
 *
 * This tab's own account is read through the session
 * (`cicada_client`): Core refusing its token ends the session. Another
 * account whose token Core refuses (its session ended, or Core
 * restarted without a set `jwt_secret`) is signed out of the store,
 * in every tab, so the token is never sent again: every refusal
 * counts against Core's per ip auth rate limit, and a handful of
 * stale accounts, sent again by every tab opening the menu, locked
 * the ip out. Only Core's own refusal signs it out
 * (`MoghAuth.isTokenRefusal`), never a proxy's 401. When the name
 * can't be read for another reason (Core unreachable or rate
 * limited, a proxy's refusal), the row shows the stored id instead,
 * so the account can still be switched to or signed out.
 */
function useAccountInfo(userId: string) {
  const jwt = MoghAuth.LOGIN_TOKENS.accounts().find(
    (account) => account.user_id === userId,
  )?.jwt;
  const own = !!jwt && jwt === MoghAuth.LOGIN_TOKENS.jwt();
  const query = useQuery({
    queryKey: ["GetUsername", "account", userId],
    queryFn: async () => {
      if (own) {
        return cicada_client(jwt).read("GetUsername", { user_id: userId });
      }
      try {
        return await CicadaClient(CICADA_BASE_URL, {
          type: "jwt",
          params: { jwt: jwt ?? "" },
        }).read("GetUsername", { user_id: userId });
      } catch (e) {
        if (MoghAuth.isTokenRefusal(e)) MoghAuth.LOGIN_TOKENS.remove(userId);
        throw e;
      }
    },
    enabled: !!jwt,
  });
  return query.data ?? (query.isError ? { username: userId } : undefined);
}
