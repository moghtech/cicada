import { MoghAuth } from "cicada_client";
import { purgeDrafts } from "@/lib/drafts";
import { useUser } from "@/lib/hooks";
import { Button, Center, Paper } from "@mantine/core";
import { UserX } from "lucide-react";

export default function UserDisabled() {
  const user_id = useUser().data?.id;
  return (
    <Center>
      <Paper>
        <UserX size="2rem" />
        User Not Enabled
        <Button
          variant="filled"
          color="red"
          onClick={() => {
            if (user_id) {
              MoghAuth.LOGIN_TOKENS.remove(user_id);
              purgeDrafts([user_id]);
            }
            location.reload();
          }}
        >
          Log Out
        </Button>
      </Paper>
    </Center>
  );
}
