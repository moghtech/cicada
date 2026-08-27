import { useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group } from "@mantine/core";
import { Types } from "cicada_client";
import { hexColorByIntention } from "mogh_ui";
import { Link } from "react-router-dom";

export interface CheckpointLinkProps {
  id: string;
  /**
   * The already loaded checkpoint (eg. the table row the link
   * renders in). When absent, it is fetched by id.
   */
  checkpoint?: Types.CheckpointListItem;
}

export default function CheckpointLink({
  id,
  checkpoint: provided,
}: CheckpointLinkProps) {
  const fetched = useRead(
    "GetCheckpointInfo",
    { id },
    { enabled: !provided },
  ).data;
  const checkpoint = provided ?? fetched;
  const encryptionKeys = useRead("ListEncryptionKeys", { limit: 0 }).data;
  const Icon = ICONS.Checkpoint;
  const intention =
    checkpoint?.encryption_key &&
    !encryptionKeys?.find((e) => e.id === checkpoint?.encryption_key)
      ?.initialized
      ? "Critical"
      : "Good";
  return (
    <Group
      renderRoot={(props) => <Link to={"/checkpoints/" + id} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
    >
      <Icon size="1rem" color={hexColorByIntention(intention)} />
      {checkpoint?.name || "Checkpoint"}
    </Group>
  );
}
