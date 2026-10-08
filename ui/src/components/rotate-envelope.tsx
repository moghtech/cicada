import { ICONS } from "@/lib/icons";
import { Button, Tooltip } from "@mantine/core";

/**
 * The "Rotate Envelope" action of a file or secret page: re-encrypts
 * the contents under a fresh data key with the encryption key's
 * current cipher. After a key's cipher switch, the existing data keeps
 * its old cipher until this runs for it.
 */
export default function RotateEnvelopeButton({
  target,
  onRotate,
  loading,
}: {
  /** What is rotated, eg. "file". */
  target: string;
  onRotate: () => void;
  loading: boolean;
}) {
  return (
    <Tooltip
      label={`Re-encrypt the ${target} under a fresh data key, with the encryption key's current cipher. Finishes a cipher switch for this ${target}.`}
      multiline
      maw={320}
      openDelay={300}
    >
      <Button
        variant="light"
        leftSection={<ICONS.Sync size="1rem" />}
        onClick={onRotate}
        loading={loading}
      >
        Rotate Envelope
      </Button>
    </Tooltip>
  );
}
