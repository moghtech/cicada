import { ICONS } from "@/lib/icons";
import { Types } from "cicada_client";
import { ModeSelector, type ModeSelectorProps } from "./mode-selector";

const MODES = Object.values(Types.CheckpointingMode);

/** A file's or filesystem's checkpointing mode ([ModeSelector]). */
export default function CheckpointingModeSelector(
  props: ModeSelectorProps<Types.CheckpointingMode>,
) {
  return (
    <ModeSelector
      modes={MODES}
      inheritMode={Types.CheckpointingMode.Inherit}
      icon={<ICONS.Checkpoint size="0.9rem" />}
      title="Checkpointing mode"
      {...props}
    />
  );
}
