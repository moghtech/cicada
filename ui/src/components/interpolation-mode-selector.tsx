import { ICONS } from "@/lib/icons";
import { Types } from "cicada_client";
import { ModeSelector, type ModeSelectorProps } from "./mode-selector";

const MODES = Object.values(Types.InterpolationMode);

/** What each mode's references look like. */
const LABELS: Record<Types.InterpolationMode, string> = {
  Inherit: "Inherit",
  Brackets: "Brackets: [[SECRET]]",
  CurlyBrackets: "Curly Brackets: {{SECRET}}",
  EnvVar: "Env Var: ${SECRET}",
  Disabled: "Disabled",
};

/** The reference alone, after "Inherit: ". */
const INHERIT_LABELS: Partial<Record<Types.InterpolationMode, string>> = {
  Brackets: "[[SECRET]]",
  CurlyBrackets: "{{SECRET}}",
  EnvVar: "${SECRET}",
};

/** A file's or filesystem's interpolation mode ([ModeSelector]). */
export default function InterpolationModeSelector(
  props: ModeSelectorProps<Types.InterpolationMode>,
) {
  return (
    <ModeSelector
      modes={MODES}
      inheritMode={Types.InterpolationMode.Inherit}
      labels={LABELS}
      inheritLabels={INHERIT_LABELS}
      icon={<ICONS.Interpolation size="1rem" />}
      title="Interpolation mode"
      {...props}
    />
  );
}
