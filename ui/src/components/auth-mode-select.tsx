import {
  AUTH_MODE_LABELS,
  type AuthMode,
  type KindAuthModes,
} from "@/lib/kind-modules";
import { Select, type SelectProps } from "@mantine/core";

/** The Auth select of a provider kind with auth modes (Cicada: API
 * Key | Signing Key), described by the selected mode. */
export default function AuthModeSelect({
  auth,
  value,
  onChange,
  ...props
}: Omit<SelectProps, "data" | "value" | "onChange"> & {
  auth: KindAuthModes;
  value: AuthMode;
  onChange: (mode: AuthMode) => void;
}) {
  return (
    <Select
      label="Auth"
      description={auth.descriptions[value]}
      {...props}
      value={value}
      onChange={(mode) => mode && onChange(mode as AuthMode)}
      data={(Object.keys(AUTH_MODE_LABELS) as AuthMode[]).map((mode) => ({
        value: mode,
        label: AUTH_MODE_LABELS[mode],
      }))}
      allowDeselect={false}
    />
  );
}
