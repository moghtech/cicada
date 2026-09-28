import { TagsInput, TagsInputProps } from "@mantine/core";

export interface RemoteEnvironmentsInputProps extends Omit<
  TagsInputProps,
  "data" | "value" | "onChange"
> {
  /** Absent on records typeshare marks optional (serde default). */
  value?: string[];
  onChange: (value: string[]) => void;
}

/** Free text entry of environments on another Cicada Core (a Cicada
 * filesystem source's `source_environments`), by id (`env_…`) or
 * path (`app/prod`), in order: later ones win. No suggestions: the
 * local environments are not the remote's. Entries split on `,`
 * only (names may hold spaces), and are validated by the caller
 * (see [validateRemoteEnvironments]) and the server. */
export default function RemoteEnvironmentsInput({
  value = [],
  onChange,
  ...props
}: RemoteEnvironmentsInputProps) {
  return (
    <TagsInput
      placeholder={
        value.length ? "Add remote environment" : "env_… or app/prod"
      }
      value={value}
      onChange={(value) =>
        onChange(value.map((entry) => entry.trim()).filter(Boolean))
      }
      splitChars={[","]}
      {...props}
    />
  );
}
