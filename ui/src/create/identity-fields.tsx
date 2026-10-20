import { hostPathDescription } from "@/lib/host-paths";
import { IDENTITY_PATH_INPUT, type KindIdentity } from "@/lib/kind-modules";
import { TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";

/** The create form values a workload identity fills: the token file
 * path, and whichever companions the kind has (a form without a
 * kind taking them, the filesystem providers', holds only the
 * path: the companions are read through the identity's fields). */
type IdentityValues = { jwt_path: string } & Record<string, unknown>;

/**
 * The inputs of the Workload Identity credential source, below the
 * Credential Storage select: the token file path on the Core host
 * (a super admin's, like a credential file: the source is disabled
 * for anyone else, see [hostSourceOption]) and the kind's companion
 * inputs (`identity.fields`), described by what Core does with the
 * token on the kind.
 */
export function IdentityFields<V extends IdentityValues>({
  form,
  identity,
  superAdmin,
}: {
  form: UseFormReturnType<V>;
  identity: KindIdentity;
  superAdmin: boolean;
}) {
  // The path and the companions, through the values every form
  // with an identity holds.
  const values = form as unknown as UseFormReturnType<IdentityValues>;
  return (
    <>
      <TextInput
        {...values.getInputProps("jwt_path")}
        withAsterisk
        label={IDENTITY_PATH_INPUT.label}
        placeholder={IDENTITY_PATH_INPUT.placeholder}
        description={hostPathDescription(
          `${IDENTITY_PATH_INPUT.description} ${identity.description}`,
          superAdmin,
        )}
        key={values.key("jwt_path")}
      />
      {identity.fields.map((field) => (
        <TextInput
          {...values.getInputProps(field.field)}
          withAsterisk={field.required}
          label={field.required ? field.label : `${field.label} (Optional)`}
          placeholder={field.placeholder}
          description={field.description}
          key={values.key(field.field)}
        />
      ))}
    </>
  );
}
