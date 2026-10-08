import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import { type ExpiresOption } from "@/lib/expires";
import { Select, TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";

/** The longest api key / signing key name the server takes. */
const MAX_CREDENTIAL_NAME_LENGTH = 200;

/** The expiry presets of a new api key or signing key. */
export const CREDENTIAL_EXPIRES_OPTIONS = [
  "90 days",
  "180 days",
  "1 year",
  "Never",
] as const satisfies readonly ExpiresOption[];

/** What the api key and signing key create forms both ask. */
export type CredentialBasics = {
  name: string;
  expires: (typeof CREDENTIAL_EXPIRES_OPTIONS)[number];
  cidr_whitelist: string[];
};

/** The initial values of [CredentialBasics]. */
export const CREDENTIAL_BASICS: CredentialBasics = {
  name: "",
  expires: "90 days",
  cidr_whitelist: [],
};

/** The server refuses an empty name, or one over 200 characters. */
export function credentialNameError(name: string): string | null {
  return !name.trim().length
    ? "Name cannot be empty"
    : name.length > MAX_CREDENTIAL_NAME_LENGTH
      ? `Name can be at most ${MAX_CREDENTIAL_NAME_LENGTH} characters`
      : null;
}

/** The name, expiry and source ip inputs of a new api key or signing
 * key. `cidrDescription` says what the whitelist guards. */
export function CredentialBasicsFields<T extends CredentialBasics>({
  form,
  cidrDescription,
}: {
  form: UseFormReturnType<T>;
  cidrDescription: string;
}) {
  return (
    <>
      <TextInput
        {...form.getInputProps("name")}
        withAsterisk
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <Select
        {...form.getInputProps("expires")}
        label="Expires"
        data={CREDENTIAL_EXPIRES_OPTIONS}
        comboboxProps={{ withinPortal: false }}
        key={form.key("expires")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description={cidrDescription}
        key={form.key("cidr_whitelist")}
      />
    </>
  );
}
