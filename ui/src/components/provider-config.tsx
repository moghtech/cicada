import { VAULT_SETTING_INPUTS } from "@/kinds/shared/connections";
import {
  AUTH_MODE_LABELS,
  type AuthMode,
  type KindAuthModes,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { VAULT_SETTING_FIELDS, type VaultSettingField } from "@/lib/vault";
import { Alert } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { type ConfigGroupArgs, InfoRow } from "mogh_ui";
import { type ReactNode } from "react";

/**
 * What the key, secret and filesystem provider pages share: the
 * Connection group of their config, the Auth details row and the
 * save plan runner.
 */

/** The Connection group's fields of a provider page's config: the
 * endpoint (and a warning for a plain http one), the Keystone auth
 * endpoint (`authEndpoint`: shown when true, left out when
 * undefined), the auth mode of a kind with auth modes and the
 * credential id, both for admins only where the kind has auth
 * modes (the record is redacted for anyone else), and a Vault
 * provider's settings (`vault`, left out for any other kind; the
 * draft holds `""` for a setting cleared, the api's clear). `locked`
 * (why) disables them all, its reason added to each description. */
export function providerConnectionFields<T>({
  labels,
  endpointDescription = labels.endpointDescription,
  httpWarning,
  authEndpoint,
  auth,
  mode,
  isAdmin,
  vault,
  locked,
}: {
  /** The kind's labels for the draft auth mode. */
  labels: ProviderKindLabels;
  endpointDescription?: ReactNode;
  httpWarning: string | null;
  authEndpoint?: boolean;
  auth: KindAuthModes | undefined;
  mode: AuthMode;
  isAdmin: boolean;
  /** A Vault provider's settings: the draft's errors (see
   * [vaultSettingErrors]), and what a new namespace or KV mount moves
   * (the provider's mappings, or its keys). */
  vault?: {
    errors: Record<VaultSettingField, string | null>;
    moves: string;
  };
  /** Why the viewer may not change the connection, if so. */
  locked?: string;
}): ConfigGroupArgs<T>["fields"] {
  const credentialId = labels.credentialId;
  const describe = (description: ReactNode) =>
    locked ? (
      <>
        {description} {locked}
      </>
    ) : (
      description
    );
  const disabled = !!locked;
  const fields = {
    endpoint: {
      label: labels.endpoint,
      placeholder: labels.endpointPlaceholder,
      description: describe(endpointDescription),
      disabled,
    },
    http_warning: () =>
      httpWarning && (
        <Alert color="yellow" title="Unencrypted endpoint">
          {httpWarning}
        </Alert>
      ),
    ...(authEndpoint === undefined
      ? {}
      : {
          auth_endpoint: {
            label: "Keystone Auth Endpoint",
            placeholder: "https://keystone.example.com:5000",
            description: describe(
              "The Keystone identity endpoint the application credential authenticates against.",
            ),
            type: "string",
            hidden: !authEndpoint,
            disabled,
          },
        }),
    // Admins only: the record is redacted for anyone else.
    auth_mode: {
      label: "Auth",
      description: describe(auth?.descriptions[mode]),
      options: Object.entries(AUTH_MODE_LABELS).map(([value, label]) => ({
        value,
        label,
      })),
      hidden: !auth || !isAdmin,
      disabled,
    },
    credential_id: {
      label: credentialId?.label,
      placeholder: credentialId?.placeholder,
      description: describe(credentialId?.description),
      type: "string",
      hidden: !credentialId || (!!auth && !isAdmin),
      disabled,
    },
    ...(vault &&
      Object.fromEntries(
        VAULT_SETTING_FIELDS.map((field) => {
          const input = VAULT_SETTING_INPUTS[field];
          return [
            field,
            {
              label: input.label,
              placeholder: input.placeholder,
              description: describe(
                field === "approle_mount"
                  ? input.description
                  : `${input.description} ${vault.moves}`,
              ),
              type: "string",
              disabled,
              error: vault.errors[field],
            },
          ];
        }),
      )),
  };
  // The page-only `http_warning` row is no field of the record.
  return fields as unknown as ConfigGroupArgs<T>["fields"];
}

/** The details row naming how a provider of a kind with auth modes
 * (Cicada) authenticates. For admins: the record is redacted for
 * anyone else, where every provider would read as signing key. */
export function ProviderAuthRow({
  credentialId,
}: {
  credentialId?: string | null;
}) {
  return (
    <InfoRow label="Auth">
      {credentialId
        ? `${AUTH_MODE_LABELS.ApiKey} ${credentialId}`
        : AUTH_MODE_LABELS.SigningKey}
    </InfoRow>
  );
}

/** Runs a provider page's save plan: a plan error is shown and
 * thrown (the config keeps its draft), else the update goes first,
 * then the move of the stored credential to another key. */
export async function runProviderSave<U, M>(
  plan: { error?: string; update?: U; moveKey?: M },
  update: (update: U) => Promise<unknown>,
  moveKey: (moveKey: M) => Promise<unknown>,
) {
  if (plan.error) {
    notifications.show({ message: plan.error, color: "red" });
    throw new Error(plan.error);
  }
  if (plan.update) await update(plan.update);
  if (plan.moveKey) await moveKey(plan.moveKey);
}
