import {
  VAULT_SETTING_INPUTS,
  type AuthEndpointInput,
} from "@/kinds/shared/connections";
import {
  AUTH_MODE_LABELS,
  AUTH_MODES,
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
 * The Connection group of the provider page's config, the Auth
 * details row and the save plan runner.
 */

/** The Connection group's fields of the provider page's config: the
 * endpoint (and a warning for a plain http one), the auth endpoint
 * of a kind authenticating at a separate one (`authEndpoint`: the
 * input, `false` for a hidden one on a page whose kinds may take
 * one, left out when undefined), the auth mode of a kind with auth
 * modes and the credential id, both with the full record only where
 * the kind has auth modes (`provider:read`: the record is redacted
 * for anyone else) and
 * neither while the draft leaves the provider on a workload
 * identity (`identity`: the token is exchanged at the remote, no
 * credential id goes with it), and a Vault provider's settings
 * (`vault`, left out for any other kind; the draft holds `""` for a
 * setting cleared, the api's clear). `locked` (why) disables them
 * all, its reason added to each description. */
export function providerConnectionFields<T>({
  labels,
  endpointDescription = labels.endpointDescription,
  httpWarning,
  authEndpoint,
  auth,
  mode,
  identity = false,
  fullRecord,
  vault,
  locked,
}: {
  /** The kind's labels for the draft auth mode. */
  labels: ProviderKindLabels;
  endpointDescription?: ReactNode;
  httpWarning: string | null;
  authEndpoint?: AuthEndpointInput | false;
  auth: KindAuthModes | undefined;
  mode: AuthMode;
  /** The draft leaves the provider on a workload identity. */
  identity?: boolean;
  /** The viewer reads the unredacted record (`provider:read`). */
  fullRecord: boolean;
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
            label: authEndpoint ? authEndpoint.label : undefined,
            placeholder: authEndpoint ? authEndpoint.placeholder : undefined,
            description: authEndpoint
              ? describe(authEndpoint.description)
              : undefined,
            type: "string",
            hidden: !authEndpoint,
            disabled,
          },
        }),
    // With the full record only: it is redacted for anyone else.
    // Neither applies on a workload identity.
    auth_mode: {
      label: "Auth",
      description: describe(auth?.descriptions[mode]),
      options: AUTH_MODES.map((value) => ({
        value,
        label: AUTH_MODE_LABELS[value],
      })),
      hidden: !auth || !fullRecord || identity,
      disabled,
    },
    credential_id: {
      label: credentialId?.label,
      placeholder: credentialId?.placeholder,
      description: describe(credentialId?.description),
      type: "string",
      hidden: !credentialId || (!!auth && !fullRecord) || identity,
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
                field === "auth_mount"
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
 * (Cicada) authenticates: with its workload identity, with an api
 * key (named), or with a signing key. With the full record
 * (`provider:read`): it is redacted for anyone else, where every
 * provider would read as signing key. */
export function ProviderAuthRow({
  credentialId,
  jwtPath,
}: {
  credentialId?: string | null;
  jwtPath?: string | null;
}) {
  return (
    <InfoRow label="Auth">
      {jwtPath
        ? AUTH_MODE_LABELS.Identity
        : credentialId
          ? `${AUTH_MODE_LABELS.ApiKey} ${credentialId}`
          : AUTH_MODE_LABELS.SigningKey}
    </InfoRow>
  );
}

/** Runs the provider page's save plan: a plan error is shown and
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
