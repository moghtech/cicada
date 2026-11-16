import {
  allowedModes,
  kindLabel,
  mappingPathInput,
  modeDescription,
  takesField,
  validateMappingPath,
} from "@/kinds/provider";
import ResourceSelector from "@/components/resource-selector";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { allows, holds, useMyAccess } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { useLeaveGuard } from "@/lib/leave-guard";
import {
  Button,
  Group,
  NumberInput,
  Select,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
  InfoRow,
} from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import { TimestampRows } from "@/components/record-details";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import LogsSection from "@/components/logs-table";

export default function SecretMappingPage() {
  const { secretMapping: _secretMapping } = useParams() as {
    secretMapping: string;
  };

  // The mapping capabilities are held on its environment: updating
  // takes `mapping:update`, renaming too (a mapping's name is a
  // label), moving it to another environment `mapping:move`,
  // deleting `mapping:delete`. What the mapping reads through its
  // provider (the provider, the mode, the path, the field, and a
  // test) takes `provider:attach` on the provider as well.
  const access = useMyAccess();

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: mapping, isPending } = useRead("GetSecretMapping", {
    id: _secretMapping,
  });
  const canUpdate =
    !!mapping && allows(access, "mapping:update", mapping.environment);
  // A move serves the provider's secrets to another environment's
  // readers: Core takes `provider:attach` on the provider too, and
  // `mapping:create` in the other environment (the options follow
  // it).
  const canMove =
    !!mapping &&
    allows(access, "mapping:move", mapping.environment) &&
    allows(access, "provider:attach", mapping.provider);
  const canDelete =
    !!mapping && allows(access, "mapping:delete", mapping.environment);
  // The test answers the names the provider serves.
  const canTest =
    canUpdate && allows(access, "provider:attach", mapping.provider);

  useSetTitle(mapping ? mapping.name + " | Mappings" : undefined);

  const invalidate = () => inv(["ListSecretMappings"], ["GetSecretMapping"]);

  const { mutateAsync: updateMapping } = useWrite("UpdateSecretMapping", {
    onSuccess: () => {
      invalidate();
      notifications.show({
        message: "Saved changes to secret mapping.",
        color: "green",
      });
    },
  });

  const { mutate: test, isPending: testPending } = useWrite(
    "TestSecretMapping",
    {
      onSuccess: ({ names }) => {
        notifications.show({
          message:
            mapping?.mode === Types.SecretMappingMode.Map
              ? `Mapping is reachable, the map holds ${names.length} name${names.length === 1 ? "" : "s"}.`
              : "Mapping's provider is reachable and authenticated.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteMapping, isPending: deletePending } = useWrite(
    "DeleteSecretMapping",
    {
      onSuccess: (deleted) => {
        invalidate();
        notifications.show({
          message: "Deleted secret mapping.",
          color: "green",
        });
        // Back to the environment the mapping served.
        nav(`/environments/${deleted.environment}`);
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!mapping ? "Secret Mapping could not be found." : undefined}
    >
      {mapping && (
        <EntityPage
          title={mapping.name}
          backTo={`/environments/${mapping.environment}`}
        >
          <EntityHeader
            name={mapping.name}
            state="Secret Mapping"
            status={fmtUpperCamelcase(mapping.mode)}
            icon={ICONS.SecretMapping}
            intent="Good"
            onRename={
              canUpdate
                ? async (name) => await updateMapping({ id: mapping.id, name })
                : undefined
            }
            action={
              canDelete && (
                <ConfirmDelete
                  entityType="Secret Mapping"
                  name={mapping.name}
                  note="This cannot be undone."
                  onConfirm={async () => deleteMapping({ id: mapping.id })}
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <Config
            key={mapping.id}
            mapping={mapping}
            editable={canUpdate}
            movable={canMove}
            onSave={async (update) =>
              await updateMapping({ id: mapping.id, ...update })
            }
            onTest={canTest ? () => test({ id: mapping.id }) : undefined}
            testPending={testPending}
          />

          <LogsSection lock={{ target: mapping.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** Why the mode, path and field are disabled without
 * `provider:attach` on the mapping's provider. */
const ATTACH_NEEDED =
  "Changing the mode, the path or the field takes provider:attach on the provider. So does testing the mapping.";

/** The fields UpdateSecretMapping can change: only edited ones are
 * sent, so an untouched field stays as-is on the server. */
type ConfigUpdate = {
  environment?: string;
  provider?: string;
  position?: number;
  mode?: Types.SecretMappingMode;
  path?: string;
  /** Empty string clears back to the server's `value` default. */
  field?: string;
};

/** The mapping's resolution rule: the environment it serves (and
 * its place in that environment's fallback chain), the provider it
 * resolves through, and the remote location (mode + path + field). */
function Config({
  mapping,
  editable,
  movable,
  onSave,
  onTest,
  testPending,
}: {
  mapping: Types.SecretMappingRecord;
  /** `mapping:update`: everything but the environment. The provider
   * picks, and the mode, path and field, take `provider:attach` on
   * the provider too. */
  editable: boolean;
  /** `mapping:move`: the environment. */
  movable: boolean;
  onSave: (update: ConfigUpdate) => Promise<unknown>;
  onTest?: () => void;
  testPending?: boolean;
}) {
  // Only edited fields live here; unedited ones read through to
  // the record. The record's id keys the state so it resets after
  // a save round-trips.
  const [edit, setEdit] = useState<ConfigUpdate>({});
  const [saving, setSaving] = useState(false);
  const access = useMyAccess();

  const environment = edit.environment ?? mapping.environment;
  const provider = edit.provider ?? mapping.provider;
  // Where the mapping reads (mode, path, field) is the provider's
  // content: changing it takes `provider:attach` on the provider (a
  // picked one offers only attachable providers).
  const retargetable = editable && allows(access, "provider:attach", provider);
  const position = edit.position ?? Number(mapping.position);
  const mode = edit.mode ?? mapping.mode;
  const path = edit.path ?? mapping.path;
  const field = edit.field ?? mapping.field ?? "";

  // The provider record's kind drives the path / field labels and
  // the modes on offer (Cicada: Map only; a mapping moving onto one
  // must switch).
  // A client holding nothing on providers reads none (the mapping
  // names its provider): the labels fall back to the generic ones.
  const providerRecord = useRead(
    "GetProvider",
    { id: provider },
    { enabled: holds(access, "provider:list") },
  ).data;
  const kind = providerRecord?.kind;
  // A Vault provider's KV mount: the path is the location under it.
  const kvMount = providerRecord?.kv_mount;
  const modes = allowedModes(kind);
  const modeError =
    !kind || modes.includes(mode)
      ? null
      : `${kindLabel(kind)} providers take ${modes.map(fmtUpperCamelcase).join(" / ")} mode mappings only`;
  const pathInput = mappingPathInput(kind, mode, kvMount);
  const pathError = validateMappingPath(path, kind, mode, kvMount);
  const showField = mode === Types.SecretMappingMode.Path && takesField(kind);

  const dirty = (Object.keys(edit) as (keyof ConfigUpdate)[]).some(
    (key) =>
      JSON.stringify(edit[key]) !==
      JSON.stringify(
        key === "field"
          ? (mapping.field ?? "")
          : key === "position"
            ? Number(mapping.position)
            : mapping[key],
      ),
  );
  // The edit lives only in memory: nothing brings it back after a
  // reload.
  useLeaveGuard(dirty);

  return (
    <Section
      title="Configuration"
      icon={<ICONS.Config size="1.3rem" />}
      description="Where on the provider the mapping fetches from."
      actions={
        (editable || movable) && (
          <>
            {onTest && (
              <Button
                leftSection={<ICONS.Search size="1rem" />}
                onClick={onTest}
                loading={testPending}
                variant="light"
              >
                Test Mapping
              </Button>
            )}
            <Button
              leftSection={<ICONS.Save size="1rem" />}
              disabled={!dirty || !!pathError || !!modeError}
              loading={saving}
              onClick={async () => {
                setSaving(true);
                try {
                  // The field only applies to Vault: one kept from a
                  // Vault mapping (or edited before the provider
                  // moved, hidden since) would be refused on another
                  // kind, so it clears.
                  await onSave(
                    takesField(kind)
                      ? edit
                      : { ...edit, field: mapping.field ? "" : undefined },
                  );
                  setEdit({});
                } finally {
                  setSaving(false);
                }
              }}
            >
              Save
            </Button>
          </>
        )
      }
    >
      <Stack gap="md" maw={{ base: "100%", sm: 600 }}>
        {editable || movable ? (
          <>
            <ResourceSelector
              type="Environment"
              label="Environment"
              selected={environment}
              onSelect={(environment) => setEdit({ ...edit, environment })}
              // A move creates the mapping in the other environment.
              filter={(option) =>
                option.id === mapping.environment ||
                allows(access, "mapping:create", option.id)
              }
              disabled={!movable}
              targetProps={{ variant: "default", w: "100%" }}
            />
            <NumberInput
              label="Position"
              description="Lower positions resolve first."
              min={0}
              max={Number.MAX_SAFE_INTEGER}
              value={position}
              onChange={(value) =>
                setEdit({ ...edit, position: Number(value) || 0 })
              }
              disabled={!editable}
            />
            <ResourceSelector
              type="Provider"
              serves={Types.ProviderResource.Secrets}
              label="Provider"
              selected={provider}
              onSelect={(provider) => setEdit({ ...edit, provider })}
              disabled={!editable}
              targetProps={{ variant: "default", w: "100%" }}
            />
            <Select
              value={mode}
              onChange={(value) =>
                value &&
                setEdit({ ...edit, mode: value as Types.SecretMappingMode })
              }
              label="Mode"
              description={modeDescription(kind, mode)}
              data={modes.map((value) => ({
                value,
                label: fmtUpperCamelcase(value),
              }))}
              error={modeError}
              allowDeselect={false}
              disabled={!retargetable}
            />
            <TextInput
              value={path}
              onChange={(e) =>
                setEdit({ ...edit, path: e.currentTarget.value })
              }
              withAsterisk={pathInput.required}
              label={pathInput.label}
              placeholder={pathInput.placeholder}
              description={pathInput.description}
              // One error at a time: the mode first.
              error={modeError ? undefined : pathError}
              disabled={!retargetable}
            />
            {showField && (
              <TextInput
                value={field}
                onChange={(e) =>
                  setEdit({ ...edit, field: e.currentTarget.value })
                }
                label="Field (Optional)"
                placeholder="value"
                description="The key holding the value in each fetched secret. Empty: value."
                disabled={!retargetable}
              />
            )}
            {editable && !retargetable && (
              <Text c="dimmed" fz="sm">
                {ATTACH_NEEDED}
              </Text>
            )}
          </>
        ) : (
          <Stack gap="xs">
            <InfoRow label="Environment">
              <EnvironmentLink
                id={mapping.environment}
                path={mapping.environment_name}
              />
            </InfoRow>
            <InfoRow label="Position">{String(mapping.position)}</InfoRow>
            <InfoRow label="Provider">
              <ResourceLink
                type="Provider"
                id={mapping.provider}
                name={mapping.provider_name}
              />
            </InfoRow>
            <InfoRow label="Mode">
              <Group gap="md" wrap="nowrap" align="baseline">
                <Text>{fmtUpperCamelcase(mapping.mode)}</Text>
                <Text c="dimmed" size="sm">
                  {modeDescription(kind, mapping.mode)}
                </Text>
              </Group>
            </InfoRow>
            <InfoRow label={pathInput.label}>{mapping.path}</InfoRow>
            {kind === Types.ProviderKind.Vault &&
              mapping.mode === Types.SecretMappingMode.Path && (
                <InfoRow label="Field">{mapping.field || "value"}</InfoRow>
              )}
          </Stack>
        )}
        <Stack gap="xs">
          {(editable || movable) && (
            <InfoRow label="Provider Page">
              <ResourceLink
                type="Provider"
                id={mapping.provider}
                name={mapping.provider_name}
              />
            </InfoRow>
          )}
          <TimestampRows record={mapping} />
        </Stack>
      </Stack>
    </Section>
  );
}
