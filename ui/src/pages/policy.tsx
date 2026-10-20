import ConfirmDelete from "@/components/confirm-delete";
import GroupMultiSelector from "@/components/group-multi-selector";
import IdMultiSelector from "@/components/id-multi-selector";
import LogsSection from "@/components/logs-table";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { useDraft } from "@/lib/drafts";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";

export default function PolicyPage() {
  const { policy: _policy } = useParams() as { policy: string };
  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: policy, isPending } = useRead("GetPolicy", { id: _policy });

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft<Partial<Types.PolicyRecord>>(
    policy && `policy:${policy.id}`,
    {},
  );

  useSetTitle(policy ? policy.name + " | Policy" : undefined);
  const impliedGroupAccess = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(impliedGroupAccess);

  const { mutateAsync: updatePolicy } = useWrite("UpdatePolicy", {
    onSuccess: () => {
      inv(["ListPolicies"], ["GetPolicy"], ["ListGroups"]);
      notifications.show({
        message: "Policy updated.",
        color: "green",
      });
    },
  });

  const { mutateAsync: deletePolicy, isPending: deletePending } = useWrite(
    "DeletePolicy",
    {
      onSuccess: () => {
        notifications.show({
          message: "Policy deleted.",
          color: "green",
        });
        inv(["ListPolicies"], ["ListGroups"]);
        nav("/policies");
      },
    },
  );

  // The all_* toggles bypass their list, so the list selector
  // follows the draft toggle, not just the saved one.
  const allFilesystems = update.all_filesystems ?? policy?.all_filesystems;
  const allEnvironments = update.all_environments ?? policy?.all_environments;
  const allEncryptionKeys =
    update.all_encryption_keys ?? policy?.all_encryption_keys;

  return (
    <PageGuard
      isPending={isPending}
      error={!policy ? "404: No policy found" : undefined}
    >
      {policy && (
        <EntityPage backTo="/policies">
          <EntityHeader
            name={policy.name}
            state="Policy"
            status={new Date(policy.created_at).toLocaleString()}
            icon={ICONS.Policy}
            intent={policy.enabled ? "Good" : "Critical"}
            onRename={(name) => updatePolicy({ id: policy.id, name })}
            action={
              <ConfirmDelete
                entityType="Policy"
                name={policy.name}
                note={
                  "The groups lose the access this policy granted." +
                  (impliedSubjects
                    ? ` ${impliedSubjects} in a group still read the environment and filesystem named like it.${impliedGroupAccess.users ? " Users also use the encryption key named like it through the WrapKey / UnwrapKey API." : ""}`
                    : "") +
                  " This cannot be undone."
                }
                onConfirm={async () => deletePolicy({ id: policy.id })}
                loading={deletePending}
                iconOnly
              />
            }
          />

          <Config
            title="Config"
            icon={<ICONS.Config size="1.2rem" />}
            original={policy}
            update={update}
            setUpdate={setUpdate}
            // Only edited fields land in `update`, and the resolved
            // name lists have no field here, so the draft is a valid
            // UpdatePolicy body as is.
            onSave={() => updatePolicy({ id: policy.id, ...update })}
            disabled={false}
            groups={{
              "": [
                {
                  label: "Enabled",
                  labelHidden: true,
                  fields: {
                    enabled: {
                      description:
                        "Disabled policies grant nothing. The configuration is kept, so it can be re-enabled later.",
                    },
                  },
                },
                {
                  label: "Groups",
                  labelHidden: true,
                  fields: {
                    groups: (groups, set) => (
                      <ConfigItem
                        label="Groups"
                        description="The users and devices in these groups gain the access below."
                      >
                        <GroupMultiSelector
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    ),
                  },
                },
                {
                  label: "Environments",
                  labelHidden: true,
                  fields: {
                    all_environments: {
                      label: "All Environments",
                      description:
                        "Grant every environment, current and future. The list below is kept but ignored while this is on.",
                    },
                    environments: (environments, set) => (
                      <ConfigItem
                        label="Environments"
                        description="The specific environments the groups can read secrets in, values included (secret reads, env file exports, Vault API reads, interpolation). A granted environment brings what it inherits from its ancestors, but not its child environments: grant each child to be read, or use All Environments."
                      >
                        <IdMultiSelector
                          type="Environment"
                          value={environments}
                          onChange={(environments) => set({ environments })}
                          disabled={allEnvironments}
                          placeholder={
                            allEnvironments
                              ? "All environments"
                              : "Select environments"
                          }
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    ),
                    secret_write: {
                      label: "Environment Write",
                      description:
                        "Let the groups create, update and delete secrets in the environments. Otherwise the groups can read the secrets, values included, but not change them.",
                    },
                  },
                },
                {
                  label: "Filesystems",
                  labelHidden: true,
                  fields: {
                    all_filesystems: {
                      label: "All Filesystems",
                      description:
                        "Grant every filesystem, current and future. The list below is kept but ignored while this is on.",
                    },
                    filesystems: (filesystems, set) => (
                      <ConfigItem
                        label="Filesystems"
                        description="The specific filesystems the groups can access."
                      >
                        <IdMultiSelector
                          type="Filesystem"
                          value={filesystems}
                          onChange={(filesystems) => set({ filesystems })}
                          disabled={allFilesystems}
                          placeholder={
                            allFilesystems
                              ? "All filesystems"
                              : "Select filesystems"
                          }
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    ),
                    filesystem_write: {
                      label: "Filesystem Write",
                      description:
                        "Let the groups create, edit and delete files in the filesystems. Otherwise access is read only.",
                    },
                  },
                },
                {
                  label: "Encryption Keys",
                  labelHidden: true,
                  fields: {
                    all_encryption_keys: {
                      label: "All Encryption Keys",
                      description:
                        "Grant every encryption key, current and future. The list below is kept but ignored while this is on.",
                    },
                    encryption_keys: (encryption_keys, set) => (
                      <ConfigItem
                        label="Encryption Keys"
                        description="Keys the groups may use through the WrapKey / UnwrapKey API, while the key holds the KMS flag."
                      >
                        <IdMultiSelector
                          type="EncryptionKey"
                          value={encryption_keys}
                          onChange={(encryption_keys) =>
                            set({ encryption_keys })
                          }
                          disabled={allEncryptionKeys}
                          placeholder={
                            allEncryptionKeys
                              ? "All encryption keys"
                              : "Select encryption keys"
                          }
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    ),
                  },
                },
              ],
            }}
          />

          <LogsSection lock={{ target: policy.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
