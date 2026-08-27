import { EnableSwitch, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  ActionIcon,
  Button,
  Group,
  Popover,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus, X } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";
import FilesystemMultiSelector from "@/components/filesystem-multi-selector";
import { EnvironmentMultiSelector } from "@/components/environment-selector";

const EMPTY_DRAFT = {
  name: "",
  groups: [] as string[],
  filesystems: [] as string[],
  environments: [] as string[],
  filesystem_write: false,
  secret_write: false,
  enabled: true,
};

type PolicyDraft = typeof EMPTY_DRAFT;

export default function CreatePolicy() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress policy
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<PolicyDraft>({
    key: "create-policy-draft-v1",
    defaultValue: EMPTY_DRAFT,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="500"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Policy
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="1rem">
        <CreatePolicyForm close={close} draft={draft} setDraft={setDraft} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreatePolicyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: PolicyDraft;
  setDraft: (draft: PolicyDraft) => void;
}) {
  const inv = useInvalidate();
  const { mutate, isPending } = useWrite("CreatePolicy", {
    onSuccess: ({}) => {
      notifications.show({
        message: "Created policy.",
        color: "green",
      });
      inv(["ListPolicies"], ["ListEnvironments"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const form = useForm({
    mode: "uncontrolled",
    initialValues: draft,
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
    },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
  };

  return (
    <Stack
      gap="sm"
      onClick={(e) => e.stopPropagation()}
      mah="calc(100vh - 300px)"
      pr="8px"
      style={{ overflowY: "auto" }}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((form) => mutate(form))}
        />
      )}
    >
      <Group justify="space-between">
        <Text fw="bold">New Policy</Text>
        <Tooltip label="Clear draft">
          <ActionIcon
            variant="subtle"
            color="gray"
            onClick={clear}
            aria-label="Clear draft"
          >
            <X size="1rem" />
          </ActionIcon>
        </Tooltip>
      </Group>
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        description="Name this policy"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        description="Select groups which gain access by this policy."
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />

      <FilesystemMultiSelector
        {...form.getInputProps("filesystems")}
        label="Filesystems"
        description="Select filesystems which groups can access."
        placeholder="Select filesystems"
        comboboxProps={{ withinPortal: false }}
        key={form.key("filesystems")}
      />
      <Group justify="end">
        <EnableSwitch
          {...form.getInputProps("filesystem_write", { type: "checkbox" })}
          label="Write access to filesystems"
          key={form.key("filesystem_write")}
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue(
                "filesystem_write",
                !form.values.filesystem_write,
              );
            }
          }}
        />
      </Group>

      <EnvironmentMultiSelector
        {...form.getInputProps("environments")}
        label="Secret Environments"
        description="Select secret environments which groups can interpolate."
        comboboxProps={{ withinPortal: false }}
        key={form.key("environments")}
        mt="-4px"
      />
      <Group justify="end" mb="md">
        <EnableSwitch
          {...form.getInputProps("secret_write", { type: "checkbox" })}
          label="Write access to secrets"
          key={form.key("secret_write")}
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue("secret_write", !form.values.secret_write);
            }
          }}
        />
      </Group>

      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Policy
      </Button>
    </Stack>
  );
}

// export default function CreatePolicy() {
//   const [opened, { open, close, toggle }] = useDisclosure(false);
//   useShiftKeyListener("N", () => open());
//   return (
//     <Popover
//       opened={opened}
//       position="bottom-start"
//       offset={16}
//       onChange={toggle}
//       trapFocus
//       closeOnEscape={false}
//     >
//       <Popover.Target>
//         <Button leftSection={<Plus size="1rem" />} onClick={toggle}>
//           Create Policy
//         </Button>
//       </Popover.Target>
//       <Popover.Dropdown p="lg">
//         <CreatePolicyForm close={close} />
//       </Popover.Dropdown>
//     </Popover>
//   );
// }

// function CreatePolicyForm({ close }: { close: () => void }) {
//   const [step, setStep] = useState(0);
//   const inv = useInvalidate();
//   const { mutate, isPending } = useWrite("CreatePolicy", {
//     onSuccess: () => {
//       notifications.show({ message: "Created policy.", color: "green" });
//       inv(["ListPolicies"], ["ListEnvironments"]);
//       close();
//     },
//   });

//   const form = useForm({
//     mode: "controlled",
//     initialValues: {
//       name: "",
//       groups: [] as string[],
//       filesystems: [] as string[],
//       filesystem_write: false,
//       enabled: true,
//     },
//     validate: {
//       name: (name) => (name.length ? null : "Name cannot be empty"),
//     },
//   });

//   return (
//     <Stack
//       miw={{ xs: 500 }}
//       renderRoot={(props) => (
//         <form
//           onSubmit={(e) => {
//             e.preventDefault();
//             if (step < 2) {
//               setStep((s) => s + 1);
//             } else {
//               form.onSubmit((form) => mutate(form))(e);
//             }
//           }}
//           {...props}
//         />
//       )}
//     >
//       <Stepper active={step} color="orange" size="sm">
//         <Stepper.Step label="Step 1" description="Groups">
//           <Text size="lg" c="dimmed">
//             Select groups which gain access by this policy.
//           </Text>
//           <GroupMultiSelector
//             {...form.getInputProps("groups")}
//             label="Groups"
//             comboboxProps={{ withinPortal: false }}
//             key={form.key("groups")}
//             mt="md"
//           />
//         </Stepper.Step>

//         <Stepper.Step label="Step 2" description="Filesystems">
//           <Text size="lg" c="dimmed">
//             Select filesystems which clients can access.
//           </Text>
//           <FilesystemMultiSelector
//             {...form.getInputProps("filesystems")}
//             label="Filesystems"
//             placeholder="Select filesystems"
//             comboboxProps={{ withinPortal: false }}
//             key={form.key("filesystems")}
//             mt="md"
//           />
//           <Group justify="end">
//             <EnableSwitch
//               {...form.getInputProps("filesystem_write", { type: "checkbox" })}
//               label="Write access"
//               key={form.key("filesystem_write")}
//               mt="md"
//               onKeyDown={(e) => {
//                 e.stopPropagation();
//                 if (e.key === "Enter") {
//                   e.preventDefault();
//                   form.setFieldValue(
//                     "filesystem_write",
//                     !form.values.filesystem_write,
//                   );
//                 }
//               }}
//             />
//           </Group>
//         </Stepper.Step>

//         <Stepper.Step label="Step 3" description="Name">
//           <Text size="lg" c="dimmed">
//             Name the policy.
//           </Text>
//           <TextInput
//             {...form.getInputProps("name")}
//             autoFocus
//             label="Policy name"
//             placeholder="Enter name"
//             key={form.key("name")}
//             mt="md"
//           />
//         </Stepper.Step>
//       </Stepper>

//       <Group justify="space-between" mt="md">
//         <Button
//           variant="outline"
//           leftSection={<ArrowLeft size="1rem" />}
//           onClick={() => setStep((s) => s - 1)}
//           disabled={step === 0}
//         >
//           Back
//         </Button>
//         <Button
//           leftSection={
//             step < 2 ? <ArrowRight size="1rem" /> : <Plus size="1rem" />
//           }
//           type="submit"
//           loading={isPending}
//           disabled={step === 2 ? !form.isValid() : false}
//         >
//           {step < 2 ? "Next" : "Create"}
//         </Button>
//       </Group>
//     </Stack>
//   );
// }
