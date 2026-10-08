import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  Button,
  Group,
  PasswordInput,
  Popover,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { EnableSwitch, useShiftKeyListener } from "mogh_ui";

export default function CreateUser() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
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
          Create User
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateUserForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateUserForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  // Only a super admin grants the admin flags (403 for anyone else).
  const superAdmin = useUser().data?.super_admin ?? false;
  const { mutate, isPending } = useWrite("CreateUser", {
    onSuccess: () => {
      notifications.show({ message: "Created user.", color: "green" });
      inv(["ListUsers"], ["ListGroups"]);
      close();
    },
  });

  const form = useForm({
    mode: "controlled",
    initialValues: {
      username: "",
      password: "",
      passwordConfirm: "",
      groups: [],
      cidr_whitelist: [],
      admin: false,
      super_admin: false,
      enabled: true,
    },
    validate: {
      username: (username) =>
        username.length ? null : "Username cannot be empty",
      // No password rule: it is optional (see its description), the
      // user can set one on their profile later.
      passwordConfirm: (passwordConfirm, form) =>
        passwordConfirm !== form.password ? "Passwords do not match" : null,
    },
  });
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit(({ password, passwordConfirm: _, ...user }) =>
            mutate({ ...user, password: password || undefined }),
          )}
        />
      )}
    >
      <TextInput
        {...form.getInputProps("username")}
        autoFocus
        label="Username"
        placeholder="Enter username"
        key={form.key("username")}
      />
      <PasswordInput
        {...form.getInputProps("password")}
        label="Password"
        description="Optional: without one the user logs in through an external login provider only."
        placeholder="Enter password"
        size="sm"
        key={form.key("password")}
      />
      <PasswordInput
        {...form.getInputProps("passwordConfirm")}
        label="Confirm password"
        placeholder="Confirm password"
        size="sm"
        key={form.key("passwordConfirm")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips the user may access Cicada from. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      {superAdmin && (
        <>
          <Group justify="space-between">
            <Text>Admin</Text>
            <EnableSwitch
              {...form.getInputProps("admin", { type: "checkbox" })}
              key={form.key("admin")}
              onKeyDown={(e) => {
                e.stopPropagation();
                if (e.key === "Enter") {
                  e.preventDefault();
                  form.setFieldValue("admin", !form.values.admin);
                }
              }}
            />
          </Group>
          <Group justify="space-between">
            <Text>Super Admin</Text>
            <EnableSwitch
              {...form.getInputProps("super_admin", { type: "checkbox" })}
              key={form.key("super_admin")}
              onKeyDown={(e) => {
                e.stopPropagation();
                if (e.key === "Enter") {
                  e.preventDefault();
                  form.setFieldValue("super_admin", !form.values.super_admin);
                }
              }}
            />
          </Group>
        </>
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create User
      </Button>
    </Stack>
  );
}
