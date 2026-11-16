use std::{collections::BTreeSet, sync::LazyLock};

use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp,
  capability::Capability::{self, *},
  policy::PolicyId,
};

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RoleId(pub String);

crate::resource_id!(RoleId, "role");

/// A role: a named set of capabilities policies grant on their
/// scopes. A built-in role ([BUILTIN_ROLES]) is granted by its name
/// and kept at its definition while `auto_update` holds; a custom
/// role is granted by its id.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RoleEntity {
  /// The unique role id.
  pub id: RoleId,
  /// The role's name, unique among roles. A built-in role's is
  /// reserved: no custom role takes it.
  pub name: String,
  /// What the role is for.
  pub description: String,
  /// Whether the role is built into Cicada. Policies grant a
  /// built-in role by its name, a custom one by its id.
  pub builtin: bool,
  /// For a built-in role: whether Core keeps it at its built-in
  /// definition, resetting it at startup. Editing the role turns
  /// this off (the role then shows as modified), and ResetRole
  /// turns it on again. Always false on a custom role.
  pub auto_update: bool,
  /// For a built-in role kept at its definition: the built-in roles
  /// whose capabilities it holds as well. Empty otherwise.
  pub includes: Vec<String>,
  /// Every capability the role holds, in catalog order.
  pub capabilities: Vec<Capability>,
  /// The policies granting the role.
  pub policies: Vec<PolicyId>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// A role built into Cicada: a named set of capabilities a policy
/// grants by name. Roles are unioned with the policy's explicit
/// capabilities, and apply to the policy's scopes. See
/// [BUILTIN_ROLES].
#[derive(Debug)]
pub struct BuiltinRole {
  /// The name policies grant the role by.
  pub name: &'static str,
  /// What the role is for.
  pub description: &'static str,
  /// The roles whose capabilities this one holds as well, by name.
  pub includes: &'static [&'static str],
  /// The capabilities this role adds to its includes.
  pub capabilities: &'static [Capability],
}

/// Every built-in role, the one table they are defined in. Core
/// keeps a row for each (its `roles` table, which policies are
/// evaluated from), reset to this definition at startup unless the
/// row was edited. Nothing else spells a role's capabilities. A
/// role builds on others through `includes`, which
/// [BuiltinRole::flattened] resolves.
pub const BUILTIN_ROLES: &[BuiltinRole] = &[
  BuiltinRole {
    name: "base",
    description: "Use search, the dashboard, and the archive \
      overview.",
    includes: &[],
    capabilities: &[SearchRead, CountRead, HealthRead, ArchiveList],
  },
  BuiltinRole {
    name: "reader",
    description: "Read secret values and file contents.",
    includes: &[],
    capabilities: &[
      SecretList,
      SecretRead,
      FileList,
      FileRead,
      EnvironmentList,
      MappingList,
      FilesystemList,
    ],
  },
  BuiltinRole {
    name: "editor",
    description: "Read and update existing secrets and files.",
    includes: &["reader"],
    capabilities: &[SecretUpdate, FileUpdate],
  },
  BuiltinRole {
    name: "writer",
    description: "Read, create, update, rename, move, archive, and \
      restore secrets and files.",
    includes: &["editor"],
    capabilities: &[
      SecretCreate,
      SecretRename,
      SecretMove,
      SecretDelete,
      SecretRestore,
      FileCreate,
      FileRename,
      FileMove,
      FileDelete,
      FileRestore,
    ],
  },
  BuiltinRole {
    name: "environment-manager",
    description: "Manage environments and secret mappings. Does not \
      include purging or access to secret values.",
    includes: &[],
    capabilities: &[
      EnvironmentList,
      EnvironmentCreate,
      EnvironmentUpdate,
      EnvironmentRename,
      EnvironmentMove,
      EnvironmentAttach,
      EnvironmentDelete,
      EnvironmentRestore,
      MappingList,
      MappingCreate,
      MappingUpdate,
      MappingMove,
      MappingDelete,
      EncryptionKeyList,
      EncryptionKeyAttach,
      ProviderList,
      ProviderAttach,
    ],
  },
  BuiltinRole {
    name: "filesystem-manager",
    description: "Manage filesystems. Does not include purging or \
      access to file contents.",
    includes: &[],
    capabilities: &[
      FilesystemList,
      FilesystemCreate,
      FilesystemUpdate,
      FilesystemRename,
      FilesystemSource,
      FilesystemDelete,
      FilesystemRestore,
      EncryptionKeyList,
      EncryptionKeyAttach,
      ProviderList,
      ProviderAttach,
    ],
  },
  BuiltinRole {
    name: "checkpoint-manager",
    description: "Manage the checkpoints of secrets and files. Does \
      not include access to secret values or file contents.",
    includes: &[],
    capabilities: &[
      SecretList,
      FileList,
      EnvironmentList,
      FilesystemList,
      CheckpointUpdate,
      CheckpointDelete,
    ],
  },
  BuiltinRole {
    name: "data-manager",
    description: "Manage secrets, files, environments, filesystems, \
      secret mappings, and checkpoints. Includes full read / write \
      access to secret values and file contents. Does not include \
      purging.",
    includes: &[
      "writer",
      "environment-manager",
      "filesystem-manager",
      "checkpoint-manager",
    ],
    capabilities: &[],
  },
  BuiltinRole {
    name: "key-manager",
    description: "Manage encryption keys. Does not include purging, \
      key custody, or use through WrapKey / UnwrapKey.",
    includes: &[],
    capabilities: &[
      EncryptionKeyList,
      EncryptionKeyRead,
      EncryptionKeyCreate,
      EncryptionKeyUpdate,
      EncryptionKeyRename,
      EncryptionKeyInitialize,
      EncryptionKeyUninitialize,
      EncryptionKeyRotate,
      EncryptionKeyAttach,
      EncryptionKeyDelete,
      EncryptionKeyRestore,
    ],
  },
  BuiltinRole {
    name: "provider-manager",
    description: "Manage providers. Does not include purging.",
    includes: &[],
    capabilities: &[
      ProviderList,
      ProviderRead,
      ProviderCreate,
      ProviderUpdate,
      ProviderConnect,
      ProviderAttach,
      ProviderDelete,
      ProviderRestore,
    ],
  },
  BuiltinRole {
    name: "device-manager",
    description: "Manage devices and onboarding keys.",
    includes: &[],
    capabilities: &[
      DeviceList,
      DeviceRead,
      DeviceCreate,
      DeviceUpdate,
      DeviceCredential,
      DeviceCommand,
      DeviceDelete,
      OnboardingKeyList,
      OnboardingKeyRead,
      OnboardingKeyCreate,
      OnboardingKeyUpdate,
      OnboardingKeyDelete,
    ],
  },
  BuiltinRole {
    name: "user-manager",
    description: "Manage users. Does not include admins.",
    includes: &[],
    capabilities: &[
      UserList,
      UserRead,
      UserCreate,
      UserUpdate,
      UserAssign,
      UserSession,
      UserCredential,
      UserDelete,
    ],
  },
  BuiltinRole {
    name: "auditor",
    description: "Read the audit log and the metadata of every \
      entity. Does not include access to secret values or file \
      contents.",
    includes: &["base"],
    capabilities: &[
      LogRead,
      SecretList,
      FileList,
      MappingList,
      EnvironmentList,
      FilesystemList,
      EncryptionKeyList,
      EncryptionKeyRead,
      ProviderList,
      ProviderRead,
      DeviceList,
      DeviceRead,
      OnboardingKeyList,
      OnboardingKeyRead,
      UserList,
      UserRead,
      PolicyRead,
      RoleRead,
    ],
  },
  BuiltinRole {
    name: "manager",
    description: "Every capability, including purging and key \
      custody.",
    includes: &[
      "data-manager",
      "key-manager",
      "provider-manager",
      "device-manager",
      "user-manager",
      "auditor",
    ],
    capabilities: &[
      EncryptionKeyCustody,
      EncryptionKeyWrap,
      SecretPurge,
      FilePurge,
      EnvironmentPurge,
      FilesystemPurge,
      EncryptionKeyPurge,
      ProviderPurge,
      PolicyCreate,
      PolicyUpdate,
      PolicyDelete,
      RoleCreate,
      RoleUpdate,
      RoleDelete,
    ],
  },
];

/// The names of the built-in roles a release dropped or renamed.
/// Core turns the row of each into a custom role at startup, which
/// keeps its capabilities and the policies granting it. A name goes
/// here in the release that drops it from [BUILTIN_ROLES], and it
/// stays here for good: no later built-in role takes it again.
///
/// Only these names are retired. A built-in row with a name neither
/// list has belongs to a newer Cicada version that ran on the
/// database before a downgrade: Core leaves it as it is, so the
/// upgrade back finds it still built in.
pub const RETIRED_BUILTIN_ROLES: &[&str] = &[];

/// The built-in role of the name.
pub fn builtin_role(name: &str) -> Option<&'static BuiltinRole> {
  BUILTIN_ROLES.iter().find(|role| role.name == name)
}

/// Each [BUILTIN_ROLES] entry's flattened capabilities, index
/// aligned with the table.
static FLATTENED: LazyLock<Vec<Vec<Capability>>> =
  LazyLock::new(|| {
    BUILTIN_ROLES
      .iter()
      .map(|role| {
        let mut capabilities = BTreeSet::new();
        flatten_into(role, &mut Vec::new(), &mut capabilities);
        capabilities.into_iter().collect()
      })
      .collect()
  });

/// Adds `role`'s capabilities and its includes' to `capabilities`.
/// `path` holds the roles being flattened, so a cycle stops instead
/// of recursing forever (the table's tests refuse one). An unknown
/// include adds nothing (refused there too).
fn flatten_into(
  role: &'static BuiltinRole,
  path: &mut Vec<&'static str>,
  capabilities: &mut BTreeSet<Capability>,
) {
  if path.contains(&role.name) {
    return;
  }
  path.push(role.name);
  capabilities.extend(role.capabilities);
  for include in
    role.includes.iter().filter_map(|name| builtin_role(name))
  {
    flatten_into(include, path, capabilities);
  }
  path.pop();
}

impl BuiltinRole {
  /// Every capability the role holds, its includes' included,
  /// deduped and in catalog order.
  pub fn flattened(&self) -> &'static [Capability] {
    BUILTIN_ROLES
      .iter()
      .position(|role| role.name == self.name)
      .map_or(&[], |index| &FLATTENED[index])
  }
}

#[cfg(test)]
mod tests {
  use std::collections::HashSet;

  use strum::IntoEnumIterator as _;

  use super::*;

  /// The admin-only powers' areas. A capability in one of them would let
  /// a policy grant an admin-only power, so the catalog never has one.
  const ROOT_AREAS: &[&str] = &[
    "admin",
    "login_provider",
    "trusted_issuer",
    "supporter_key",
    "app_key",
    "host_path",
    "kms_flag",
    "custody",
  ];

  fn role(name: &str) -> &'static BuiltinRole {
    builtin_role(name).unwrap_or_else(|| panic!("no role {name}"))
  }

  /// The names are unique and in kebab case, and each role says
  /// what it is for.
  #[test]
  fn names_are_unique() {
    let mut names = HashSet::new();
    for role in BUILTIN_ROLES {
      assert!(names.insert(role.name), "{} twice", role.name);
      assert!(
        !role.name.is_empty()
          && role
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-'),
        "{}",
        role.name
      );
      assert!(!role.description.is_empty(), "{}", role.name);
    }
  }

  /// A retired name is retired once and is no built-in role's: the
  /// startup sync would otherwise retire the row it just wrote.
  #[test]
  fn retired_names_stay_retired() {
    let mut retired = HashSet::new();
    for name in RETIRED_BUILTIN_ROLES {
      assert!(retired.insert(name), "{name} retired twice");
      assert!(
        builtin_role(name).is_none(),
        "{name} is retired and built in"
      );
    }
  }

  /// Every include names a role, and no role includes itself
  /// through any chain.
  #[test]
  fn includes_exist_without_cycles() {
    fn visit(role: &BuiltinRole, path: &mut Vec<&'static str>) {
      for include in role.includes {
        assert!(
          !path.contains(include),
          "cycle: {} -> {include}",
          path.join(" -> ")
        );
        let included = builtin_role(include).unwrap_or_else(|| {
          panic!("{} includes unknown role {include}", role.name)
        });
        path.push(included.name);
        visit(included, path);
        path.pop();
      }
    }
    for role in BUILTIN_ROLES {
      visit(role, &mut vec![role.name]);
    }
  }

  /// A role lists neither a capability twice nor one its includes
  /// already hold: the table stays minimal.
  #[test]
  fn no_redundant_capabilities() {
    for role in BUILTIN_ROLES {
      let mut own = HashSet::new();
      for capability in role.capabilities {
        assert!(own.insert(capability), "{} {capability}", role.name);
      }
      for include in role.includes {
        for capability in builtin_role(include).unwrap().flattened() {
          assert!(
            !own.contains(capability),
            "{} lists {capability}, which {include} holds",
            role.name
          );
        }
      }
    }
  }

  /// Flattening unions the includes, transitively.
  #[test]
  fn flattening() {
    assert_eq!(
      role("reader").flattened(),
      [
        Capability::SecretList,
        Capability::SecretRead,
        Capability::FileList,
        Capability::FileRead,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FilesystemList,
      ]
    );
    let writer = role("writer").flattened();
    for capability in role("editor").flattened() {
      assert!(writer.contains(capability), "{capability}");
    }
    assert!(writer.contains(&Capability::SecretRead));
    assert!(writer.contains(&Capability::FileMove));
    let data_manager = role("data-manager").flattened();
    assert!(data_manager.contains(&Capability::SecretRead));
    assert!(data_manager.contains(&Capability::FilesystemSource));
    assert!(data_manager.contains(&Capability::CheckpointDelete));
    // The container managers reference providers and keys, the
    // policy's scopes deciding which, without reading the data.
    for name in ["environment-manager", "filesystem-manager"] {
      let manager = role(name).flattened();
      assert!(
        manager.contains(&Capability::ProviderAttach),
        "{name}"
      );
      assert!(
        manager.contains(&Capability::EncryptionKeyAttach),
        "{name}"
      );
      assert!(!manager.contains(&Capability::SecretRead), "{name}");
      assert!(!manager.contains(&Capability::FileRead), "{name}");
    }
  }

  /// Each `<area>-manager` role holds every capability of its
  /// areas, its lists included, apart from the purges, key custody,
  /// and WrapKey use.
  #[test]
  fn area_managers_cover_their_areas() {
    for (name, areas) in [
      ("environment-manager", &["environment", "mapping"][..]),
      ("filesystem-manager", &["filesystem"]),
      ("checkpoint-manager", &["checkpoint"]),
      ("key-manager", &["encryption_key"]),
      ("provider-manager", &["provider"]),
      ("device-manager", &["device", "onboarding_key"]),
      ("user-manager", &["user"]),
    ] {
      let held = role(name).flattened();
      for capability in
        Capability::iter().filter(|c| areas.contains(&c.area()))
      {
        if ["purge", "custody", "wrap"].contains(&capability.verb()) {
          continue;
        }
        assert!(
          held.contains(&capability),
          "{name} lacks {capability}"
        );
      }
    }
  }

  /// `manager` holds every capability, purge included.
  #[test]
  fn manager_holds_everything() {
    let manager = role("manager").flattened();
    for capability in Capability::iter() {
      assert!(manager.contains(&capability), "{capability}");
    }
  }

  /// `reader` and `base` hold reads and lists alone, and no role
  /// but `manager` purges or takes custody of keys.
  #[test]
  fn reader_writes_nothing() {
    for name in ["reader", "base"] {
      for capability in role(name).flattened() {
        assert!(
          ["read", "list"].contains(&capability.verb()),
          "{name}: {capability}"
        );
      }
    }
    for role in BUILTIN_ROLES.iter().filter(|r| r.name != "manager") {
      for capability in role.flattened() {
        assert!(
          !["purge", "custody"].contains(&capability.verb()),
          "{}: {capability}",
          role.name
        );
      }
    }
  }

  /// No role holds an admin-only power: the catalog has no capability in a
  /// admin-only area, and roles hold catalog capabilities alone.
  #[test]
  fn no_admin_only_powers() {
    for capability in Capability::iter() {
      assert!(
        !ROOT_AREAS.contains(&capability.area()),
        "{capability} would grant an admin-only power"
      );
    }
  }
}
