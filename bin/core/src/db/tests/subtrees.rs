//! Subtree entries of policy scopes (`<id>/*`): what they cover,
//! how they follow the tree, the subset rule over them, and how the
//! inspection reads serve them.

use cicada_client::{
  api::{
    read::{
      ExplainAccess, GetEffectiveAccess, GetMyAccess,
      ListEnvironments,
    },
    write::{
      CreateEnvironment, CreatePolicy, RestoreEnvironment,
      UpdateEnvironment, UpdateUser,
    },
  },
  entities::{
    access::{AccessPrincipal, AccessTarget},
    capability::Capability,
    environment::EnvironmentId,
    policy::SUBTREE_SUFFIX,
  },
};
use mogh_resolver::Resolve as _;

use super::*;
use crate::permission::Access;

/// Subtree entries end to end: a policy write stores and reads them
/// back; they cover every environment below the anchor (one created
/// later included), never the anchor or a sibling sharing its
/// prefix; they follow the anchor through renames and moves; a move
/// in takes the read of what moves; archived descendants stay
/// covered for their restore; the subset rule asks for a subtree at
/// or above; the inspection reads name the anchors; and purging the
/// anchor drops the entry.
pub(super) async fn subtree_scopes_suite() {
  use axum::http::StatusCode;

  let admin = admin_client("sub-admin").await;
  let aargs = || write_args(admin.clone());
  let child = |name: &str, parent: &EnvironmentId| {
    let body = CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(parent.clone()),
      name: String::from(name),
      description: String::new(),
      encryption_key: None,
    };
    async move {
      query::environment::create_environment(body)
        .await
        .unwrap()
        .id
    }
  };
  let anchor = environment("sub-app").await;
  let prod = child("prod", &anchor).await;
  let eu = child("eu", &prod).await;
  let sibling = environment("sub-app2").await;
  let elsewhere = environment("sub-elsewhere").await;
  let subtree =
    |id: &EnvironmentId| format!("{}{SUBTREE_SUFFIX}", id.0);
  let policy =
    |name: &str, groups: &[&str], environments: Vec<String>| {
      CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: Some(
          groups.iter().map(|group| group.to_string()).collect(),
        ),
        roles: None,
        capabilities: Some(vec![
          Capability::SecretList,
          Capability::SecretRead,
          Capability::EnvironmentList,
        ]),
        environments: Some(environments),
        filesystems: None,
        encryption_keys: None,
        providers: None,
        managed_groups: None,
      }
    };
  let mut policies = Vec::new();

  // ==== policy writes ====

  let readers =
    policy("sub-readers", &["sub-readers"], vec![subtree(&anchor)])
      .resolve(&aargs())
      .await
      .unwrap();
  assert_eq!(readers.environments, [subtree(&anchor)]);
  assert_eq!(readers.environment_names, ["sub-app/*"]);
  policies.push(readers.id.clone());
  // The anchor and its subtree are two entries.
  let both = policy(
    "sub-both",
    &["sub-both"],
    vec![subtree(&anchor), anchor.0.clone()],
  )
  .resolve(&aargs())
  .await
  .unwrap();
  assert_eq!(both.environments, [anchor.0.clone(), subtree(&anchor)]);
  assert_eq!(both.environment_names, ["sub-app", "sub-app/*"]);
  policies.push(both.id.clone());
  // A path, an unknown anchor, `*` among entries, and a subtree of
  // another kind are refused.
  let unknown = EnvironmentId::from_u128(77);
  for (what, environments) in [
    ("a path", vec![String::from("sub-app/*")]),
    ("an unknown anchor", vec![subtree(&unknown)]),
    (
      "'*' among entries",
      vec![String::from("*"), subtree(&anchor)],
    ),
  ] {
    let err = policy("sub-refused", &["sub-refused"], environments)
      .resolve(&aargs())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{what}");
  }
  let fs = filesystem("sub-fs").await;
  let err = CreatePolicy {
    capabilities: Some(vec![
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: None,
    filesystems: Some(vec![format!("{}{SUBTREE_SUFFIX}", fs.id.0)]),
    ..policy("sub-refused", &["sub-refused"], Vec::new())
  }
  .resolve(&aargs())
  .await
  .unwrap_err();
  assert_eq!(
    err.status,
    StatusCode::BAD_REQUEST,
    "a filesystem subtree"
  );

  // ==== coverage ====

  let reader = user_client(
    "sub-reader",
    false,
    vec![String::from("sub-readers")],
  )
  .await;
  let reader_id = reader.as_user().unwrap().id.clone();
  let reads = async |id: &EnvironmentId| {
    Access::of(&reader)
      .await
      .unwrap()
      .allows(Capability::SecretRead, id)
  };
  assert!(reads(&prod).await && reads(&eu).await);
  assert!(!reads(&anchor).await, "the anchor itself");
  assert!(!reads(&sibling).await, "a sibling sharing the prefix");
  // Created later: covered at once.
  let later = child("later", &anchor).await;
  assert!(reads(&later).await);
  // The listing shows what the subtree covers.
  let listed = ListEnvironments {
    terms: vec![String::from("sub-app")],
    parent: None,
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(reader.clone()))
  .await
  .unwrap()
  .into_iter()
  .map(|environment| environment.path)
  .collect::<Vec<_>>();
  for path in ["sub-app/prod", "sub-app/prod/eu", "sub-app/later"] {
    assert!(listed.iter().any(|listed| listed == path), "{path}");
  }
  assert!(!listed.iter().any(|path| path == "sub-app"));
  assert!(!listed.iter().any(|path| path == "sub-app2"));

  // ==== the tree ====

  let update = |id: &EnvironmentId| UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: None,
  };
  // Renamed and moved, the anchor keeps its subtree.
  UpdateEnvironment {
    name: Some(String::from("sub-apps")),
    ..update(&anchor)
  }
  .resolve(&aargs())
  .await
  .unwrap();
  UpdateEnvironment {
    parent: Some(elsewhere.clone()),
    ..update(&anchor)
  }
  .resolve(&aargs())
  .await
  .unwrap();
  assert!(reads(&prod).await && reads(&eu).await);
  UpdateEnvironment {
    parent: Some(EnvironmentId(String::new())),
    ..update(&anchor)
  }
  .resolve(&aargs())
  .await
  .unwrap();
  // Moved out, a child leaves the subtree.
  UpdateEnvironment {
    parent: Some(EnvironmentId(String::new())),
    ..update(&later)
  }
  .resolve(&aargs())
  .await
  .unwrap();
  assert!(!reads(&later).await);
  // Moving one in hands it to the subtree's holders: the move takes
  // the read of what moves, apart from the naming rule.
  let movers = super::delegation::grant(
    "sub-movers",
    &["sub-mover"],
    &[],
    &[Capability::EnvironmentMove],
    &[&later],
    &[],
    &[],
    &[],
  )
  .await;
  let attach = super::delegation::grant(
    "sub-attachers",
    &["sub-mover"],
    &[],
    &[Capability::EnvironmentAttach, Capability::SecretRead],
    &[&anchor],
    &[],
    &[],
    &[],
  )
  .await;
  let mover =
    user_client("sub-mover", false, vec![String::from("sub-mover")])
      .await;
  let move_in = || UpdateEnvironment {
    parent: Some(anchor.clone()),
    ..update(&later)
  };
  let err = move_in()
    .resolve(&write_args(mover.clone()))
    .await
    .unwrap_err();
  let message = format!("{:#}", err.error);
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{message}");
  assert!(
    message.contains("'secret:read'")
      && !message.contains("a group of this name"),
    "the move rule refuses it: {message}"
  );
  // The read, and the rest of the reader role, which the naming
  // rule takes on the moved path.
  let read_moved = super::delegation::grant(
    "sub-mover-readers",
    &["sub-mover"],
    &["reader"],
    &[],
    &[&later],
    &[],
    &[],
    &[],
  )
  .await;
  move_in().resolve(&write_args(mover)).await.unwrap();
  assert!(reads(&later).await);
  for policy in [movers, attach, read_moved] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }

  // The devices of the subtree's policies hear of what lands below.
  let groups =
    query::policy::subtree_policy_groups(&[crate::db::sql::id_uuid(
      &eu,
    )
    .unwrap()])
    .await
    .unwrap();
  assert!(groups.contains("sub-readers"), "{groups:?}");
  let groups =
    query::policy::subtree_policy_groups(&[crate::db::sql::id_uuid(
      &sibling,
    )
    .unwrap()])
    .await
    .unwrap();
  assert!(!groups.contains("sub-readers"), "{groups:?}");

  // ==== archived descendants ====

  // Still covered: a restorer of the subtree (holding the reader
  // role there, which the naming rule takes) brings one back.
  query::environment::delete_environment(eu.clone())
    .await
    .unwrap();
  let restorers = super::delegation::grant(
    "sub-restorers",
    &["sub-restorer"],
    &["reader"],
    &[Capability::EnvironmentRestore],
    &[&EnvironmentId(subtree(&anchor))],
    &[],
    &[],
    &[],
  )
  .await;
  let restorer = user_client(
    "sub-restorer",
    false,
    vec![String::from("sub-restorer")],
  )
  .await;
  RestoreEnvironment { id: eu.clone() }
    .resolve(&write_args(restorer))
    .await
    .unwrap();
  assert!(reads(&eu).await);
  query::policy::delete_policy(restorers.id).await.unwrap();

  // ==== the subset rule ====

  // A lead holding the read over the subtree, writing its team's
  // policies.
  let leads = query::policy::create_policy(CreatePolicy {
    name: String::from("sub-leads"),
    enabled: true,
    groups: Some(vec![String::from("sub-lead")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::PolicyCreate,
      Capability::UserUpdate,
    ]),
    environments: Some(vec![subtree(&anchor)]),
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: Some(vec![
      String::from("sub-team"),
      String::from("sub-readers"),
    ]),
  })
  .await
  .unwrap();
  let lead = user_client(
    "sub-lead-user",
    false,
    vec![String::from("sub-lead")],
  )
  .await;
  let largs = || write_args(lead.clone());
  for (environments, allowed) in [
    (vec![subtree(&anchor)], true),
    (vec![subtree(&prod)], true),
    (vec![prod.0.clone()], true),
    (vec![anchor.0.clone()], false),
    (vec![subtree(&sibling)], false),
  ] {
    let result =
      policy("sub-team-grant", &["sub-team"], environments.clone())
        .resolve(&largs())
        .await;
    match (result, allowed) {
      (Ok(created), true) => {
        query::policy::delete_policy(created.id).await.unwrap();
      }
      (Err(e), false) => {
        assert_eq!(
          e.status,
          StatusCode::FORBIDDEN,
          "{environments:?}"
        )
      }
      (Ok(_), false) => panic!("{environments:?} must be refused"),
      (Err(e), true) => panic!("{environments:?}: {:#}", e.error),
    }
  }
  // Explicit grants on every environment below cover no subtree:
  // future children would be granted too.
  let explicit = query::policy::create_policy(CreatePolicy {
    environments: Some(vec![prod.0.clone(), eu.0.clone()]),
    ..policy("sub-explicit", &["sub-explicit"], Vec::new())
  })
  .await
  .unwrap();
  let explicit_holder = user_client(
    "sub-explicit-user",
    false,
    vec![String::from("sub-explicit")],
  )
  .await;
  assert!(
    Access::of(&explicit_holder)
      .await
      .unwrap()
      .ensure_covers(
        &crate::permission::Grants::of_policies(vec![
          readers.clone()
        ])
        .access()
      )
      .is_err()
  );
  query::policy::delete_policy(explicit.id).await.unwrap();
  // A group assignment through the subtree: the lead holds it, so it
  // assigns the readers' group within its managed groups.
  let member =
    user_client("sub-member", false, vec![String::from("sub-team")])
      .await;
  let member_id = member.as_user().unwrap().id.clone();
  UpdateUser {
    id: member_id.clone(),
    username: None,
    enabled: None,
    groups: Some(vec![
      String::from("sub-team"),
      String::from("sub-readers"),
    ]),
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&largs())
  .await
  .unwrap();
  query::policy::delete_policy(leads.id).await.unwrap();

  // ==== inspection ====

  let mine = GetMyAccess {}
    .resolve(&read_args(reader.clone()))
    .await
    .unwrap();
  let grant = mine
    .grants
    .iter()
    .find(|grant| grant.capability == Capability::SecretRead)
    .unwrap();
  assert_eq!(grant.subtrees, std::slice::from_ref(&anchor.0));
  assert!(grant.ids.contains(&prod.0) && grant.ids.contains(&eu.0));
  assert!(!grant.ids.iter().any(|id| id.contains('/')));
  let effective = GetEffectiveAccess {
    principal: AccessPrincipal::User(reader_id.0.clone()),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  let capability = effective
    .capabilities
    .iter()
    .find(|capability| {
      capability.capability == Capability::SecretRead
    })
    .unwrap();
  assert_eq!(capability.subtrees, std::slice::from_ref(&anchor.0));
  assert_eq!(capability.subtree_names, ["sub-apps"]);
  let source = &capability.sources[0];
  assert_eq!(source.subtrees, std::slice::from_ref(&anchor.0));
  let explained = ExplainAccess {
    principal: AccessPrincipal::User(reader_id.0.clone()),
    capability: Capability::SecretRead,
    target: Some(AccessTarget::Environment(eu.0.clone())),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert!(explained.allowed);
  assert!(
    explained
      .matched
      .iter()
      .any(|source| source.subtrees == [anchor.0.clone()]),
    "{:?}",
    explained.matched
  );

  // ==== purging the anchor ====

  for id in [&eu, &prod, &later, &anchor] {
    purge_env(id).await;
  }
  let readers = query::policy::get_policy(readers.id.0.clone())
    .await
    .unwrap();
  assert!(
    readers.environments.is_empty(),
    "{:?}",
    readers.environments
  );

  for id in policies {
    query::policy::delete_policy(id).await.unwrap();
  }
  for id in [&sibling, &elsewhere] {
    purge_env(id).await;
  }
  purge_fs(&fs.id).await;
}
