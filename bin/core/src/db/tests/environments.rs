//! The environment tree: paths, sibling-scoped names, ancestor
//! expansion, rename / reparent, the archive / restore rules and
//! the Vault folder collision rule.

use cicada_client::api::write::UpdateEnvironment;
use mogh_error::StatusCode;

use super::*;

/// The tree write paths over the query layer, and the path
/// addressing every consumer resolves through. The api-boundary
/// pieces (name validation, the secret-side collision check) run
/// through their resolvers.
pub(super) async fn environment_tree_suite() {
  use cicada_client::api::write::CreateSecret;
  use mogh_resolver::Resolve as _;

  let admin = user_client("tree-admin", true, Vec::new()).await;
  let create = |name: &str, parent: Option<&EnvironmentId>| {
    let body = CreateEnvironment {
      parent: parent.cloned(),
      name: String::from(name),
      description: String::new(),
      encryption_key: None,
    };
    async move { query::environment::create_environment(body).await }
  };
  let update = |id: &EnvironmentId,
                name: Option<&str>,
                parent: Option<&str>| {
    let body = UpdateEnvironment {
      id: id.clone(),
      name: name.map(String::from),
      parent: parent
        .map(|parent| EnvironmentId(String::from(parent))),
      description: None,
      encryption_key: None,
    };
    async move { query::environment::update_environment(&body).await }
  };
  let paths = |environments: &[cicada_client::entities::environment::EnvironmentRecord]| {
    environments
      .iter()
      .map(|environment| environment.path.clone())
      .collect::<Vec<_>>()
  };

  // Paths: a root's is its name, a child's is its parent's plus
  // the leaf. The parent is given by id or by path.
  let root = create("tree", None).await.unwrap();
  assert_eq!(root.path, "tree");
  assert!(root.parent.is_none());
  let prod = create("prod", Some(&root.id)).await.unwrap();
  assert_eq!(prod.path, "tree/prod");
  assert_eq!(prod.parent.as_ref(), Some(&root.id));
  let eu = create("eu", Some(&prod.id)).await.unwrap();
  assert_eq!(eu.path, "tree/prod/eu");
  let dev = create("dev", Some(&EnvironmentId(String::from("tree"))))
    .await
    .unwrap();
  assert_eq!(dev.path, "tree/dev");
  // A missing parent is a bad request, like any dangling
  // reference.
  let err =
    create("x", Some(&EnvironmentId(String::from("no-such"))))
      .await
      .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // Names are unique among siblings only: `prod` again under
  // `tree` is a unique violation (409 at the dispatcher), `prod`
  // under another root is fine.
  let duplicate = create("prod", Some(&root.id)).await.unwrap_err();
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    StatusCode::CONFLICT
  );
  let other = create("tree-other", None).await.unwrap();
  let other_prod = create("prod", Some(&other.id)).await.unwrap();
  assert_eq!(other_prod.path, "tree-other/prod");

  // Addressing by path (surrounding slashes tolerated); the leaf
  // alone addresses nothing.
  assert_eq!(
    query::environment::get_environment("tree/prod")
      .await
      .unwrap()
      .id,
    prod.id
  );
  assert_eq!(
    query::environment::get_environment("/tree/prod/eu/")
      .await
      .unwrap()
      .id,
    eu.id
  );
  assert_eq!(
    query::environment::get_environment("eu")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  let resolved = query::environment::resolve_environment_paths(&[
    String::from("tree/prod/eu"),
    String::from("tree"),
    String::from("tree/nope"),
  ])
  .await
  .unwrap();
  assert_eq!(resolved.len(), 2);
  // The Vault path resolution takes the longest environment
  // prefix, the rest being the secret name.
  let (found, consumed) = query::environment::find_path_prefixes(&[
    "tree", "prod", "eu", "DB",
  ])
  .await
  .unwrap()
  .into_iter()
  .next()
  .unwrap();
  assert_eq!((found.id, consumed), (eu.id.clone(), 3));
  let (found, consumed) =
    query::environment::find_path_prefixes(&["tree", "nope"])
      .await
      .unwrap()
      .into_iter()
      .next()
      .unwrap();
  assert_eq!((found.id, consumed), (root.id.clone(), 1));
  assert!(
    query::environment::find_path_prefixes(&["nope", "x"])
      .await
      .unwrap()
      .is_empty()
  );

  // Ancestor expansion: root first, a child after its ancestors,
  // an ancestor already present (or listed explicitly later) not
  // repeated.
  let ids = |environments: &[cicada_client::entities::environment::EnvironmentId]| {
    environments.iter().map(|id| id.0.clone()).collect::<Vec<_>>()
  };
  let expanded = query::environment::expand_ids_with_ancestors(
    std::slice::from_ref(&eu.id),
  )
  .await
  .unwrap();
  assert_eq!(
    ids(&expanded),
    ids(&[root.id.clone(), prod.id.clone(), eu.id.clone()])
  );
  let expanded = query::environment::expand_ids_with_ancestors(&[
    prod.id.clone(),
    dev.id.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(
    ids(&expanded),
    ids(&[root.id.clone(), prod.id.clone(), dev.id.clone()])
  );
  let expanded = query::environment::expand_ids_with_ancestors(&[
    prod.id.clone(),
    root.id.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(
    ids(&expanded),
    ids(&[root.id.clone(), prod.id.clone()])
  );
  let expanded = query::environment::expand_with_ancestors(
    std::slice::from_ref(&eu.id),
  )
  .await
  .unwrap();
  assert_eq!(paths(&expanded), ["tree", "tree/prod", "tree/prod/eu"]);
  assert!(
    query::environment::expand_ids_with_ancestors(&[])
      .await
      .unwrap()
      .is_empty()
  );

  // Listings: the children of one environment, and a search /
  // sort by path (a parent right above its children).
  let children = query::environment::list_all_environments(
    Some(crate::db::sql::id_uuid(&root.id).unwrap()),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(paths(&children), ["tree/dev", "tree/prod"]);
  let searched = query::environment::list_all_environments(
    None,
    &[String::from("tree/")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    paths(&searched),
    ["tree/dev", "tree/prod", "tree/prod/eu"]
  );

  // The name rule at the api boundary: one path segment.
  for name in ["", "a/b", ".", "..", "a\0b"] {
    let err = CreateEnvironment {
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }

  // Renaming rewrites the subtree's paths.
  let renamed = update(&root.id, Some("tree2"), None).await.unwrap();
  assert_eq!(renamed.path, "tree2");
  assert_eq!(
    query::environment::get_environment("tree2/prod/eu")
      .await
      .unwrap()
      .id,
    eu.id
  );
  assert_eq!(
    query::environment::get_environment("tree/prod")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // Reparenting moves the subtree; under itself or a descendant
  // is refused; the empty string moves to the root.
  let moved = update(&eu.id, None, Some("tree2")).await.unwrap();
  assert_eq!(moved.path, "tree2/eu");
  assert_eq!(moved.parent.as_ref(), Some(&root.id));
  let err = update(&root.id, None, Some(&eu.id.0)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err =
    update(&root.id, None, Some(&root.id.0)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let rooted = update(&eu.id, None, Some("")).await.unwrap();
  assert_eq!(rooted.path, "eu");
  assert!(rooted.parent.is_none());
  // Reparenting and renaming at once.
  let both = update(&eu.id, Some("eu2"), Some("tree2/prod"))
    .await
    .unwrap();
  assert_eq!(both.path, "tree2/prod/eu2");

  // Archiving refuses active children (archive them first, or in
  // the same batch); a child restores only under an active
  // parent.
  let err = query::environment::delete_environment(other.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  query::environment::delete_environment(other_prod.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(other.id.clone())
    .await
    .unwrap();
  let err =
    update(&eu.id, None, Some(&other.id.0)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "archived parent");
  let err =
    query::environment::restore_environment(other_prod.id.clone())
      .await
      .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(format!("{:#}", err.error).contains("parent"));
  query::environment::restore_environment(other.id.clone())
    .await
    .unwrap();
  let restored =
    query::environment::restore_environment(other_prod.id.clone())
      .await
      .unwrap();
  assert_eq!(restored.path, "tree-other/prod");
  // A whole subtree archives in one batch, and purges in one
  // batch; a purge with a child outside the batch is refused.
  let archived = query::environment::batch_delete_environments(vec![
    other.id.clone(),
    other_prod.id.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(archived.len(), 2);
  let err = query::environment::delete_environment(other.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  let purged = query::environment::batch_delete_environments(vec![
    other.id.clone(),
    other_prod.id.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(purged.len(), 2);
  assert_eq!(
    query::environment::fetch_any(&other.id)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // The restored suffix applies among siblings, and archived
  // descendants follow the restored path.
  let x = create("x", Some(&dev.id)).await.unwrap();
  let y = create("y", Some(&x.id)).await.unwrap();
  query::environment::delete_environment(y.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(x.id.clone())
    .await
    .unwrap();
  let usurper = create("x", Some(&dev.id)).await.unwrap();
  assert_eq!(usurper.path, "tree2/dev/x");
  let restored =
    query::environment::restore_environment(x.id.clone())
      .await
      .unwrap();
  assert_eq!(restored.name, "x (restored)");
  assert_eq!(restored.path, "tree2/dev/x (restored)");
  let restored =
    query::environment::restore_environment(y.id.clone())
      .await
      .unwrap();
  assert_eq!(restored.path, "tree2/dev/x (restored)/y");
  assert_eq!(
    query::environment::get_environment("tree2/dev/x (restored)/y")
      .await
      .unwrap()
      .id,
    y.id
  );

  // The Vault folder collision rule, both ways: no child
  // environment named like an active secret's first `/` folder
  // in the parent, and no such secret once the child exists.
  let folder =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("db/password"),
      environment: dev.id.clone(),
      description: String::new(),
    })
    .await
    .unwrap();
  let err = create("db", Some(&dev.id)).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = update(&usurper.id, Some("db"), None).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = update(&y.id, Some("db"), Some(&dev.id.0))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // Archived secrets do not count.
  query::secret::delete_secret(folder.id.0.clone())
    .await
    .unwrap();
  let db = create("db", Some(&dev.id)).await.unwrap();
  // ...and now the secret side refuses, through the resolver
  // (400), while names without the folder pass.
  let create_secret = |name: &str| {
    let body = CreateSecret {
      name: String::from(name),
      environment: dev.id.clone(),
      description: String::new(),
      data: Some(String::from("value")),
      checkpoint_name: None,
      checkpoint_description: None,
    };
    let client = admin.clone();
    async move { body.resolve(&write_args(client)).await }
  };
  let err = create_secret("db/other").await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("db"));
  // A plain secret named like the child collides too: `dev/db`
  // over the Vault api would address the child, never the secret.
  let err = query::secret::ensure_no_child_environment_collision(
    &dev.id,
    &["db"],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  query::secret::ensure_no_child_environment_collision(
    &dev.id,
    &["other/x", "plain", "db-2"],
  )
  .await
  .unwrap();
  // Nor does an archived secret come back under a name a child
  // environment took meanwhile (409, as for restoring the
  // environment).
  let err = query::secret::restore_secret(folder.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  // Restoring the archived `db/password` secret's environment
  // sibling is the same rule as a 409.
  query::environment::delete_environment(db.id.clone())
    .await
    .unwrap();
  query::secret::restore_secret(folder.id.clone())
    .await
    .unwrap();
  let err = query::environment::restore_environment(db.id.clone())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  query::secret::delete_secret(folder.id.0.clone())
    .await
    .unwrap();

  // Purge the whole tree, leaf first, so nothing leaks out of the
  // suite.
  for id in [
    &db.id,
    &y.id,
    &x.id,
    &usurper.id,
    &eu.id,
    &prod.id,
    &dev.id,
    &root.id,
  ] {
    let record = query::environment::fetch_any(id).await.unwrap();
    if record.archived.is_none() {
      query::environment::delete_environment(id.clone())
        .await
        .unwrap();
    }
    query::environment::delete_environment(id.clone())
      .await
      .unwrap();
  }
}
