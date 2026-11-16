//! The environment tree: paths and their order, id-or-path
//! references, sibling-scoped names, ancestor expansion, rename /
//! reparent (and what concurrent ones do), the archive / restore
//! rules and the Vault folder collision rule, race free.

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
      checkpoint_retention: None,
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
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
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
  // Many references at once, in request order: by path (slashes
  // tolerated, as the audit trail of an interpolated read records
  // them) or by id, `None` where nothing matches.
  let resolved = query::environment::resolve_environment_refs(&[
    String::from("tree/prod/eu"),
    String::from("/tree/"),
    String::from("tree/nope"),
    prod.id.0.clone(),
  ])
  .await
  .unwrap()
  .into_iter()
  .map(|environment| environment.map(|environment| environment.path))
  .collect::<Vec<_>>();
  assert_eq!(
    resolved,
    [
      Some(String::from("tree/prod/eu")),
      Some(String::from("tree")),
      None,
      Some(String::from("tree/prod")),
    ]
  );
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
  // The path order keeps a subtree together: `tree-other`, whose
  // name merely continues `tree`, sorts after all of `tree/...`
  // (though `-` sorts before `/` byte-wise), and descending is the
  // exact reverse.
  let tree_order = |desc: bool| async move {
    let listed = query::environment::list_all_environments(
      None,
      &[String::from("tree")],
      Page::ALL,
      Sort {
        by: cicada_client::entities::environment::EnvironmentSortBy::Name,
        desc: Some(desc),
      },
    )
    .await
    .unwrap();
    paths(&listed)
      .into_iter()
      .filter(|path| path.starts_with("tree"))
      .collect::<Vec<_>>()
  };
  let ascending = [
    "tree",
    "tree/dev",
    "tree/prod",
    "tree/prod/eu",
    "tree-other",
    "tree-other/prod",
  ];
  assert_eq!(tree_order(false).await, ascending);
  let mut descending = ascending;
  descending.reverse();
  assert_eq!(tree_order(true).await, descending);

  // A path that spells another environment's id (nothing forbids
  // such a name) never shadows the id: a reference resolves to
  // one environment, by get_environment and in batches alike. The
  // impostor exists first and the real one is inserted after it
  // (by hand, to know its id up front), so a lookup matching id
  // or path without preferring the id meets the impostor first.
  let real_uuid = crate::db::sql::new_id();
  let real = EnvironmentId::from_u128(real_uuid.as_u128());
  let impostor = create(&real.0, None).await.unwrap();
  sqlx::query(
    "INSERT INTO environments (id, name, path, created_at, updated_at)
     VALUES ($1, 'impostor-real', 'impostor-real', now(), now())",
  )
  .bind(real_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(
    query::environment::get_environment(&real.0)
      .await
      .unwrap()
      .id,
    real
  );
  assert_eq!(
    query::environment::resolve_environment_refs(
      std::slice::from_ref(&real.0)
    )
    .await
    .unwrap()[0]
      .as_ref()
      .map(|environment| environment.id.clone()),
    Some(real.clone())
  );
  purge_env(&impostor.id).await;
  purge_env(&real).await;

  // The name rule at the api boundary: one path segment, without
  // the separators of the environment list grammars (`env=a+b`,
  // `?env=a&…`, spec parameters, specs split on `;` or a line
  // break), on create and rename alike.
  for name in [
    "", "a/b", ".", "..", "a\0b", "c++", "a,b", "a&b", "a|b", "a;b",
    "a?b", "a=b", "a\nb", "a\rb",
  ] {
    let err = CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err = UpdateEnvironment {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: root.id.clone(),
      name: Some(String::from(name)),
      parent: None,
      description: None,
      encryption_key: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  assert_eq!(
    query::environment::fetch_any(&root.id).await.unwrap().name,
    "tree"
  );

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
  let folder = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("db/password"),
      environment: dev.id.clone(),
      description: String::new(),
    },
  )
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
      checkpoint_retention: None,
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
  // A `:` would split every interpolation reference to the name
  // (`[[db:url]]` reads as `db` with a missing value behaviour).
  let err = create_secret("url:db").await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("':'"));
  // A plain secret named like the child collides too: `dev/db`
  // over the Vault api would address the child, never the secret.
  let err = query::secret::ensure_no_child_environment_collision(
    crate::db::pool(),
    &dev.id,
    &["db"],
    StatusCode::BAD_REQUEST,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  query::secret::ensure_no_child_environment_collision(
    crate::db::pool(),
    &dev.id,
    &["other/x", "plain", "db-2"],
    StatusCode::BAD_REQUEST,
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

  // A batch restore brings parents back first, whichever order
  // the request lists them in, and answers in request order.
  let batch_parent = create("batch", Some(&dev.id)).await.unwrap();
  let batch_child =
    create("leaf", Some(&batch_parent.id)).await.unwrap();
  let restore_batch = |ids: Vec<EnvironmentId>| {
    let client = admin.clone();
    async move {
      cicada_client::api::write::BatchRestoreEnvironments { ids }
        .resolve(&write_args(client))
        .await
    }
  };
  for ids in [
    vec![batch_child.id.clone(), batch_parent.id.clone()],
    vec![batch_parent.id.clone(), batch_child.id.clone()],
  ] {
    query::environment::batch_delete_environments(vec![
      batch_parent.id.clone(),
      batch_child.id.clone(),
    ])
    .await
    .unwrap();
    let restored = restore_batch(ids.clone()).await.unwrap();
    assert_eq!(
      restored.iter().map(|e| e.id.0.clone()).collect::<Vec<_>>(),
      ids.iter().map(|id| id.0.clone()).collect::<Vec<_>>()
    );
    assert!(restored.iter().all(|e| e.archived.is_none()));
    assert_eq!(
      query::environment::get_environment("tree2/dev/batch/leaf")
        .await
        .unwrap()
        .id,
      batch_child.id
    );
  }
  // The child alone still waits for its parent (409).
  query::environment::batch_delete_environments(vec![
    batch_parent.id.clone(),
    batch_child.id.clone(),
  ])
  .await
  .unwrap();
  let err = restore_batch(vec![batch_child.id.clone()])
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);

  // The collision checks of both sides serialize on the parent's
  // row: an environment write placing a child holds it FOR NO KEY
  // UPDATE, a secret write FOR SHARE, so a secret create racing a
  // child create waits for it, then sees the child (400) — never
  // both landing. Played out by hand: a transaction inserting the
  // child `race` under the parent lock, the create waiting on it.
  let dev_uuid = crate::db::sql::id_uuid(&dev.id).unwrap();
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query(
    "SELECT 1 FROM environments WHERE id = $1 FOR NO KEY UPDATE",
  )
  .bind(dev_uuid)
  .execute(&mut *tx)
  .await
  .unwrap();
  let race = crate::db::sql::new_id();
  sqlx::query(
    "INSERT INTO environments
       (id, name, parent, path, created_at, updated_at)
     VALUES ($1, 'race', $2, 'tree2/dev/race', now(), now())",
  )
  .bind(race)
  .bind(dev_uuid)
  .execute(&mut *tx)
  .await
  .unwrap();
  let racing =
    tokio::spawn(query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from("race/password"),
        environment: dev.id.clone(),
        description: String::new(),
      },
    ));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!racing.is_finished(), "the create waits on the parent");
  tx.commit().await.unwrap();
  let err = racing.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // The other way around: a secret write holding the environment
  // FOR SHARE while it inserts `race2/password`, and the child
  // `race2` create waiting on it.
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query("SELECT 1 FROM environments WHERE id = $1 FOR SHARE")
    .bind(dev_uuid)
    .execute(&mut *tx)
    .await
    .unwrap();
  sqlx::query(
    "INSERT INTO secrets
       (id, name, environment, created_at, updated_at)
     VALUES ($1, 'race2/password', $2, now(), now())",
  )
  .bind(crate::db::sql::new_id())
  .bind(dev_uuid)
  .execute(&mut *tx)
  .await
  .unwrap();
  let racing = tokio::spawn(query::environment::create_environment(
    CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(dev.id.clone()),
      name: String::from("race2"),
      description: String::new(),
      encryption_key: None,
    },
  ));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!racing.is_finished(), "the create waits on the secret");
  tx.commit().await.unwrap();
  let err = racing.await.unwrap().unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let race = EnvironmentId::from_u128(race.as_u128());

  // Two writes locking the same rows in opposite orders (as
  // crossing reparents do, each moving under the other's subtree)
  // deadlock, and Postgres aborts one: a retryable 409 at the
  // dispatcher, never a 500.
  // Both hold their first lock before either asks for the second.
  let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
  let lock_both = |first: uuid::Uuid, second: uuid::Uuid| {
    let barrier = barrier.clone();
    async move {
      let mut tx = crate::db::pool().begin().await.unwrap();
      let lock =
        "SELECT 1 FROM environments WHERE id = $1 FOR UPDATE";
      sqlx::query(lock)
        .bind(first)
        .execute(&mut *tx)
        .await
        .unwrap();
      barrier.wait().await;
      sqlx::query(lock)
        .bind(second)
        .execute(&mut *tx)
        .await
        .map(|_| ())
    }
  };
  let root_uuid = crate::db::sql::id_uuid(&root.id).unwrap();
  let (first, second) = tokio::join!(
    lock_both(root_uuid, dev_uuid),
    lock_both(dev_uuid, root_uuid)
  );
  let err = first.err().or(second.err()).expect("one side deadlocks");
  let err = mogh_error::Error::from(
    mogh_error::anyhow::Error::from(err).context("Failed to lock"),
  );
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  // The crossing reparents themselves: never both committed, so
  // never a cycle — the loser is a cycle refusal (400) or the
  // deadlock (409).
  let cross_a = create("cross-a", None).await.unwrap();
  let cross_a_child =
    create("child", Some(&cross_a.id)).await.unwrap();
  let cross_b = create("cross-b", None).await.unwrap();
  let cross_b_child =
    create("child", Some(&cross_b.id)).await.unwrap();
  let (first, second) = tokio::join!(
    update(&cross_a.id, None, Some(&cross_b_child.id.0)),
    update(&cross_b.id, None, Some(&cross_a_child.id.0)),
  );
  let statuses = [first, second].map(|res| {
    res.map_err(|e| {
      crate::db::sql::conflict_on_unique_violation(e).status
    })
  });
  assert_eq!(
    statuses.iter().filter(|res| res.is_ok()).count(),
    1,
    "{statuses:?}"
  );
  assert!(statuses.iter().all(|res| matches!(
    res,
    Ok(_) | Err(StatusCode::BAD_REQUEST | StatusCode::CONFLICT)
  )));

  // Parent before child: an update renaming in place (or naming
  // its current parent again) locks the parent before its own row,
  // the order a rename of the parent takes them in (its row, then
  // the child's in the path rewrite), so the two queue on the
  // parent instead of deadlocking, and both commit, the child's
  // path built on the parent's new one. Played out by hand: a
  // transaction renaming `order` holds its row while the child's
  // rename starts, then its rewrite reaches the child.
  let order = create("order", None).await.unwrap();
  let order_child = create("child", Some(&order.id)).await.unwrap();
  let order_uuid = crate::db::sql::id_uuid(&order.id).unwrap();
  let order_child_uuid =
    crate::db::sql::id_uuid(&order_child.id).unwrap();
  for (round, parent) in [(1, None), (2, Some(order.id.0.as_str()))] {
    let order_name = format!("order{round}");
    let child_name = format!("renamed{round}");
    let mut tx = crate::db::pool().begin().await.unwrap();
    sqlx::query(
      "SELECT 1 FROM environments WHERE id = $1 FOR UPDATE",
    )
    .bind(order_uuid)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
      "UPDATE environments SET name = $2, path = $2 WHERE id = $1",
    )
    .bind(order_uuid)
    .bind(&order_name)
    .execute(&mut *tx)
    .await
    .unwrap();
    let renaming = tokio::spawn(update(
      &order_child.id,
      Some(&child_name),
      parent,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
      !renaming.is_finished(),
      "the rename waits on the parent"
    );
    sqlx::query(
      "UPDATE environments SET path = $2 || '/' || name WHERE id = $1",
    )
    .bind(order_child_uuid)
    .bind(&order_name)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
      renaming.await.unwrap().unwrap().path,
      format!("{order_name}/{child_name}")
    );
  }
  // A rename's path rewrite leaves alone a descendant a concurrent
  // reparent moved out from under it while the rewrite waited on
  // the row: a transaction moving `mover/child` under `dest`
  // holds it, `mover`'s rename waits on it, and the child keeps
  // the path its move gave it.
  let mover = create("mover", None).await.unwrap();
  let mover_child = create("child", Some(&mover.id)).await.unwrap();
  let dest = create("dest", None).await.unwrap();
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query(
    "UPDATE environments SET parent = $2, path = 'dest/child'
     WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&mover_child.id).unwrap())
  .bind(crate::db::sql::id_uuid(&dest.id).unwrap())
  .execute(&mut *tx)
  .await
  .unwrap();
  let renaming =
    tokio::spawn(update(&mover.id, Some("mover2"), None));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!renaming.is_finished(), "the rewrite waits on the child");
  tx.commit().await.unwrap();
  assert_eq!(renaming.await.unwrap().unwrap().path, "mover2");
  let moved = query::environment::fetch_any(&mover_child.id)
    .await
    .unwrap();
  assert_eq!(moved.path, "dest/child");
  assert_eq!(moved.parent.as_ref(), Some(&dest.id));
  // Nor does a child created under a descendant while an
  // ancestor's rename is under way keep the old path: the create
  // locks the ancestors (FOR KEY SHARE) against the rename's row
  // lock, so it waits for the rename and builds on its paths.
  let grand = create("grand", None).await.unwrap();
  let grand_mid = create("mid", Some(&grand.id)).await.unwrap();
  let grand_uuid = crate::db::sql::id_uuid(&grand.id).unwrap();
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query("SELECT 1 FROM environments WHERE id = $1 FOR UPDATE")
    .bind(grand_uuid)
    .execute(&mut *tx)
    .await
    .unwrap();
  let creating = tokio::spawn(create("leaf", Some(&grand_mid.id)));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!creating.is_finished(), "the create waits on the rename");
  sqlx::query(
    "UPDATE environments SET name = 'grand2', path = 'grand2'
     WHERE id = $1",
  )
  .bind(grand_uuid)
  .execute(&mut *tx)
  .await
  .unwrap();
  sqlx::query(
    "UPDATE environments SET path = 'grand2/mid' WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&grand_mid.id).unwrap())
  .execute(&mut *tx)
  .await
  .unwrap();
  tx.commit().await.unwrap();
  let grand_leaf = creating.await.unwrap().unwrap();
  assert_eq!(grand_leaf.path, "grand2/mid/leaf");

  // Nor does a corrupt parent cycle (never committed through the
  // api) hang the tree walks: they stop at the repeat.
  let cycle = create("cycle", None).await.unwrap();
  let cycle_child = create("child", Some(&cycle.id)).await.unwrap();
  let cycle_uuid = crate::db::sql::id_uuid(&cycle.id).unwrap();
  let cycle_child_uuid =
    crate::db::sql::id_uuid(&cycle_child.id).unwrap();
  let set_parent = |parent: Option<uuid::Uuid>| async move {
    sqlx::query("UPDATE environments SET parent = $2 WHERE id = $1")
      .bind(cycle_uuid)
      .bind(parent)
      .execute(crate::db::pool())
      .await
      .unwrap();
  };
  set_parent(Some(cycle_child_uuid)).await;
  assert_eq!(
    ids(
      &query::environment::expand_ids_with_ancestors(
        std::slice::from_ref(&cycle_child.id)
      )
      .await
      .unwrap()
    ),
    ids(&[cycle.id.clone(), cycle_child.id.clone()])
  );
  assert_eq!(
    query::environment::descendant_ids(crate::db::pool(), cycle_uuid)
      .await
      .unwrap(),
    [cycle_child_uuid]
  );
  // The subtree entries' walk (`<cycle>/*`) too: the anchor shows
  // up below itself once, and the walk ends. A walk that does not
  // end is cancelled on the server, so a regression fails here
  // rather than leaving a query running on the test database.
  let walked = tokio::time::timeout(
    std::time::Duration::from_secs(10),
    query::environment::descendants_of(&[cycle_uuid]),
  )
  .await;
  let Ok(walked) = walked else {
    sqlx::query(
      "SELECT pg_cancel_backend(pid) FROM pg_stat_activity
       WHERE datname = current_database()
         AND pid <> pg_backend_pid()
         AND query LIKE '%WITH RECURSIVE below%'",
    )
    .execute(crate::db::pool())
    .await
    .unwrap();
    panic!("descendants_of did not end on a parent cycle");
  };
  let mut walked = walked.unwrap();
  walked.sort();
  let mut expected =
    vec![(cycle_uuid, cycle_child_uuid), (cycle_uuid, cycle_uuid)];
  expected.sort();
  assert_eq!(walked, expected);
  set_parent(None).await;

  // Purge the whole tree, leaf first, so nothing leaks out of the
  // suite. Whichever crossing reparent won decides the shape of
  // that part: sweep until it is gone (each pass archives or
  // purges what the children allow).
  let cross = [
    &cross_a_child.id,
    &cross_b_child.id,
    &cross_a.id,
    &cross_b.id,
  ];
  for _ in 0..4 {
    for id in cross {
      let _ =
        query::environment::delete_environment((*id).clone()).await;
    }
  }
  for id in cross {
    assert_eq!(
      query::environment::fetch_any(id).await.unwrap_err().status,
      StatusCode::NOT_FOUND
    );
  }
  for id in [
    &grand_leaf.id,
    &grand_mid.id,
    &grand.id,
    &mover_child.id,
    &dest.id,
    &mover.id,
    &order_child.id,
    &order.id,
    &cycle_child.id,
    &cycle.id,
    &race,
    &batch_child.id,
    &batch_parent.id,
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
