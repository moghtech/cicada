use super::*;

/// Pagination and term search through SQL LIMIT/OFFSET and ILIKE,
/// for secrets and environments.
pub(super) async fn pagination_suite() {
  let page_env_a = environment("page-env-a").await;
  let page_env_b = environment("page-env-b").await;
  let mut created = Vec::new();
  for (name, environment) in [
    ("pa", &page_env_a),
    ("pb", &page_env_a),
    ("pc", &page_env_a),
    ("pd", &page_env_b),
    ("50%_off", &page_env_b),
  ] {
    created.push(
      query::secret::create_secret_without_data(
        query::secret::CreateSecretQuery {
          checkpoint_retention: None,
          name: String::from(name),
          environment: environment.clone(),
          description: String::new(),
        },
      )
      .await
      .unwrap(),
    );
  }

  let env_a = [page_env_a.clone()];
  let names = |secrets: Vec<
    cicada_client::entities::secret::SecretListItem,
  >| {
    secrets.into_iter().map(|s| s.name).collect::<Vec<_>>()
  };

  let first = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(first), vec!["pa", "pb"]);
  let second = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(second), vec!["pc"]);
  let past_end = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 5 },
    Default::default(),
  )
  .await
  .unwrap();
  assert!(past_end.is_empty());
  // limit 0 disables pagination, whatever the page
  let all = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 0, page: 3 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(all.len(), 3);

  let envs = query::environment::list_all_environments(
    None,
    &[String::from("page-env")],
    Page { limit: 1, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    envs.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
    vec!["page-env-b"],
  );

  // Term search: every term a case insensitive substring of name.
  let searched = query::secret::list_secrets(
    &env_a,
    &[String::from("P"), String::from("c")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(searched), vec!["pc"]);
  // ILIKE wildcards in terms are escaped: "5%o" matches nothing
  // (would match "50%_off" if % passed through as a wildcard),
  // while a literal "%_of" substring matches.
  let env_b = [page_env_b.clone()];
  let wildcard = query::secret::list_secrets(
    &env_b,
    &[String::from("5%o")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert!(wildcard.is_empty());
  let literal = query::secret::list_secrets(
    &env_b,
    &[String::from("%_of")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(literal), vec!["50%_off"]);

  // The environment term filter matches the same way.
  let searched_envs = query::environment::list_all_environments(
    None,
    &[String::from("ENV-B")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    searched_envs
      .iter()
      .map(|e| e.name.as_str())
      .collect::<Vec<_>>(),
    vec!["page-env-b"],
  );

  // Counts match the unpaginated lists.
  assert_eq!(
    query::secret::count_secrets(None).await.unwrap() as usize,
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
  );
  assert_eq!(
    query::filesystem::count_filesystems(None).await.unwrap()
      as usize,
    query::filesystem::list_all_filesystems(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .len(),
  );
  assert_eq!(
    query::encryption_key::count_encryption_keys(None)
      .await
      .unwrap() as usize,
    query::encryption_key::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      None,
      None
    )
    .await
    .unwrap()
    .len(),
  );

  // Server side sorts hold across pages, so paged tables sort
  // accurately. Descending applies to the name tiebreak too: the
  // full reverse of the ascending order.
  use cicada_client::entities::secret::SecretSortBy;
  let desc = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(names(desc), vec!["pc", "pb"]);
  let desc_rest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 1 },
    Sort::api(SecretSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(names(desc_rest), vec!["pa"]);

  // A timestamp sort's natural direction (sort_desc: None) is
  // newest first; an explicit sort_desc overrides it.
  let newest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::CreatedAt, None),
  )
  .await
  .unwrap();
  assert_eq!(names(newest), vec!["pc", "pb"]);
  let oldest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::CreatedAt, Some(false)),
  )
  .await
  .unwrap();
  assert_eq!(names(oldest), vec!["pa", "pb"]);

  // The environment sort orders by the joined environment name
  // (a select alias), name within an environment.
  let both = [page_env_a.clone(), page_env_b.clone()];
  let by_env = query::secret::list_secrets(
    &both,
    &[],
    Page::ALL,
    Sort::api(SecretSortBy::Environment, None),
  )
  .await
  .unwrap();
  assert_eq!(names(by_env), vec!["pa", "pb", "pc", "50%_off", "pd"]);
  // Descending flips only the sorted column; the name tiebreak
  // stays A to Z within each group.
  let by_env_desc = query::secret::list_secrets(
    &both,
    &[],
    Page::ALL,
    Sort::api(SecretSortBy::Environment, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(
    names(by_env_desc),
    vec!["50%_off", "pd", "pa", "pb", "pc"]
  );

  // Both page params come off the wire, and `limit * page` past
  // i64::MAX used to wrap into a negative OFFSET (a 500, and a
  // panic in a debug build). It saturates instead: an empty page,
  // through SQL (logs, which paginate in the query) and through
  // the in-memory slice (environments).
  let page = Page {
    limit: u32::MAX,
    page: u32::MAX,
  };
  assert!(
    query::log::list_logs(
      query::log::LogFilters::default(),
      &[],
      page,
      Default::default(),
    )
    .await
    .unwrap()
    .is_empty()
  );
  assert!(
    query::environment::list_all_environments(
      None,
      &[],
      page,
      Default::default(),
    )
    .await
    .unwrap()
    .is_empty()
  );

  // Purge (archive + delete) so later suites see an unchanged db.
  for secret in created {
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  }
}

/// The Search endpoint's pg_trgm matching: substring and
/// typo-tolerant similarity matches, archived exclusion, and the
/// filesystem narrowing applied before the per category limit.
pub(super) async fn search_suite() {
  use cicada_client::api::write::{
    CreateDevice, CreatePolicy, CreateUser,
  };
  use cicada_client::entities::node::NodeKind;

  let fs_a = filesystem("srch-fs-alpha").await;
  let fs_b = filesystem("srch-fs-beta").await;
  let create_node = async |fs: &str, name: String| {
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: cicada_client::entities::filesystem::FilesystemId(
        String::from(fs),
      ),
      parent: 1,
      name,
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap()
  };
  // One matching node on the permitted filesystem, six on the
  // other: with post-hoc filtering the permitted node could be
  // crowded out of the top 5; narrowing in SQL must find it.
  create_node(&fs_a.id.0, String::from("srch-node-mine")).await;
  for i in 0..6 {
    create_node(&fs_b.id.0, format!("srch-node-other-{i}")).await;
  }

  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("alpha-config"),
      environment: environment("srch-env").await,
      description: String::new(),
    },
  )
  .await
  .unwrap();

  // Substring match, case insensitive.
  let res =
    query::search::search(String::from("ALPHA"), None, None, true)
      .await
      .unwrap();
  assert_eq!(res.filesystems.len(), 1);
  assert_eq!(res.filesystems[0].name, "srch-fs-alpha");
  assert_eq!(res.secrets.len(), 1);
  assert_eq!(res.secrets[0].name, "alpha-config");

  // Terms shorter than 3 characters are ignored (they could use no
  // trigram index): a keyword without a longer one matches nothing,
  // and the longer terms of one that has one match on their own.
  for keyword in ["al", " AL ", "al ph", "a l p"] {
    let res =
      query::search::search(String::from(keyword), None, None, true)
        .await
        .unwrap();
    assert!(
      res.filesystems.is_empty()
        && res.secrets.is_empty()
        && res.nodes.is_empty()
        && res.environments.is_empty(),
      "{keyword:?}"
    );
  }
  let res = query::search::search(
    String::from("al ALPHA-config"),
    None,
    None,
    true,
  )
  .await
  .unwrap();
  assert_eq!(
    res.secrets.iter().map(|s| &s.name).collect::<Vec<_>>(),
    vec!["alpha-config"],
  );

  // Typo tolerance via trigram similarity (no substring match).
  let res = query::search::search(
    String::from("alpha-cofnig"),
    None,
    None,
    true,
  )
  .await
  .unwrap();
  assert_eq!(
    res.secrets.iter().map(|s| &s.name).collect::<Vec<_>>(),
    vec!["alpha-config"],
  );

  // Environments match and rank on the full path: with one `prod`
  // per app, `srchapp1/prod` finds that one first (not five
  // similar roots or arbitrary `prod` leaves), and the app alone
  // ranks its root above the deeper path containing it.
  let mut apps = Vec::new();
  for i in 1..=6 {
    let root =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: None,
        name: format!("srchapp{i}"),
        description: String::new(),
        encryption_key: None,
      })
      .await
      .unwrap();
    let prod =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: Some(root.id.clone()),
        name: String::from("prod"),
        description: String::new(),
        encryption_key: None,
      })
      .await
      .unwrap();
    apps.push((root.id, prod.id));
  }
  let top_environments = |keyword: &str| {
    let keyword = String::from(keyword);
    async move {
      query::search::search(keyword, None, None, true)
        .await
        .unwrap()
        .environments
        .into_iter()
        .map(|environment| environment.path)
        .collect::<Vec<_>>()
    }
  };
  assert_eq!(
    top_environments("srchapp1/prod")
      .await
      .first()
      .map(String::as_str),
    Some("srchapp1/prod")
  );
  assert_eq!(
    top_environments("srchapp1").await[..2],
    ["srchapp1", "srchapp1/prod"]
  );
  for (root, prod) in apps {
    purge_env(&prod).await;
    purge_env(&root).await;
  }

  // Filesystem narrowing applies before the limit: the permitted
  // node surfaces even with more matches on other filesystems.
  let res = query::search::search(
    String::from("srch-node"),
    Some(vec![fs_a.id.clone()]),
    None,
    false,
  )
  .await
  .unwrap();
  assert_eq!(
    res.nodes.iter().map(|n| &n.name).collect::<Vec<_>>(),
    vec!["srch-node-mine"],
  );
  assert!(res.policies.is_empty());
  let unrestricted = query::search::search(
    String::from("srch-node"),
    None,
    None,
    true,
  )
  .await
  .unwrap();
  assert_eq!(unrestricted.nodes.len(), 5);

  // The admin-only categories (policies, devices, onboarding keys,
  // users) match for admins, and are empty for everyone else.
  let device = query::device::create_device(CreateDevice {
    name: String::from("srch-admin-device"),
    public_keys: vec![test_public_key("srch-admin-device-pk")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let onboarding_key = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("srch-admin-onboarding"),
      public_key: Some(String::from("srch-admin-onboarding-pk")),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      groups: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("srch-admin-policy"),
    enabled: true,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let user = query::user::create_user(CreateUser {
    username: String::from("srch-admin-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let res = query::search::search(
    String::from("srch-admin"),
    None,
    None,
    true,
  )
  .await
  .unwrap();
  assert_eq!(
    res.devices.iter().map(|d| &d.name).collect::<Vec<_>>(),
    vec!["srch-admin-device"],
  );
  assert_eq!(
    res
      .onboarding_keys
      .iter()
      .map(|k| &k.name)
      .collect::<Vec<_>>(),
    vec!["srch-admin-onboarding"],
  );
  assert_eq!(
    res.policies.iter().map(|p| &p.name).collect::<Vec<_>>(),
    vec!["srch-admin-policy"],
  );
  assert_eq!(
    res.users.iter().map(|u| &u.username).collect::<Vec<_>>(),
    vec!["srch-admin-user"],
  );
  let res = query::search::search(
    String::from("srch-admin"),
    None,
    None,
    false,
  )
  .await
  .unwrap();
  assert!(
    res.devices.is_empty()
      && res.onboarding_keys.is_empty()
      && res.policies.is_empty()
      && res.users.is_empty()
  );
  query::device::delete_device(device.id.0).await.unwrap();
  query::onboarding_key::delete_onboarding_key(onboarding_key.id.0)
    .await
    .unwrap();
  query::policy::delete_policy(policy.id).await.unwrap();
  query::user::delete_user(user.id).await.unwrap();

  // Archived rows never match; empty keywords match nothing.
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let res =
    query::search::search(String::from("alpha"), None, None, true)
      .await
      .unwrap();
  assert!(res.secrets.is_empty());
  let res =
    query::search::search(String::from("  "), None, None, true)
      .await
      .unwrap();
  assert!(res.filesystems.is_empty() && res.nodes.is_empty());

  // The parent's archive hides its children the same way the
  // listings and counts do: a secret in an archived environment
  // and a node on an archived filesystem stop matching (the
  // parent's archive entry is what brings the tree back).
  let hidden_env = environment("srch-hidden-env").await;
  query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("srch-hidden-secret"),
      environment: hidden_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let hidden_fs = filesystem("srch-hidden-fs").await;
  create_node(&hidden_fs.id.0, String::from("srch-hidden-node"))
    .await;
  let hidden = async || {
    let res = query::search::search(
      String::from("srch-hidden"),
      None,
      None,
      true,
    )
    .await
    .unwrap();
    (res.secrets.len(), res.nodes.len())
  };
  assert_eq!(hidden().await, (1, 1));
  query::environment::delete_environment(hidden_env.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(hidden_fs.id.clone())
    .await
    .unwrap();
  assert_eq!(hidden().await, (0, 0), "archived parents hide both");
  // Purge them (the parents cascade their children).
  query::environment::delete_environment(hidden_env)
    .await
    .unwrap();
  query::filesystem::delete_filesystem(hidden_fs.id)
    .await
    .unwrap();

  // Purge everything so later suites see an unchanged db.
  query::secret::delete_secret(secret.id.0).await.unwrap();
  for fs in [fs_a, fs_b] {
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
  }
}

/// The sort matrix over every `SortWhitelist` implementation:
/// for each sortable column, both explicit directions list the
/// same rows, `sort_desc: None` follows the column's natural
/// direction, columns whose keys all flip reverse exactly, and
/// paging one row at a time reproduces the full listing (a
/// deterministic total order — the tiebreaks — with no gaps or
/// duplicates). Plus the direction-independent tiebreak on a
/// tie, `terms` narrowing before the sort, and the provider
/// handlers' non-admin `Endpoint` fallback.
pub(super) async fn sorting_suite() {
  use std::{future::Future, pin::Pin};

  use cicada_client::{
    api::{read::ListProviders, write::CreateDevice},
    entities::{
      api_key::ApiKeySortBy,
      checkpoint::CheckpointSortBy,
      device::DeviceSortBy,
      encryption_key::EncryptionKeySortBy,
      environment::EnvironmentSortBy,
      filesystem::FilesystemSortBy,
      log::LogSortBy,
      node::NodeSortBy,
      onboarding_key::OnboardingKeySortBy,
      policy::PolicySortBy,
      provider::{ProviderKind, ProviderSortBy},
      secret::SecretSortBy,
      secret_mapping::{SecretMappingMode, SecretMappingSortBy},
      user::UserSortBy,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::{
    query::{
      checkpoint as cp, log::LogFilters, provider as fp,
      provider as kp, provider as sp, secret_mapping as sm,
    },
    sql::{SortWhitelist, id_uuid, new_id},
  };

  type Ids = Pin<Box<dyn Future<Output = Vec<String>>>>;

  /// The matrix checks for one family: `list` runs the family's
  /// list query with the sort / page and returns the row ids.
  /// `reversal` is off for a listing with a direction-independent
  /// grouping in front of the sort (nodes: folders first).
  async fn check<T: SortWhitelist + std::fmt::Debug>(
    family: &str,
    variants: &[T],
    reversal: bool,
    list: impl Fn(Sort<T>, Page) -> Ids,
  ) {
    for &by in variants {
      let sort = |desc| Sort { by, desc };
      let asc = list(sort(Some(false)), Page::ALL).await;
      let desc = list(sort(Some(true)), Page::ALL).await;
      let natural = list(sort(None), Page::ALL).await;
      assert!(asc.len() >= 3, "{family} {by:?}: needs rows to sort");
      let mut asc_set = asc.clone();
      asc_set.sort();
      let mut desc_set = desc.clone();
      desc_set.sort();
      assert_eq!(asc_set, desc_set, "{family} {by:?}: same rows");
      let keys = by.sort_keys();
      let expected = if keys.natural_desc { &desc } else { &asc };
      assert_eq!(&natural, expected, "{family} {by:?}: natural");
      if reversal && keys.tiebreak.is_empty() {
        let reversed = asc.iter().rev().cloned().collect::<Vec<_>>();
        assert_eq!(desc, reversed, "{family} {by:?}: exact reversal");
      }
      let mut paged = Vec::new();
      for page in 0..=natural.len() as u32 {
        let rows = list(sort(None), Page { limit: 1, page }).await;
        if rows.is_empty() {
          break;
        }
        paged.extend(rows);
      }
      assert_eq!(paged, natural, "{family} {by:?}: paging");
    }
  }

  // ==== fixtures (three rows per family, one tie each) ====
  let user = query::user::create_user(CreateUser {
    username: String::from("sort-owner"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  for (name, enabled) in [
    ("sort-tie-a", true),
    ("sort-tie-b", false),
    ("sort-tie-c", true),
  ] {
    query::user::create_user(CreateUser {
      username: String::from(name),
      password: None,
      avatar: None,
      enabled,
      groups: None,
      admin: Some(false),
      cidr_whitelist: None,
    })
    .await
    .unwrap();
  }
  let mut sort_devices = Vec::new();
  for (name, enabled) in [
    ("sort-dev-a", true),
    ("sort-dev-b", false),
    ("sort-dev-c", true),
  ] {
    sort_devices.push(
      query::device::create_device(CreateDevice {
        name: String::from(name),
        public_keys: vec![test_public_key(&format!("{name}-pk"))],
        enabled,
        groups: Vec::new(),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      })
      .await
      .unwrap(),
    );
  }
  // The Connected sort orders on a column derived from the live
  // websocket registry, so the matrix has to run with a non-empty
  // connected set — against an empty one the column is constant
  // and every direction agrees by accident. sort-dev-b is the
  // middle name and the disabled row, so it moves under every
  // other sort of the family.
  let connected_device = sort_devices[1].id.clone();
  for (name, enabled) in [
    ("sort-ak-a", true),
    ("sort-ak-b", false),
    ("sort-ak-c", true),
  ] {
    query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: user.id.clone(),
        name: String::from(name),
        key: format!("K_{name}_K"),
        secret: String::from("hash"),
        enabled,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
  }
  for name in ["sort-ok-a", "sort-ok-b", "sort-ok-c"] {
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from(name),
        public_key: Some(format!("{name}-pk")),
        post_quantum: None,
        enabled: true,
        expires_at: None,
        groups: None,
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      },
    )
    .await
    .unwrap();
  }
  for name in ["sort-key-a", "sort-key-b", "sort-key-c"] {
    disk_key(name).await;
  }
  let envs = [
    environment("sort-env-a").await,
    environment("sort-env-b").await,
    environment("sort-env-c").await,
  ];
  for (name, env) in [
    ("sort-secret-a", &envs[0]),
    ("sort-secret-b", &envs[0]),
    ("sort-secret-a", &envs[1]),
  ] {
    query::secret::create_secret_without_data(
      query::secret::CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from(name),
        environment: env.clone(),
        description: String::new(),
      },
    )
    .await
    .unwrap();
  }
  let fs = filesystem("sort-fs-a").await;
  filesystem("sort-fs-b").await;
  filesystem("sort-fs-c").await;
  let file = node(&fs.id, 1, "sort-file-a.txt", NodeKind::File).await;
  node(&fs.id, 1, "sort-file-b.txt", NodeKind::File).await;
  node(&fs.id, 1, "sort-folder", NodeKind::Folder).await;
  let key = seeded_memory_key("sort-cp-key", 81).await;
  for (name, description) in [
    ("sort-cp-a", "same"),
    ("sort-cp-b", "same"),
    ("sort-cp-c", "other"),
  ] {
    cp::create_checkpoint_on(
      &mut crate::db::pool().acquire().await.unwrap(),
      cp::CreateCheckpointQuery {
        id: checkpoint_id(),
        target: CheckpointTarget::Node(file.id.clone()),
        name: Some(String::from(name)),
        description: Some(String::from(description)),
        encryption_key: key.id.clone(),
        data: encrypted_data(name),
      },
    )
    .await
    .unwrap();
  }
  for (name, enabled) in [
    ("sort-pol-a", true),
    ("sort-pol-b", false),
    ("sort-pol-c", true),
  ] {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled,
      groups: None,
      roles: None,
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  }
  // Providers: endpoints ordered against their names, for the
  // Endpoint sort and its non-admin fallback.
  let endpoints = [
    ("sort-sp-a", "https://z.example.com"),
    ("sort-sp-b", "https://m.example.com"),
    ("sort-sp-c", "https://a.example.com"),
  ];
  let mut provider_ids = Vec::new();
  for (name, endpoint) in endpoints {
    let id = new_id();
    provider_ids.push(id);
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id,
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from(endpoint),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap();
  }
  for (name, endpoint) in endpoints {
    let name = name.replace("sp", "kp");
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name,
      kind: ProviderKind::Vault,
      endpoint: String::from(endpoint),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from("/var/lib/cicada/vault-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap();
  }
  // One remote Cicada Core among the git hosts, for the Kind sort
  // (its credential file satisfies the Cicada credential CHECK).
  for (name, endpoint) in endpoints {
    let name = name.replace("sp", "fp");
    let kind = if name == "sort-fp-b" {
      ProviderKind::Cicada
    } else {
      ProviderKind::Git
    };
    fp::create_provider(fp::CreateProviderQuery {
      auth_endpoint: None,
      kms_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      certificate_path: None,
      certificate_key_path: None,
      cache_ttl_secs: 120,
      credential_id: None,
      id: new_id(),
      name,
      kind,
      endpoint: String::from(endpoint),
      poll_interval_secs: 60,
      token_path: Some(String::from("/run/secrets/git-token")),
      encryption_key: None,
      credential: None,
      jwt_path: None,
    })
    .await
    .unwrap();
  }
  for (i, (name, path)) in [
    ("sort-map-a", "secret/data/x"),
    ("sort-map-b", "secret/data/x"),
    ("sort-map-c", "secret/data/y"),
  ]
  .into_iter()
  .enumerate()
  {
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from(name),
      environment: id_uuid(&envs[2]).unwrap(),
      provider: provider_ids[i],
      position: i as i64,
      mode: SecretMappingMode::Map,
      path: String::from(path),
      field: None,
    })
    .await
    .unwrap();
  }

  // ==== the matrix ====
  check(
    "users",
    &[
      UserSortBy::Username,
      UserSortBy::Enabled,
      UserSortBy::Admin,
      UserSortBy::CreatedAt,
      UserSortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::user::list_all_users(&[], &[], page, sort, None)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  check(
    "devices",
    &[
      DeviceSortBy::Name,
      DeviceSortBy::Enabled,
      DeviceSortBy::Connected,
      DeviceSortBy::CreatedAt,
      DeviceSortBy::UpdatedAt,
    ],
    true,
    {
      let connected = connected_device.clone();
      move |sort, page| {
        let connected = connected.clone();
        Box::pin(async move {
          query::device::list_all_devices(
            &[],
            &[],
            &[connected],
            page,
            sort,
            None,
          )
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
        })
      }
    },
  )
  .await;
  let owner = user.id.clone();
  check(
    "api keys",
    &[
      ApiKeySortBy::Name,
      ApiKeySortBy::Key,
      ApiKeySortBy::Enabled,
      ApiKeySortBy::ExpiresAt,
      ApiKeySortBy::CreatedAt,
      ApiKeySortBy::UpdatedAt,
    ],
    true,
    move |sort, page| {
      let owner = owner.clone();
      Box::pin(async move {
        query::api_key::list_api_keys(owner, &[], page, sort)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  check(
    "onboarding keys",
    &[
      OnboardingKeySortBy::Name,
      OnboardingKeySortBy::ExpiresAt,
      OnboardingKeySortBy::CreatedAt,
      OnboardingKeySortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::onboarding_key::list_all_onboarding_keys(
          &[],
          &[],
          page,
          sort,
          None,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id.0)
        .collect()
      })
    },
  )
  .await;
  check(
    "encryption keys",
    &[
      EncryptionKeySortBy::CreatedAt,
      EncryptionKeySortBy::Name,
      EncryptionKeySortBy::Kind,
      EncryptionKeySortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::encryption_key::list_all_encryption_keys(
          &[],
          page,
          sort,
          None,
          None,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id.0)
        .collect()
      })
    },
  )
  .await;
  check(
    "environments",
    &[
      EnvironmentSortBy::Name,
      EnvironmentSortBy::CreatedAt,
      EnvironmentSortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::environment::list_all_environments(
          None,
          &[],
          page,
          sort,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id.0)
        .collect()
      })
    },
  )
  .await;
  let secret_envs = vec![envs[0].clone(), envs[1].clone()];
  check(
    "secrets",
    &[
      SecretSortBy::Name,
      SecretSortBy::Environment,
      SecretSortBy::CreatedAt,
      SecretSortBy::UpdatedAt,
    ],
    true,
    move |sort, page| {
      let envs = secret_envs.clone();
      Box::pin(async move {
        query::secret::list_secrets(&envs, &[], page, sort)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  check(
    "filesystems",
    &[
      FilesystemSortBy::Name,
      FilesystemSortBy::Repo,
      FilesystemSortBy::CreatedAt,
      FilesystemSortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::filesystem::list_all_filesystems(&[], page, sort, None)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  let fs_id = fs.id.clone();
  check(
    "nodes",
    &[
      NodeSortBy::Name,
      NodeSortBy::Kind,
      NodeSortBy::CreatedAt,
      NodeSortBy::UpdatedAt,
      NodeSortBy::Size,
    ],
    false,
    move |sort, page| {
      let fs_id = fs_id.clone();
      Box::pin(async move {
        query::node::list_child_nodes(fs_id, 1, &[], page, sort)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  // Folders group before files whatever the direction; the files
  // themselves reverse.
  let node_names = |sort: Sort<NodeSortBy>| {
    let fs_id = fs.id.clone();
    async move {
      query::node::list_child_nodes(fs_id, 1, &[], Page::ALL, sort)
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.name)
        .collect::<Vec<_>>()
    }
  };
  assert_eq!(
    node_names(Sort::api(NodeSortBy::Name, Some(false))).await,
    ["sort-folder", "sort-file-a.txt", "sort-file-b.txt"]
  );
  assert_eq!(
    node_names(Sort::api(NodeSortBy::Name, Some(true))).await,
    ["sort-folder", "sort-file-b.txt", "sort-file-a.txt"]
  );
  let target = CheckpointTarget::Node(file.id.clone());
  check(
    "checkpoints",
    &[
      CheckpointSortBy::CreatedAt,
      CheckpointSortBy::Name,
      CheckpointSortBy::Description,
      CheckpointSortBy::UpdatedAt,
    ],
    true,
    move |sort, page| {
      let target = target.clone();
      Box::pin(async move {
        cp::list_checkpoints(target, &[], page, sort)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  // The default is the creation order, newest first: the version
  // order the insert trigger numbers.
  let newest_first = cp::list_checkpoints(
    CheckpointTarget::Node(file.id.clone()),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap()
  .into_iter()
  .map(|checkpoint| checkpoint.name)
  .collect::<Vec<_>>();
  assert_eq!(newest_first, ["sort-cp-c", "sort-cp-b", "sort-cp-a"]);
  check(
    "policies",
    &[
      PolicySortBy::Name,
      PolicySortBy::Enabled,
      PolicySortBy::CreatedAt,
      PolicySortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        query::policy::list_all_policies(&[], &[], page, sort, None)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  // The writes of this suite go through the query layer, which
  // records no log. When the suite runs alone, the logs table is
  // empty for this reason. The suite adds three log rows (two with
  // the same method) for this check, and deletes them after it.
  let log_rows: Vec<uuid::Uuid> = sqlx::query_scalar(
    "INSERT INTO logs (id, operation, method, actor_type, actor_id, \
      actor_name, ip, created_at, updated_at) \
    SELECT gen_random_uuid(), 'Read', 'SortingSuite' || (i % 2), \
      'User', gen_random_uuid(), 'sorting', '10.9.8.7', \
      now() - i * interval '1 second', \
      now() - i * interval '1 second' \
    FROM generate_series(1, 3) AS i \
    RETURNING id",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  check(
    "logs",
    &[LogSortBy::CreatedAt, LogSortBy::Method],
    true,
    |sort, page| {
      Box::pin(async move {
        query::log::list_logs(LogFilters::default(), &[], page, sort)
          .await
          .unwrap()
          .into_iter()
          .map(|r| r.id.0)
          .collect()
      })
    },
  )
  .await;
  sqlx::query("DELETE FROM logs WHERE id = ANY($1)")
    .bind(log_rows)
    .execute(crate::db::pool())
    .await
    .unwrap();
  check(
    "providers",
    &[
      ProviderSortBy::CreatedAt,
      ProviderSortBy::Name,
      ProviderSortBy::Kind,
      ProviderSortBy::Endpoint,
      ProviderSortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        sp::list_all_providers(
          &[],
          page,
          sort,
          Default::default(),
          None,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id.0)
        .collect()
      })
    },
  )
  .await;
  check(
    "secret mappings",
    &[
      SecretMappingSortBy::Position,
      SecretMappingSortBy::Name,
      SecretMappingSortBy::Mode,
      SecretMappingSortBy::Path,
      SecretMappingSortBy::UpdatedAt,
    ],
    true,
    |sort, page| {
      Box::pin(async move {
        sm::list_all_secret_mappings(
          &[],
          page,
          sort,
          None,
          None,
          None,
          false,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id.0)
        .collect()
      })
    },
  )
  .await;

  // ==== ties, terms ====
  // `terms` narrows before the sort; on a tie the tiebreak keeps
  // one (name A to Z) order in both directions.
  let names = |sort: Sort<UserSortBy>| async move {
    query::user::list_all_users(
      &[String::from("sort-tie")],
      &[],
      Page::ALL,
      sort,
      None,
    )
    .await
    .unwrap()
    .into_iter()
    .map(|u| u.username)
    .collect::<Vec<_>>()
  };
  assert_eq!(
    names(Sort::api(UserSortBy::Enabled, Some(false))).await,
    ["sort-tie-b", "sort-tie-a", "sort-tie-c"]
  );
  assert_eq!(
    names(Sort::api(UserSortBy::Enabled, Some(true))).await,
    ["sort-tie-a", "sort-tie-c", "sort-tie-b"]
  );
  // Enabled first is the natural direction.
  assert_eq!(
    names(Sort::api(UserSortBy::Enabled, None)).await,
    ["sort-tie-a", "sort-tie-c", "sort-tie-b"]
  );

  // ==== the non-admin Endpoint fallback ====
  // Endpoints are redacted for non admins, so sorting by them
  // falls back to the default (name) order; admins sort by
  // endpoint.
  let admin =
    read_args(user_client("sort-admin", true, Vec::new()).await);
  let member =
    read_args(listing_user_client("sort-member", Vec::new()).await);
  let by_endpoint_admin = ["sort-sp-c", "sort-sp-b", "sort-sp-a"];
  let by_name = ["sort-sp-a", "sort-sp-b", "sort-sp-c"];
  let listed = |client: crate::auth::middleware::Client| async move {
    ListProviders {
      kind: None,
      serves: None,
      terms: vec![String::from("sort-sp")],
      limit: None,
      page: None,
      sort_by: ProviderSortBy::Endpoint,
      sort_desc: None,
    }
    .resolve(&read_args(client))
    .await
  };
  let names = |providers: Vec<
    cicada_client::entities::provider::ProviderRecord,
  >| {
    providers.into_iter().map(|p| p.name).collect::<Vec<_>>()
  };
  assert_eq!(
    names(listed(admin.client.clone()).await.unwrap()),
    by_endpoint_admin
  );
  assert_eq!(
    names(listed(member.client.clone()).await.unwrap()),
    by_name
  );
  let listed = |client: crate::auth::middleware::Client| async move {
    ListProviders {
      kind: None,
      serves: None,
      terms: vec![String::from("sort-kp")],
      limit: None,
      page: None,
      sort_by: ProviderSortBy::Endpoint,
      sort_desc: None,
    }
    .resolve(&read_args(client))
    .await
  };
  let kp_names = |providers: Vec<
    cicada_client::entities::provider::ProviderRecord,
  >| {
    providers.into_iter().map(|p| p.name).collect::<Vec<_>>()
  };
  assert_eq!(
    kp_names(listed(admin.client.clone()).await.unwrap()),
    ["sort-kp-c", "sort-kp-b", "sort-kp-a"]
  );
  assert_eq!(
    kp_names(listed(member.client.clone()).await.unwrap()),
    ["sort-kp-a", "sort-kp-b", "sort-kp-c"]
  );
  let listed = |client: crate::auth::middleware::Client| async move {
    ListProviders {
      kind: None,
      serves: None,
      terms: vec![String::from("sort-fp")],
      limit: None,
      page: None,
      sort_by: ProviderSortBy::Endpoint,
      sort_desc: None,
    }
    .resolve(&read_args(client))
    .await
  };
  let fp_names = |providers: Vec<
    cicada_client::entities::provider::ProviderRecord,
  >| {
    providers.into_iter().map(|p| p.name).collect::<Vec<_>>()
  };
  assert_eq!(
    fp_names(listed(admin.client.clone()).await.unwrap()),
    ["sort-fp-c", "sort-fp-b", "sort-fp-a"]
  );
  assert_eq!(
    fp_names(listed(member.client.clone()).await.unwrap()),
    ["sort-fp-a", "sort-fp-b", "sort-fp-c"]
  );
  // By kind ('Cicada' before 'Git'), then name.
  for (sort_desc, expected) in [
    (None, ["sort-fp-b", "sort-fp-a", "sort-fp-c"]),
    (Some(true), ["sort-fp-a", "sort-fp-c", "sort-fp-b"]),
  ] {
    let providers = ListProviders {
      kind: None,
      serves: None,
      terms: vec![String::from("sort-fp")],
      limit: None,
      page: None,
      sort_by: ProviderSortBy::Kind,
      sort_desc,
    }
    .resolve(&read_args(admin.client.clone()))
    .await
    .unwrap();
    assert_eq!(fp_names(providers), expected, "{sort_desc:?}");
  }

  // ==== archived listings of the admin families ====

  // Archive the a / b rows of each family, then list them with
  // terms and a page of one: the terms narrow, the whole listing
  // (limit 0) holds exactly the two, and the pages walk it in the
  // same order (most recently archived first).
  let sort_ids = |names: Vec<String>, ids: Vec<String>| {
    names
      .into_iter()
      .zip(ids)
      .filter(|(name, _)| {
        name.ends_with("-a") || name.ends_with("-b")
      })
      .map(|(_, id)| id)
      .collect::<Vec<_>>()
  };
  let providers = sp::list_all_providers(
    &[String::from("sort-sp")],
    Page::ALL,
    Default::default(),
    Default::default(),
    None,
  )
  .await
  .unwrap();
  for id in sort_ids(
    providers.iter().map(|p| p.name.clone()).collect(),
    providers.iter().map(|p| p.id.0.clone()).collect(),
  ) {
    sp::delete_provider(id).await.unwrap();
  }
  let providers = kp::list_all_providers(
    &[String::from("sort-kp")],
    Page::ALL,
    Default::default(),
    Default::default(),
    None,
  )
  .await
  .unwrap();
  for id in sort_ids(
    providers.iter().map(|p| p.name.clone()).collect(),
    providers.iter().map(|p| p.id.0.clone()).collect(),
  ) {
    kp::delete_provider(id).await.unwrap();
  }
  let providers = fp::list_all_providers(
    &[String::from("sort-fp")],
    Page::ALL,
    Default::default(),
    Default::default(),
    None,
  )
  .await
  .unwrap();
  for id in sort_ids(
    providers.iter().map(|p| p.name.clone()).collect(),
    providers.iter().map(|p| p.id.0.clone()).collect(),
  ) {
    fp::delete_provider(id).await.unwrap();
  }
  let keys = query::encryption_key::list_all_encryption_keys(
    &[String::from("sort-key")],
    Page::ALL,
    Default::default(),
    None,
    None,
  )
  .await
  .unwrap();
  for id in sort_ids(
    keys.iter().map(|k| k.name.clone()).collect(),
    keys.iter().map(|k| k.id.0.clone()).collect(),
  ) {
    query::encryption_key::delete_encryption_key(id)
      .await
      .unwrap();
  }

  /// Checks one family's archived listing: `list(terms, page)`
  /// returns the listed names.
  async fn check_archived(
    family: &str,
    term: &str,
    list: impl AsyncFn(
      Vec<String>,
      Option<u32>,
      Option<u32>,
    ) -> Vec<String>,
  ) {
    let all = list(vec![String::from(term)], Some(0), None).await;
    let mut sorted = all.clone();
    sorted.sort();
    assert_eq!(
      sorted,
      [format!("{term}-a"), format!("{term}-b")],
      "{family}: whole listing"
    );
    let first =
      list(vec![String::from(term)], Some(1), Some(0)).await;
    let second =
      list(vec![String::from(term)], Some(1), Some(1)).await;
    assert_eq!(first.len(), 1, "{family}: first page");
    assert_eq!(second.len(), 1, "{family}: second page");
    assert_eq!(
      [first[0].clone(), second[0].clone()],
      [all[0].clone(), all[1].clone()],
      "{family}: paging walks the listing in order"
    );
    // A term matching nothing archived (the c row is active).
    let none = list(vec![format!("{term}-c")], Some(0), None).await;
    assert!(none.is_empty(), "{family}: active rows never list");
  }
  let admin = admin.client.clone();
  check_archived(
    "secret providers",
    "sort-sp",
    async |terms, limit, page| {
      cicada_client::api::read::ListArchivedProviders {
        terms,
        limit,
        page,
      }
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .into_iter()
      .map(|p| p.name)
      .collect()
    },
  )
  .await;
  check_archived(
    "key providers",
    "sort-kp",
    async |terms, limit, page| {
      cicada_client::api::read::ListArchivedProviders {
        terms,
        limit,
        page,
      }
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .into_iter()
      .map(|p| p.name)
      .collect()
    },
  )
  .await;
  check_archived(
    "filesystem providers",
    "sort-fp",
    async |terms, limit, page| {
      cicada_client::api::read::ListArchivedProviders {
        terms,
        limit,
        page,
      }
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .into_iter()
      .map(|p| p.name)
      .collect()
    },
  )
  .await;
  check_archived(
    "encryption keys",
    "sort-key",
    async |terms, limit, page| {
      cicada_client::api::read::ListArchivedEncryptionKeys {
        terms,
        provider: None,
        limit,
        page,
      }
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .into_iter()
      .map(|k| k.name)
      .collect()
    },
  )
  .await;

  // ==== the Connected column is live state, not a column ====

  // The connected device leads the natural (descending) Connected
  // sort whatever its name, and the explicit ascending direction
  // puts it last: the derived column decides, ahead of the
  // last-seen / name tiebreaks.
  let connected = [connected_device.clone()];
  let connected_sorted = async |desc| {
    query::device::list_all_devices(
      &[],
      &[],
      &connected,
      Page::ALL,
      Sort::api(DeviceSortBy::Connected, desc),
      None,
    )
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.id.0)
    .collect::<Vec<_>>()
  };
  let natural = connected_sorted(None).await;
  assert_eq!(natural.first(), Some(&connected_device.0));
  let ascending = connected_sorted(Some(false)).await;
  assert_eq!(ascending.last(), Some(&connected_device.0));
  assert_eq!(natural.len(), ascending.len());
  // With nobody connected the ordering falls through to the
  // tiebreaks, where a middle name and a null last seen never
  // lead.
  let unconnected = query::device::list_all_devices(
    &[],
    &[],
    &[],
    Page::ALL,
    Sort::api(DeviceSortBy::Connected, None),
    None,
  )
  .await
  .unwrap();
  assert_ne!(unconnected.first().unwrap().id.0, connected_device.0);
}

/// The filters the listings apply in their query: the principals in
/// any of the `groups`, the policies naming any of them (`*` naming
/// the policies for everyone), the groups of the `names`, and the
/// archived keys on a `provider`.
pub(super) async fn group_filters_suite() {
  use cicada_client::{
    api::{
      read::{
        ListArchivedEncryptionKeys, ListDevices, ListGroups,
        ListOnboardingKeys, ListPolicies, ListUsers,
      },
      write::CreateDevice,
    },
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::{
    query::{encryption_key as ek, provider as kp},
    sql::{id_uuid, new_id},
  };

  let admin = read_args(admin_client("gf-admin").await);
  let groups =
    |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
  let mut users = Vec::new();
  for (name, of) in [
    ("gf-user-a", &["gf-a"][..]),
    ("gf-user-b", &["gf-b"]),
    ("gf-user-ac", &["gf-a", "gf-c"]),
  ] {
    users.push(user_client(name, false, groups(of)).await);
  }
  let mut devices = Vec::new();
  for (name, of) in
    [("gf-device-a", &["gf-a"][..]), ("gf-device-b", &["gf-b"])]
  {
    devices.push(
      query::device::create_device(CreateDevice {
        name: String::from(name),
        public_keys: vec![test_public_key(name)],
        enabled: true,
        groups: groups(of),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      })
      .await
      .unwrap(),
    );
  }
  let mut onboarding_keys = Vec::new();
  for (name, of) in [
    ("gf-onboarding-a", &["gf-a"][..]),
    ("gf-onboarding-b", &["gf-b"]),
  ] {
    onboarding_keys.push(
      query::onboarding_key::create_onboarding_key(
        query::onboarding_key::CreateOnboardingKeyQuery {
          name: String::from(name),
          public_key: Some(test_public_key(name)),
          post_quantum: None,
          issuer_id: None,
          rule_id: None,
          enabled: true,
          expires_at: None,
          groups: Some(groups(of)),
          cidr_whitelist: Vec::new(),
          device_key_max_age_secs: 0,
          device_delete_after_disconnect_secs: 0,
        },
      )
      .await
      .unwrap(),
    );
  }
  let mut policies = Vec::new();
  for (name, of) in [
    ("gf-policy-a", &["gf-a"][..]),
    ("gf-policy-b", &["gf-b"]),
    ("gf-policy-all", &["*"]),
  ] {
    policies.push(
      query::policy::create_policy(CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: Some(groups(of)),
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: Default::default(),
        managed_groups: Default::default(),
      })
      .await
      .unwrap(),
    );
  }

  // The usernames / names of a listing, sorted.
  fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
  }
  let users_in = async |of: &[&str]| {
    let listed = ListUsers {
      terms: vec![String::from("gf-user")],
      groups: groups(of),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    sorted(listed.into_iter().map(|user| user.username).collect())
  };
  assert_eq!(users_in(&["gf-a"]).await, ["gf-user-a", "gf-user-ac"]);
  assert_eq!(
    users_in(&["gf-c", "gf-b"]).await,
    ["gf-user-ac", "gf-user-b"]
  );
  assert!(users_in(&["gf-none"]).await.is_empty());
  assert_eq!(users_in(&[]).await.len(), 3, "no group filter");

  let devices_in = async |of: &[&str]| {
    let listed = ListDevices {
      terms: vec![String::from("gf-device")],
      groups: groups(of),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    sorted(listed.into_iter().map(|device| device.name).collect())
  };
  assert_eq!(devices_in(&["gf-b"]).await, ["gf-device-b"]);
  assert_eq!(devices_in(&[]).await.len(), 2, "no group filter");

  let onboarding_keys_in = async |of: &[&str]| {
    let listed = ListOnboardingKeys {
      terms: vec![String::from("gf-onboarding")],
      groups: groups(of),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    sorted(listed.into_iter().map(|key| key.name).collect())
  };
  assert_eq!(
    onboarding_keys_in(&["gf-a"]).await,
    ["gf-onboarding-a"]
  );

  // A principal's policies: those of its groups, and everyone's.
  let policies_naming = async |of: &[&str]| {
    let listed = ListPolicies {
      terms: vec![String::from("gf-policy")],
      groups: groups(of),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    sorted(listed.into_iter().map(|policy| policy.name).collect())
  };
  assert_eq!(policies_naming(&["gf-a"]).await, ["gf-policy-a"]);
  assert_eq!(
    policies_naming(&["gf-a", "*"]).await,
    ["gf-policy-a", "gf-policy-all"]
  );

  let named = ListGroups {
    terms: Vec::new(),
    names: groups(&["gf-a", "gf-c", "gf-none"]),
    limit: Some(0),
    page: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    named
      .into_iter()
      .map(|group| group.name)
      .collect::<Vec<_>>(),
    ["gf-a", "gf-c"]
  );

  // The archived keys on one provider.
  let provider = |name: &'static str| async move {
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      // Never read: the listing alone.
      token_path: Some(String::from("/run/secrets/gf-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
  };
  let holding = provider("gf-provider-holding").await;
  let other = provider("gf-provider-other").await;
  let key = ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
    kind: EncryptionKeyKind::External,
    path: None,
    key: Some(String::from("secret/cicada/gf-key")),
    provider: Some(id_uuid(&holding.id).unwrap()),
    ..disk_key_query("gf-archived-key")
  })
  .await
  .unwrap();
  ek::delete_encryption_key(key.id.0.clone()).await.unwrap();
  let archived_on = async |provider| {
    ListArchivedEncryptionKeys {
      terms: vec![String::from("gf-archived")],
      provider,
      limit: Some(0),
      page: None,
    }
    .resolve(&admin)
    .await
    .unwrap()
    .into_iter()
    .map(|key| key.name)
    .collect::<Vec<_>>()
  };
  assert_eq!(
    archived_on(Some(holding.id.clone())).await,
    ["gf-archived-key"]
  );
  assert!(archived_on(Some(other.id.clone())).await.is_empty());
  assert_eq!(archived_on(None).await, ["gf-archived-key"]);

  // ==== cleanup ====

  // Archived above: the second delete purges it.
  ek::delete_encryption_key(key.id.0.clone()).await.unwrap();
  for provider in [&holding, &other] {
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  for policy in policies {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  for key in onboarding_keys {
    query::onboarding_key::delete_onboarding_key(key.id.0)
      .await
      .unwrap();
  }
  for device in devices {
    query::device::delete_device(device.id.0).await.unwrap();
  }
  for user in users {
    query::user::delete_user(user.as_user().unwrap().id.clone())
      .await
      .unwrap();
  }
}
