use super::*;

/// The supporter key api (`mogh_supporter`) on Cicada: the key a
/// super admin sets is an app secret in an envelope under the app
/// key, served signed for the browser's nonce (never itself) to
/// every user once it verifies under the root keys Core trusts,
/// managed by super admins alone, counted as the key's
/// usage, and moved with the other app secrets when the app key
/// changes (or its key is rotated). The branding of an
/// organization's key is kept next to it as it is, read by every
/// user, set by super admins alone, and outlives the key.
pub(super) async fn supporter_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, http::StatusCode,
  };
  use mogh_auth_server::AuthImpl as _;
  use mogh_supporter::{
    MAX_ICON_BYTES, SupporterBranding, Tier, fixture,
    server::SupporterImpl as _,
  };
  use tower::ServiceExt as _;

  use crate::{
    auth::{CicadaAuthImpl, middleware::Client},
    db::query::{
      encryption_key as ek, supporter_branding as sb,
      supporter_key as sk,
    },
    encryption::{rotate_app_secrets_onto_key, rotate_key_contents},
  };

  // The app key the stored key is sealed under.
  let app_key = seeded_memory_key("supporter-app-key", 111).await;
  ek::update_encryption_key(set_app_key(&app_key.id, true))
    .await
    .unwrap();

  let Client::User(super_user) =
    super_admin_client("supporter-super").await
  else {
    unreachable!()
  };
  let Client::User(admin_user) =
    user_client("supporter-admin", true, Vec::new()).await
  else {
    unreachable!()
  };
  let jwt = |user_id: &str| {
    CicadaAuthImpl
      .jwt_provider()
      .encode_sub(user_id)
      .unwrap()
      .jwt
  };
  let super_jwt = jwt(&super_user.id.0);
  let admin_jwt = jwt(&admin_user.id.0);

  // Nothing stored, nothing configured: no key in use.
  mogh_supporter::server::init::<CicadaAuthImpl>()
    .await
    .unwrap();

  // The api, mounted as Core mounts it.
  let app = Router::new().nest(
    "/supporter",
    mogh_supporter::server::router::<CicadaAuthImpl>()
      .layer(axum::middleware::from_fn(crate::auth::replay::layer)),
  );
  let send = |path: &str, jwt: &str, body: serde_json::Value| {
    let mut request = axum::http::Request::post(path)
      .header("content-type", "application/json")
      .header("authorization", jwt)
      .body(Body::from(body.to_string()))
      .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    let app = app.clone();
    async move {
      let response = app.oneshot(request).await.unwrap();
      let status = response.status();
      let body =
        axum::body::to_bytes(response.into_body(), usize::MAX)
          .await
          .unwrap();
      let json = serde_json::from_slice::<serde_json::Value>(&body)
        .unwrap_or(serde_json::Value::Null);
      (status, json)
    }
  };
  let nonce = serde_json::json!({ "nonce": fixture::NONCE });
  let empty = serde_json::json!({});

  // Without a key: null for everyone, the info for super admins.
  let (status, key) = send(
    "/supporter/read/GetSupporterKey",
    &admin_jwt,
    nonce.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert!(key.is_null());
  let (status, _) = send(
    "/supporter/read/GetSupporterKeyInfo",
    &admin_jwt,
    empty.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "admins see no info");
  let (status, info) = send(
    "/supporter/read/GetSupporterKeyInfo",
    &super_jwt,
    empty.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(info["source"], "None");
  assert_eq!(info["config_key"], false);
  // A bad nonce is a 400 either way.
  let (status, _) = send(
    "/supporter/read/GetSupporterKey",
    &super_jwt,
    serde_json::json!({ "nonce": "short" }),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST);

  // Cicada's own key: for `cicada`, under the test root the suite
  // trusts (`supporter_root_keys` under test).
  let cicada_key =
    fixture::mint("cicada", fixture::NAME, Tier::Organization);
  let [payload, payload_sig, secret] =
    cicada_key.split('.').collect::<Vec<_>>()[..]
  else {
    unreachable!()
  };

  // Setting the key takes a super admin, and a key which parses.
  let set = serde_json::json!({ "key": format!(" {cicada_key}\n") });
  let (status, _) =
    send("/supporter/write/SetSupporterKey", &admin_jwt, set.clone())
      .await;
  assert_eq!(status, StatusCode::FORBIDDEN);
  assert!(sk::get_supporter_key().await.unwrap().is_none());
  let (status, error) = send(
    "/supporter/write/SetSupporterKey",
    &super_jwt,
    serde_json::json!({ "key": "not.a.key" }),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST);
  assert!(
    error["error"]
      .as_str()
      .unwrap()
      .contains("Invalid supporter key"),
    "{error}"
  );
  // A key which does not verify is refused with the reason, like
  // one which does not parse: Komodo's fixture key is not for
  // Cicada. Nothing is stored, served or branded.
  let (status, error) = send(
    "/supporter/write/SetSupporterKey",
    &super_jwt,
    serde_json::json!({ "key": fixture::KEY }),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
  let error = error.to_string();
  assert!(error.contains("Invalid supporter key"), "{error}");
  assert!(error.contains("is for `komodo`"), "{error}");
  assert!(sk::get_supporter_key().await.unwrap().is_none());
  let (status, info) = send(
    "/supporter/read/GetSupporterKeyInfo",
    &super_jwt,
    empty.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(info["source"], "None");
  let (status, key) = send(
    "/supporter/read/GetSupporterKey",
    &admin_jwt,
    nonce.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert!(key.is_null(), "a refused key was served");
  let (status, error) = send(
    "/supporter/write/SetSupporterBranding",
    &super_jwt,
    serde_json::json!({ "branding": { "icon": "/logo.png" } }),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

  // Cicada's key verifies: no problem.
  let (status, info) =
    send("/supporter/write/SetSupporterKey", &super_jwt, set).await;
  assert_eq!(status, StatusCode::OK, "{info}");
  assert_eq!(info["source"], "Stored");
  assert_eq!(info["supporter"]["name"], fixture::NAME);
  assert_eq!(info["supporter"]["tier"], "organization");
  assert!(info["problem"].is_null(), "{info}");

  // Served signed for the nonce, to every user: the public parts of
  // the key, and the instance key's signature.
  let (status, key) = send(
    "/supporter/read/GetSupporterKey",
    &admin_jwt,
    nonce.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(key["payload"], payload);
  assert_eq!(key["payload_sig"], payload_sig);
  assert_eq!(key["instance_public_key"].as_str().unwrap().len(), 43);
  let nonce_sig = key["nonce_sig"].as_str().unwrap();
  assert_eq!(nonce_sig.len(), 86);
  // The instance private key is not in the answer.
  assert!(!key.to_string().contains(secret));

  // Stored as an app secret under the app key, encrypted: the key
  // itself (its instance private key) is nowhere in the row.
  let (under, envelope) =
    sk::get_supporter_key().await.unwrap().unwrap();
  assert_eq!(under.0, app_key.id.0);
  assert!(!envelope.data.contains(secret));
  assert!(!envelope.key.contains(secret));
  // Read back with the app key, whitespace removed.
  let stored = CicadaAuthImpl
    .load_stored_supporter_key()
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored, cicada_key);
  // The key's usage.
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &app_key.id)
      .await
      .unwrap()
  );
  assert!(
    sk::supporter_key_by_encryption_key(&app_key.id)
      .await
      .unwrap()
      .is_some()
  );
  assert_eq!(
    ek::count_unrotated_app_secrets(&app_key.id).await.unwrap(),
    0
  );

  // Another app key: the move of the app secrets takes it along.
  let app_key_2 = seeded_memory_key("supporter-app-key-2", 112).await;
  ek::update_encryption_key(set_app_key(&app_key_2.id, true))
    .await
    .unwrap();
  assert_eq!(
    ek::count_unrotated_app_secrets(&app_key_2.id)
      .await
      .unwrap(),
    1
  );
  assert_eq!(
    rotate_app_secrets_onto_key(&app_key_2.id).await.unwrap(),
    1
  );
  assert_eq!(
    ek::count_unrotated_app_secrets(&app_key_2.id)
      .await
      .unwrap(),
    0
  );
  let (under, _) = sk::get_supporter_key().await.unwrap().unwrap();
  assert_eq!(under.0, app_key_2.id.0);
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &app_key.id)
      .await
      .unwrap()
  );
  assert_eq!(
    CicadaAuthImpl
      .load_stored_supporter_key()
      .await
      .unwrap()
      .unwrap(),
    cicada_key
  );

  // A key-wide rotation moves it too; off the app key only for a
  // super admin, like the TOTP secrets.
  let key_3 = seeded_memory_key("supporter-key-3", 113).await;
  let refused =
    rotate_key_contents(&app_key_2.id, &key_3.id, Vec::new(), false)
      .await;
  assert_eq!(
    refused.err().map(|e| e.status),
    Some(StatusCode::FORBIDDEN)
  );
  let (under, _) = sk::get_supporter_key().await.unwrap().unwrap();
  assert_eq!(under.0, app_key_2.id.0, "nothing moved");
  let moved =
    rotate_key_contents(&app_key_2.id, &key_3.id, Vec::new(), true)
      .await
      .unwrap();
  assert_eq!(moved.supporter_key, 1);
  let (under, _) = sk::get_supporter_key().await.unwrap().unwrap();
  assert_eq!(under.0, key_3.id.0);
  assert_eq!(
    CicadaAuthImpl
      .load_stored_supporter_key()
      .await
      .unwrap()
      .unwrap(),
    cicada_key
  );

  // The branding of the organization's key: the default for every
  // user while none is set, and nothing stored.
  let read_branding = "/supporter/read/GetSupporterBranding";
  let write_branding = "/supporter/write/SetSupporterBranding";
  let unbranded = serde_json::json!({
    "replace_home": false,
    "hide_name": false,
    "uppercase_name": false,
  });
  let (status, branding) =
    send(read_branding, &admin_jwt, empty.clone()).await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(branding, unbranded);
  assert!(sb::get_supporter_branding().await.unwrap().is_none());
  assert!(
    CicadaAuthImpl
      .load_supporter_branding()
      .await
      .unwrap()
      .is_none()
  );

  // Set by a super admin alone, and only what is valid.
  let acme = serde_json::json!({ "branding": {
    "icon": " /icons/acme.png\n",
    "icon_width": 120,
    "icon_height": 32,
    "link": " https://acme.example/about\n",
    "replace_home": true,
    "hide_name": true,
    "uppercase_name": true,
  }});
  let (status, _) =
    send(write_branding, &admin_jwt, acme.clone()).await;
  assert_eq!(status, StatusCode::FORBIDDEN);
  for (bad, reason) in [
    (
      serde_json::json!({ "icon": "javascript:alert(1)" }),
      "not an image url",
    ),
    (
      serde_json::json!({ "icon": "/logo.png", "icon_height": 57 }),
      "icon height is 57 pixels",
    ),
    (
      serde_json::json!({ "link": "javascript:alert(1)" }),
      "not a web address",
    ),
  ] {
    let (status, error) = send(
      write_branding,
      &super_jwt,
      serde_json::json!({ "branding": bad }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}");
    let error = error.to_string();
    assert!(error.contains("Invalid supporter branding"), "{error}");
    assert!(error.contains(reason), "{error}");
  }
  assert!(sb::get_supporter_branding().await.unwrap().is_none());

  // Kept as it is answered (the icon trimmed), as json next to the
  // key, read by every user, and read back at startup. The name is
  // hidden behind the icon.
  let kept = serde_json::json!({
    "icon": "/icons/acme.png",
    "icon_width": 120,
    "icon_height": 32,
    "link": "https://acme.example/about",
    "replace_home": true,
    "hide_name": true,
    "uppercase_name": true,
  });
  let (status, set) =
    send(write_branding, &super_jwt, acme.clone()).await;
  assert_eq!(status, StatusCode::OK, "{set}");
  assert_eq!(set, kept);
  let (status, branding) =
    send(read_branding, &admin_jwt, empty.clone()).await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(branding, kept);
  assert_eq!(
    sb::get_supporter_branding().await.unwrap(),
    Some(kept.clone())
  );
  assert_eq!(
    CicadaAuthImpl.load_supporter_branding().await.unwrap(),
    Some(SupporterBranding {
      icon: Some(String::from("/icons/acme.png")),
      icon_width: Some(120),
      icon_height: Some(32),
      link: Some(String::from("https://acme.example/about")),
      replace_home: true,
      hide_name: true,
      uppercase_name: true,
    })
  );
  // Never without an icon: nothing would name the supporter.
  let (status, set) = send(
    write_branding,
    &super_jwt,
    serde_json::json!({ "branding": {
      "replace_home": true,
      "hide_name": true,
    }}),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(
    set,
    serde_json::json!({
      "replace_home": true,
      "hide_name": false,
      "uppercase_name": false,
    })
  );

  // The largest uploaded icon (zero bytes are `A`s in base64) fits
  // the api and the row, replacing what was kept.
  assert_eq!(MAX_ICON_BYTES % 3, 1);
  let icon = format!(
    "data:image/png;base64,{}==",
    "A".repeat(MAX_ICON_BYTES / 3 * 4 + 2)
  );
  let (status, set) = send(
    write_branding,
    &super_jwt,
    serde_json::json!({ "branding": { "icon": icon } }),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  let uploaded = serde_json::json!({
    "icon": icon,
    "replace_home": false,
    "hide_name": false,
    "uppercase_name": false,
  });
  assert_eq!(set, uploaded);
  assert_eq!(
    sb::get_supporter_branding().await.unwrap(),
    Some(uploaded.clone())
  );
  // One byte more is refused with the sizes, never the image.
  let (status, error) = send(
    write_branding,
    &super_jwt,
    serde_json::json!({ "branding": { "icon": format!(
      "data:image/png;base64,{}=",
      "A".repeat(MAX_ICON_BYTES / 3 * 4 + 3)
    ) } }),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST);
  let error = error.to_string();
  assert!(
    error.contains(&format!(
      "The uploaded icon is {} bytes, the most is {MAX_ICON_BYTES}",
      MAX_ICON_BYTES + 1
    )),
    "{}",
    &error[..error.len().min(400)]
  );
  assert!(!error.contains("AAAAAAAA"));

  // Removed by a super admin alone: nothing stored, served to
  // nobody, the key free again.
  let (status, _) = send(
    "/supporter/write/DeleteSupporterKey",
    &admin_jwt,
    empty.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN);
  let (status, info) = send(
    "/supporter/write/DeleteSupporterKey",
    &super_jwt,
    empty.clone(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(info["source"], "None");
  assert!(sk::get_supporter_key().await.unwrap().is_none());
  let (status, key) =
    send("/supporter/read/GetSupporterKey", &admin_jwt, nonce).await;
  assert_eq!(status, StatusCode::OK);
  assert!(key.is_null());
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &key_3.id)
      .await
      .unwrap()
  );

  // The branding outlives the key: the UI shows it only for a key
  // it verified. Without an organization's key only the default is
  // accepted, which clears it.
  let (status, branding) =
    send(read_branding, &admin_jwt, empty.clone()).await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(branding, uploaded);
  let (status, error) = send(write_branding, &super_jwt, acme).await;
  assert_eq!(status, StatusCode::BAD_REQUEST);
  assert!(
    error.to_string().contains("organizations and sponsors"),
    "{error}"
  );
  let (status, cleared) = send(
    write_branding,
    &super_jwt,
    serde_json::json!({ "branding": {} }),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(cleared, unbranded);
  assert_eq!(
    sb::get_supporter_branding().await.unwrap(),
    Some(unbranded)
  );
  assert_eq!(
    CicadaAuthImpl.load_supporter_branding().await.unwrap(),
    Some(SupporterBranding::default())
  );

  // Leave the app key flag as the next suites expect: unset.
  ek::update_encryption_key(set_app_key(&app_key_2.id, false))
    .await
    .unwrap();
}
