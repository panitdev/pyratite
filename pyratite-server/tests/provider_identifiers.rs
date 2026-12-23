//! DATABASE_URL=postgres://pyratite_test@127.0.0.1:55449/postgres cargo test -p pyratite-server --test provider_identifiers -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test provider_identifiers
//!
//! The AuthProvider trait resolves identifiers across directories, and
//! updates profiles, the same way in-process (EmbeddedProvider) and over the
//! service API (RemoteProvider).

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use axum::Router;
use std::{sync::Arc, time::Duration};
use pyratite::{
    AuthError, AuthProvider, EmbeddedConfig, EmbeddedProvider, LinkSeed, Password,
    ProfilePatch, RegisterRequest, RemoteConfig, RemoteProvider,
};
use pyratite_engine::ServiceToken;
use pyratite_server::api::{AppState, service_v1};
use uuid::Uuid;


fn password(value: &str) -> Password {
    Password::new(value.to_owned().into()).unwrap()
}

async fn embedded(url: &str, bare_identifier_directory: Option<Uuid>) -> Arc<EmbeddedProvider> {
    Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: url.to_owned().into(),
            pepper: "test-pepper".to_string().into(),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory,
            dev: false,
        })
        .await
        .unwrap(),
    )
}

/// Register, look up and authenticate in both directories through `provider`.
/// `tag` keeps each provider's names apart in the shared database.
async fn exercise(provider: &dyn AuthProvider, tag: &str, open: Uuid, managed: Uuid) {
    let bare = format!("alice-{tag}");

    // A bare name registers in the bare-identifier directory; the same local
    // part registers again under the managed directory's verified domain.
    let issued = provider
        .register_and_authenticate(RegisterRequest {
            identifier: bare.clone(),
            password: password("open password"),
            display_name: "Alice Open".into(),
        })
        .await
        .unwrap();
    assert_eq!(issued.session.identity.directory_id, open);
    let in_managed = provider
        .register(RegisterRequest {
            identifier: format!("{bare}@managed.test"),
            password: password("managed password"),
            display_name: "Alice Managed".into(),
        })
        .await
        .unwrap();
    assert_eq!(in_managed.directory_id, managed);
    assert_eq!(in_managed.username.as_str(), bare);

    // Unverified and unknown domains register nothing.
    for identifier in [
        format!("{bare}@pending.test"),
        format!("{bare}@unknown.test"),
    ] {
        let result = provider
            .register(RegisterRequest {
                identifier: identifier.clone(),
                password: password("some password"),
                display_name: "Nobody".into(),
            })
            .await;
        assert!(
            matches!(result, Err(AuthError::NotFound)),
            "{identifier}: {result:?}"
        );
    }

    for (identifier, directory) in [
        (bare.clone(), open),
        (format!("{bare}@open.test"), open),
        (format!("{}@MANAGED.test", bare.to_uppercase()), managed),
    ] {
        let identity = provider.identity_by_identifier(&identifier).await.unwrap();
        assert_eq!(identity.directory_id, directory, "{identifier}");
    }
    let missing = provider
        .identity_by_identifier(&format!("{bare}@pending.test"))
        .await;
    assert!(matches!(missing, Err(AuthError::NotFound)), "{missing:?}");

    let issued = provider
        .authenticate_password(&format!("{bare}@managed.test"), &password("managed password"))
        .await
        .unwrap();
    assert_eq!(issued.session.identity.id, in_managed.id);
    let issued = provider
        .authenticate_password(&bare, &password("open password"))
        .await
        .unwrap();
    assert_eq!(issued.session.identity.directory_id, open);

    // Wrong directory, wrong password and unresolvable identifiers all fail
    // the same way.
    for (identifier, secret) in [
        (bare.clone(), "managed password"),
        (format!("{bare}@managed.test"), "open password"),
        (format!("nobody-{tag}@managed.test"), "managed password"),
        (format!("{bare}@pending.test"), "managed password"),
        (format!("{bare}@unknown.test"), "managed password"),
        ("not a name".to_owned(), "managed password"),
    ] {
        let result = provider
            .authenticate_password(&identifier, &password(secret))
            .await;
        assert!(
            matches!(result, Err(AuthError::InvalidCredentials)),
            "{identifier}: {result:?}"
        );
    }
}

fn seed(identifier: &str) -> LinkSeed {
    LinkSeed {
        identifier: identifier.to_owned(),
        display_name: "Linked".into(),
    }
}

/// A first link signs up in the directory its seed resolves to, an
/// unresolvable seed creates nothing, and a returning link ignores the seed.
async fn exercise_links(provider: &dyn AuthProvider, tag: &str, open: Uuid, managed: Uuid) {
    let bare = format!("linked-{tag}");

    for (subject, identifier, directory) in [
        (format!("bare-{tag}"), bare.clone(), open),
        (format!("domain-{tag}"), format!("{bare}@managed.test"), managed),
    ] {
        let auth = provider
            .authenticate_by_link("idp", &subject, &seed(&identifier))
            .await
            .unwrap();
        assert!(auth.created, "{identifier}");
        let identity = &auth.issued.session.identity;
        assert_eq!(identity.directory_id, directory, "{identifier}");
        assert_eq!(identity.username.as_str(), bare, "{identifier}");
        assert_eq!(
            provider.identity_by_identifier(&identifier).await.unwrap().id,
            identity.id,
        );

        // Returning: the seed is ignored, even one that resolves nowhere.
        let again = provider
            .authenticate_by_link("idp", &subject, &seed("x@unknown.test"))
            .await
            .unwrap();
        assert!(!again.created);
        assert_eq!(again.issued.session.identity.id, identity.id);
    }

    let subject = format!("unresolved-{tag}");
    for identifier in [
        format!("{bare}-new@pending.test"),
        format!("{bare}-new@unknown.test"),
    ] {
        let result = provider
            .authenticate_by_link("idp", &subject, &seed(&identifier))
            .await;
        assert!(
            matches!(result, Err(AuthError::NotFound)),
            "{identifier}: {result:?}"
        );
    }
    // Nothing was created: neither the name nor the link.
    for identifier in [format!("{bare}-new"), format!("{bare}-new@managed.test")] {
        let lookup = provider.identity_by_identifier(&identifier).await;
        assert!(matches!(lookup, Err(AuthError::NotFound)), "{identifier}: {lookup:?}");
    }
    let auth = provider
        .authenticate_by_link("idp", &subject, &seed(&format!("{bare}-new@managed.test")))
        .await
        .unwrap();
    assert!(auth.created);
    assert_eq!(auth.issued.session.identity.directory_id, managed);
}

/// Set, keep and clear an avatar through `provider`: an absent `avatar_url`
/// leaves it, `Some(None)` clears it.
async fn exercise_profile(provider: &dyn AuthProvider, tag: &str) {
    let identity = provider
        .register(RegisterRequest {
            identifier: format!("profile-{tag}"),
            password: password("profile password"),
            display_name: "Before".into(),
        })
        .await
        .unwrap();
    let avatar: url::Url = "https://example.com/avatar.png".parse().unwrap();

    let set = provider
        .update_profile(
            identity.id,
            ProfilePatch {
                display_name: None,
                avatar_url: Some(Some(avatar.clone())),
            },
        )
        .await
        .unwrap();
    assert_eq!(set.avatar_url.as_ref(), Some(&avatar));
    assert_eq!(set.display_name, "Before");

    let renamed = provider
        .update_profile(
            identity.id,
            ProfilePatch {
                display_name: Some("After".into()),
                avatar_url: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.display_name, "After");
    assert_eq!(renamed.avatar_url.as_ref(), Some(&avatar), "an absent avatar_url keeps it");

    let cleared = provider
        .update_profile(
            identity.id,
            ProfilePatch {
                display_name: None,
                avatar_url: Some(None),
            },
        )
        .await
        .unwrap();
    assert_eq!(cleared.avatar_url, None, "Some(None) clears it");
    assert_eq!(cleared.display_name, "After");
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn providers_resolve_identifiers_across_directories() {
    let db = test_db::TestDb::new();
    let url = db.url();

    // Without a bare-identifier directory, bare names resolve nowhere.
    let strict = embedded(&url, None).await;
    let engine = strict.engine();
    let open = engine.list_directories().await.unwrap()[0].id;
    let managed = Uuid::now_v7();
    let pending = Uuid::now_v7();
    let mut conn = db.conn();
    test_db::exec(&mut conn, &format!(
        "INSERT INTO pyratite.directory (id, kind, name_policy) VALUES \
         ('{managed}', 'managed', 'slug'), ('{pending}', 'managed', 'slug')"
    ));
    for (id, domain, verified) in [
        (open, "open.test", true),
        (managed, "managed.test", true),
        (pending, "pending.test", false),
    ] {
        engine.attach_domain(id, domain, verified).await.unwrap();
    }

    let provider = embedded(&url, Some(open)).await;
    exercise(provider.as_ref(), "embedded", open, managed).await;
    exercise_links(provider.as_ref(), "embedded", open, managed).await;
    exercise_profile(provider.as_ref(), "embedded").await;

    let lookup = strict.identity_by_identifier("alice-embedded").await;
    assert!(matches!(lookup, Err(AuthError::NotFound)), "{lookup:?}");
    let login = strict
        .authenticate_password("alice-embedded", &password("open password"))
        .await;
    assert!(matches!(login, Err(AuthError::InvalidCredentials)), "{login:?}");
    let login = strict
        .authenticate_password("alice-embedded@open.test", &password("open password"))
        .await
        .unwrap();
    assert_eq!(login.session.identity.directory_id, open);
    let link = strict
        .authenticate_by_link("idp", "strict", &seed("strict-bare"))
        .await;
    assert!(matches!(link, Err(AuthError::NotFound)), "{link:?}");

    // RemoteProvider against the service API backed by the same database.
    let token = ServiceToken::generate();
    engine
        .create_service(
            "provider-test",
            token.hash(),
            vec![
                "identity_read".into(),
                "identity_write".into(),
                "direct_auth".into(),
                "external_auth".into(),
            ],
            vec![],
        )
        .await
        .unwrap();
    let app = Router::new().nest(
        "/v1",
        service_v1::router(Arc::new(AppState {
            engine: engine.clone(),
            provider: provider.clone(),
            oauth_access_ttl: None,
            bare_identifier_directory: Some(open),
        })),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let remote = RemoteProvider::new(RemoteConfig {
        base_url: format!("http://{addr}").parse().unwrap(),
        service_token: token.expose_secret().to_owned().into(),
        cache_ttl: Duration::from_secs(1),
        cache_max_entries: 16,
        timeout: Duration::from_secs(10),
    })
    .unwrap();
    exercise(&remote, "remote", open, managed).await;
    exercise_links(&remote, "remote", open, managed).await;
    exercise_profile(&remote, "remote").await;
}
