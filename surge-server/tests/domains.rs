//! DATABASE_URL=postgres://surge_test@127.0.0.1:55444/postgres cargo test -p surge-server --test domains -- --ignored
// PostgreSQL only until the SQLite test harness lands (surge-xkl, phase 3).
#![cfg(feature = "postgres")]
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use diesel::{Connection, PgConnection, RunQueryDsl, connection::SimpleConnection};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use surge::{EmbeddedConfig, EmbeddedProvider};
use surge_engine::{AuthError, ServiceToken};
use surge_server::api::{AppState, service_v1};
use tower::ServiceExt;
use uuid::Uuid;

struct Database {
    admin: PgConnection,
    name: String,
}
impl Drop for Database {
    fn drop(&mut self) {
        self.admin
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .unwrap();
    }
}

async fn fresh_database() -> (Database, url::Url, Arc<EmbeddedProvider>) {
    let base = std::env::var("DATABASE_URL").unwrap();
    let mut admin = PgConnection::establish(&base).unwrap();
    let name = format!("surge_domains_{}", Uuid::now_v7().simple());
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    let db = Database {
        admin,
        name: name.clone(),
    };
    let mut url = url::Url::parse(&base).unwrap();
    url.set_path(&format!("/{name}"));
    let embedded = Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: url.to_string().into(),
            pepper: "domain-test-pepper".to_string().into(),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory: None,
        })
        .await
        .unwrap(),
    );
    (db, url, embedded)
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn ownership_operator_verification_and_read_grant() {
    let (_db, url, embedded) = fresh_database().await;
    let engine = embedded.engine();
    let directory = engine.list_directories().await.unwrap()[0].id;
    let other = Uuid::now_v7();
    let mut conn = PgConnection::establish(url.as_str()).unwrap();
    conn.batch_execute(&format!(
        "INSERT INTO surge.directory (id, kind) VALUES ('{other}', 'managed')"
    ))
    .unwrap();
    let claim = engine
        .attach_domain(directory, "BÜCHER.test", false)
        .await
        .unwrap();
    assert_eq!(claim.name, "xn--bcher-kva.test");
    assert!(claim.verified_at.is_none());
    assert!(
        engine
            .get_domain("bücher.TEST")
            .await
            .unwrap()
            .verified_at
            .is_none()
    );
    assert!(matches!(
        engine
            .attach_domain(other, "xn--bcher-kva.test", true)
            .await,
        Err(AuthError::PreconditionFailed)
    ));
    assert!(matches!(
        engine.attach_domain(directory, "second.test", true).await,
        Err(AuthError::PreconditionFailed)
    ));
    assert!(matches!(
        engine.assert_domain_verified(other, "bücher.test").await,
        Err(AuthError::NotFound)
    ));
    assert!(matches!(
        engine.get_domain("unknown.test").await,
        Err(AuthError::NotFound)
    ));
    // The claim and primary_domain must agree; unverified claims aren't canonical.
    #[derive(diesel::QueryableByName)]
    struct Primary {
        #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
        primary_domain: Option<String>,
    }
    let primary = |conn: &mut PgConnection| {
        diesel::sql_query("SELECT primary_domain::text FROM surge.directory WHERE id = $1")
            .bind::<diesel::sql_types::Uuid, _>(directory)
            .get_result::<Primary>(conn)
            .unwrap()
            .primary_domain
    };
    assert_eq!(primary(&mut conn), None);

    let app = service_v1::router(Arc::new(AppState {
        engine: engine.clone(),
        provider: embedded,
        oauth_access_ttl: None,
        bare_identifier_directory: Some(directory),
    }));
    async fn read(app: &axum::Router, token: Option<&str>, name: &str) -> (StatusCode, Value) {
        let mut req = Request::builder().uri(format!("/domains/{name}"));
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        if status == StatusCode::OK {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }
    assert_eq!(
        read(&app, None, "xn--bcher-kva.test").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        read(&app, Some("invalid"), "xn--bcher-kva.test").await.0,
        StatusCode::UNAUTHORIZED
    );
    for grants in [
        vec![],
        vec!["identity_read"],
        vec!["identity_write"],
        vec!["introspect"],
        vec!["oauth_admin"],
        vec!["domain_read"],
    ] {
        let token = ServiceToken::generate();
        engine
            .create_service(
                &format!("svc-{}", Uuid::now_v7()),
                token.hash(),
                grants.iter().map(|g| g.to_string()).collect(),
                vec![],
            )
            .await
            .unwrap();
        let (status, body) = read(&app, Some(token.expose_secret()), "XN--BCHER-KVA.TEST").await;
        if grants == ["domain_read"] {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body,
                json!({"name": claim.name, "directory_id": directory, "verified_at": null})
            );
            assert_eq!(
                read(&app, Some(token.expose_secret()), "unknown.test")
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
            let verified = engine
                .assert_domain_verified(directory, "BÜCHER.test")
                .await
                .unwrap();
            assert!(verified.verified_at.is_some());
            assert_eq!(
                engine
                    .assert_domain_verified(directory, "bücher.test")
                    .await
                    .unwrap()
                    .verified_at,
                verified.verified_at
            );
            let (status, body) =
                read(&app, Some(token.expose_secret()), "xn--bcher-kva.test").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, serde_json::to_value(verified).unwrap());
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(
                read(&app, Some(token.expose_secret()), "unknown.test")
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
        }
    }
    assert_eq!(primary(&mut conn).as_deref(), Some("xn--bcher-kva.test"));
    let verified = engine
        .attach_domain(other, "OTHER.test", true)
        .await
        .unwrap();
    assert!(verified.verified_at.is_some());
    assert_eq!(verified.directory_id, other);
    // Races across directories are arbitrated by the database's unique key.
    let third = Uuid::now_v7();
    let fourth = Uuid::now_v7();
    conn.batch_execute(&format!("INSERT INTO surge.directory (id, kind) VALUES ('{third}', 'managed'), ('{fourth}', 'managed')")).unwrap();
    let (a, b) = tokio::join!(
        engine.attach_domain(third, "race.test", true),
        engine.attach_domain(fourth, "RACE.TEST", true)
    );
    assert!(matches!(
        (a, b),
        (Ok(_), Err(AuthError::PreconditionFailed)) | (Err(AuthError::PreconditionFailed), Ok(_))
    ));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn list_directory_domains_under_read_grant() {
    let (_db, url, embedded) = fresh_database().await;
    let engine = embedded.engine();
    let empty = engine.list_directories().await.unwrap()[0].id;
    let verified_dir = Uuid::now_v7();
    let unverified_dir = Uuid::now_v7();
    let mut conn = PgConnection::establish(url.as_str()).unwrap();
    conn.batch_execute(&format!(
        "INSERT INTO surge.directory (id, kind) VALUES \
         ('{verified_dir}', 'managed'), ('{unverified_dir}', 'managed')"
    ))
    .unwrap();
    let verified = engine
        .attach_domain(verified_dir, "Verified.test", true)
        .await
        .unwrap();
    let unverified = engine
        .attach_domain(unverified_dir, "BÜCHER.test", false)
        .await
        .unwrap();
    assert!(verified.verified_at.is_some());
    assert!(unverified.verified_at.is_none());

    // Engine: a missing directory is distinct from one without domains.
    assert!(
        engine
            .list_directory_domains(empty)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        engine.list_directory_domains(Uuid::now_v7()).await,
        Err(AuthError::NotFound)
    ));

    let app = service_v1::router(Arc::new(AppState {
        engine: engine.clone(),
        provider: embedded,
        oauth_access_ttl: None,
        bare_identifier_directory: Some(empty),
    }));
    async fn list(app: &axum::Router, token: Option<&str>, id: &str) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder().uri(format!("/directories/{id}/domains"));
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        if status == StatusCode::OK {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, body.to_vec())
    }
    let json = |body: &[u8]| serde_json::from_slice::<Value>(body).unwrap();
    let issue = |grants: &[&str]| {
        let grants: Vec<String> = grants.iter().map(|g| g.to_string()).collect();
        let engine = engine.clone();
        async move {
            let token = ServiceToken::generate();
            engine
                .create_service(
                    &format!("svc-{}", Uuid::now_v7()),
                    token.hash(),
                    grants,
                    vec![],
                )
                .await
                .unwrap();
            token
        }
    };

    let empty_id = empty.to_string();
    assert_eq!(
        list(&app, None, &empty_id).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        list(&app, Some("invalid"), &empty_id).await.0,
        StatusCode::UNAUTHORIZED
    );
    for grants in [
        vec![],
        vec!["identity_read"],
        vec!["identity_write"],
        vec!["introspect"],
        vec!["oauth_admin"],
    ] {
        let token = issue(&grants).await;
        for id in [empty, verified_dir, Uuid::now_v7()] {
            let (status, body) = list(&app, Some(token.expose_secret()), &id.to_string()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{grants:?}");
            assert_eq!(json(&body)["error"], "forbidden");
        }
    }

    let token = issue(&["domain_read"]).await;
    let token = token.expose_secret();
    let (status, body) = list(&app, Some(token), &empty_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body), json!([]));

    let (status, body) = list(&app, Some(token), &verified_dir.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let body = json(&body);
    assert_eq!(
        body,
        json!([{"name": "verified.test", "verified_at": verified.verified_at}])
    );
    // Field formatting matches the single-domain read.
    let (_, single) = {
        let req = Request::builder()
            .uri("/domains/verified.test")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, json(&bytes))
    };
    assert_eq!(body[0]["name"], single["name"]);
    assert_eq!(body[0]["verified_at"], single["verified_at"]);
    assert!(body[0]["verified_at"].is_string());

    let (status, body) = list(&app, Some(token), &unverified_dir.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json(&body),
        json!([{"name": "xn--bcher-kva.test", "verified_at": null}])
    );

    let (status, body) = list(&app, Some(token), &Uuid::now_v7().to_string()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json(&body)["error"], "not_found");

    // A malformed ID is rejected by the path extractor, as on other {id} routes.
    let (status, _) = list(&app, Some(token), "not-a-uuid").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
