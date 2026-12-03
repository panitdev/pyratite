//! DATABASE_URL=postgres://surge_test@127.0.0.1:55444/postgres cargo test -p surge-server --test domains -- --ignored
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

#[tokio::test]
#[ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL"]
async fn ownership_operator_verification_and_read_grant() {
    let base = std::env::var("DATABASE_URL").unwrap();
    let mut admin = PgConnection::establish(&base).unwrap();
    let name = format!("surge_domains_{}", Uuid::now_v7().simple());
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    let _db = Database {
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
        })
        .await
        .unwrap(),
    );
    let engine = embedded.engine();
    let directory = engine.single_directory_id().await.unwrap();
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
