//! A disposable database for one test, on whichever backend the build has.
//!
//! - **PostgreSQL:** a new database created through `DATABASE_URL` (the role
//!   must be able to `CREATE DATABASE`) and dropped `WITH (FORCE)` when the
//!   [`TestDb`] drops. Tests that need one are `#[ignore]`d on PostgreSQL
//!   builds; run them with `--include-ignored`.
//! - **SQLite:** a new file in the system temp directory, removed with its WAL
//!   files on drop. It needs no environment variable, so the same tests are
//!   not ignored on SQLite builds.
//!
//! Shared by the `pyratite-engine` and `pyratite-server` tests through `#[path]`,
//! and by the engine's unit tests.
//!
//! For fixtures that touch tables directly, prefer Diesel's DSL over
//! `pyratite_engine::schema` with values wrapped by `pyratite_engine::db::ToDb`: it
//! is the same code on both backends. Raw SQL fixtures go through
//! [`exec`] and [`count`], which adapt PostgreSQL spellings with
//! [`portable`].

#![allow(dead_code)]

use diesel::Connection;
use diesel::connection::SimpleConnection;

/// A blocking connection of this build's backend.
#[cfg(feature = "postgres")]
pub type Conn = diesel::PgConnection;
/// A blocking connection of this build's backend.
#[cfg(feature = "sqlite")]
pub type Conn = diesel::SqliteConnection;

/// An async connection of this build's backend, for `diesel_async` queries.
#[cfg(feature = "postgres")]
pub type AsyncConn = diesel_async::AsyncPgConnection;
/// An async connection of this build's backend, for `diesel_async` queries.
#[cfg(feature = "sqlite")]
pub type AsyncConn =
    diesel_async::sync_connection_wrapper::SyncConnectionWrapper<diesel::SqliteConnection>;

/// Set on every SQLite connection a test opens beside the engine's pool: wait
/// for the engine's writers rather than fail, and enforce foreign keys as the
/// engine does.
#[cfg(feature = "sqlite")]
const SQLITE_PRAGMAS: &str = "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;";

pub struct TestDb {
    url: String,
    #[cfg(feature = "postgres")]
    admin_url: String,
    #[cfg(feature = "postgres")]
    name: String,
    #[cfg(feature = "sqlite")]
    path: std::path::PathBuf,
}

impl TestDb {
    #[cfg(feature = "postgres")]
    pub fn new() -> Self {
        let admin_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must name a PostgreSQL role that can create databases");
        let name = format!("pyratite_test_{}", uuid::Uuid::now_v7().simple());
        diesel::PgConnection::establish(&admin_url)
            .unwrap()
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        let mut url = url::Url::parse(&admin_url).unwrap();
        url.set_path(&format!("/{name}"));
        Self {
            url: url.to_string(),
            admin_url,
            name,
        }
    }

    #[cfg(feature = "sqlite")]
    pub fn new() -> Self {
        let file = format!("pyratite-test-{}.db", uuid::Uuid::now_v7().simple());
        let path = std::env::temp_dir().join(file);
        Self {
            url: format!("sqlite://{}", path.display()),
            path,
        }
    }

    /// The `DATABASE_URL` for an engine on this database.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// A blocking connection to this database.
    pub fn conn(&self) -> Conn {
        connect(&self.url)
    }

    /// An async connection to this database.
    pub async fn async_conn(&self) -> AsyncConn {
        async_connect(&self.url).await
    }
}

impl Drop for TestDb {
    #[cfg(feature = "postgres")]
    fn drop(&mut self) {
        if let Ok(mut admin) = diesel::PgConnection::establish(&self.admin_url) {
            let _ = admin.batch_execute(&format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            ));
        }
    }

    #[cfg(feature = "sqlite")]
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The database for tests that may share one: `DATABASE_URL` itself on
/// PostgreSQL (those tests name everything they create uniquely), and a fresh
/// [`TestDb`] on SQLite, returned so the caller keeps it alive.
pub fn shared() -> (String, Option<TestDb>) {
    #[cfg(feature = "postgres")]
    {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        (url, None)
    }
    #[cfg(feature = "sqlite")]
    {
        let db = TestDb::new();
        (db.url(), Some(db))
    }
}

#[cfg(feature = "sqlite")]
fn sqlite_path(url: &str) -> &str {
    url.strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url)
}

/// A blocking connection to the database at `url`.
pub fn connect(url: &str) -> Conn {
    #[cfg(feature = "postgres")]
    {
        diesel::PgConnection::establish(url).unwrap()
    }
    #[cfg(feature = "sqlite")]
    {
        let mut conn = diesel::SqliteConnection::establish(sqlite_path(url)).unwrap();
        conn.batch_execute(SQLITE_PRAGMAS).unwrap();
        conn
    }
}

/// An async connection to the database at `url`.
pub async fn async_connect(url: &str) -> AsyncConn {
    use diesel_async::AsyncConnection;
    #[cfg(feature = "postgres")]
    {
        AsyncConn::establish(url).await.unwrap()
    }
    #[cfg(feature = "sqlite")]
    {
        use diesel_async::SimpleAsyncConnection;
        let mut conn = AsyncConn::establish(sqlite_path(url)).await.unwrap();
        conn.batch_execute(SQLITE_PRAGMAS).await.unwrap();
        conn
    }
}

/// Raw SQL written for PostgreSQL, adapted to this build's backend. On
/// SQLite: the `pyratite.` schema prefix is dropped (SQLite has no schemas),
/// quoted UUID literals (`'0190...-...'`) become 16-byte blob literals, and
/// `now()` becomes the current time in the engine's text format. Anything
/// else must already be portable. On PostgreSQL the SQL is unchanged.
pub fn portable(sql: &str) -> String {
    #[cfg(feature = "postgres")]
    {
        sql.to_owned()
    }
    #[cfg(feature = "sqlite")]
    {
        let sql = sql.replace("now()", "strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')");
        let bytes = sql.as_bytes();
        let mut out = String::with_capacity(sql.len());
        let mut i = 0;
        while i < sql.len() {
            let rest = &sql[i..];
            let boundary = i == 0 || matches!(bytes[i - 1], b' ' | b'\n' | b'\t' | b'(' | b',');
            if boundary && rest.starts_with("pyratite.") {
                i += "pyratite.".len();
                continue;
            }
            if rest.len() >= 38 && rest.as_bytes()[0] == b'\'' && rest.as_bytes()[37] == b'\'' {
                if let Ok(id) = uuid::Uuid::try_parse(&rest[1..37]) {
                    out.push_str(&format!("X'{}'", id.simple()));
                    i += 38;
                    continue;
                }
            }
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    count: i64,
}

/// The value of a raw scalar query such as `SELECT count(*) FROM ...`.
pub fn count(conn: &mut Conn, sql: &str) -> i64 {
    use diesel::RunQueryDsl;
    diesel::sql_query(format!("SELECT ({}) AS count", portable(sql)))
        .get_result::<Count>(conn)
        .unwrap_or_else(|error| panic!("{error}: {sql}"))
        .count
}

/// Runs raw SQL statements, through [`portable`].
pub fn exec(conn: &mut Conn, sql: &str) {
    let sql = portable(sql);
    conn.batch_execute(&sql)
        .unwrap_or_else(|error| panic!("{error}: {sql}"));
}
