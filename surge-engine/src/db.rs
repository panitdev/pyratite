//! The storage backend, in one place.
//!
//! Everything else in the engine names the connection, pool and SQL types
//! through this module, never `AsyncPgConnection` or `diesel::sql_types`
//! directly. The backend is chosen at compile time by the `postgres` or
//! `sqlite` feature; this module swaps the definitions, so the code that uses
//! them stays unchanged.
//!
//! Every transaction goes through [`transaction`]. On SQLite it opens with
//! `BEGIN IMMEDIATE`, taking the database's single write lock up front:
//! SQLite has no row locks, so `SELECT ... FOR UPDATE` compiles to a plain
//! `SELECT`, and the serialization it gave on PostgreSQL comes from holding
//! that lock for the whole transaction instead. A deferred transaction that
//! upgrades to a writer can also fail with `SQLITE_BUSY` midway, which is not
//! safely retryable; an immediate one waits (up to `busy_timeout`) at `BEGIN`.

use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use diesel_async::scoped_futures::ScopedBoxFuture;

/// The async connection every query runs on.
#[cfg(feature = "postgres")]
pub(crate) type DbConn = diesel_async::AsyncPgConnection;

/// The async connection every query runs on. Diesel's SQLite connection is
/// synchronous; the wrapper runs each call on Tokio's blocking pool.
#[cfg(feature = "sqlite")]
pub(crate) type DbConn =
    diesel_async::sync_connection_wrapper::SyncConnectionWrapper<diesel::SqliteConnection>;

/// The connection pool the engine holds.
pub(crate) type DbPool = Pool<DbConn>;

/// A connection checked out of [`DbPool`].
pub(crate) type PooledConn = deadpool::managed::Object<AsyncDieselConnectionManager<DbConn>>;

/// SQL types for `schema.rs` and raw-SQL binds. A backend whose types differ
/// from Diesel's (UUIDs, timestamps with time zone, arrays, JSON) shadows the
/// glob re-export with its own types of the same names.
#[cfg(feature = "postgres")]
pub mod sql_types {
    pub use diesel::sql_types::*;
}

/// SQL types for `schema.rs` and raw-SQL binds, mapped onto SQLite storage.
/// The explicit items shadow the glob re-export of Diesel's types.
///
/// | Type          | Storage                         | Rust                       |
/// |---------------|---------------------------------|----------------------------|
/// | `Uuid`        | `BLOB`, 16 bytes                | `uuid::Uuid`               |
/// | `Timestamptz` | `TEXT`, Diesel's UTC format     | `chrono::DateTime<Utc>`    |
/// | `Array<T>`    | `TEXT`, a JSON array            | `Vec<String>`, `Vec<Uuid>` |
/// | `Jsonb`       | `TEXT`, JSON                    | `serde_json::Value`        |
///
/// Timestamps are always written as `YYYY-MM-DD HH:MM:SS[.f]+00:00`, so text
/// order is time order and SQL may compare them directly.
///
/// INCOMPLETE (surge-xkl.2 is blocked here): reading works through `FromSql`,
/// but the DSL cannot take a `uuid::Uuid`, `serde_json::Value` or `Vec<_>` as
/// an expression of these local types. `impl AsExpression<db::sql_types::Uuid>
/// for uuid::Uuid` passes the orphan rule but conflicts (E0119) with Diesel's
/// blanket `impl<T: Expression> AsExpression<T::SqlType> for T`, since Diesel
/// may implement `Expression` for `uuid::Uuid` upstream. Diesel 2.2 (and 2.4)
/// has no SQLite mapping of its own for UUIDs or arrays.
#[cfg(feature = "sqlite")]
pub mod sql_types {
    pub use diesel::sql_types::*;

    use std::marker::PhantomData;

    use diesel::deserialize::{self, FromSql};
    use diesel::serialize::{self, IsNull, Output, ToSql};
    use diesel::sqlite::{Sqlite, SqliteValue};

    /// Binary data (`BLOB`). PostgreSQL's name for it, which the schema uses.
    pub type Bytea = Binary;

    /// A point in time, stored as UTC text in Diesel's SQLite format
    /// (`YYYY-MM-DD HH:MM:SS[.f]+00:00`). `schema/sqlite.rs` spells it
    /// `TimestamptzSqlite`, because `table!` derives `+`/`-` for any column
    /// type named `Timestamptz` and Diesel's SQLite type has no arithmetic.
    pub use diesel::sql_types::TimestamptzSqlite as Timestamptz;

    /// A UUID, stored as its 16 bytes.
    #[derive(Debug, Clone, Copy, Default, diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(sqlite_type(name = "Binary"))]
    pub struct Uuid;

    /// A JSON document, stored as text.
    #[derive(Debug, Clone, Copy, Default, diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(sqlite_type(name = "Text"))]
    pub struct Jsonb;

    /// An array, stored as a JSON array in text. SQL that must look inside
    /// one uses `json_each`.
    #[derive(Debug, Clone, Copy, Default, diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(sqlite_type(name = "Text"))]
    pub struct Array<ST: 'static>(PhantomData<ST>);

    impl ToSql<Uuid, Sqlite> for uuid::Uuid {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            out.set_value(self.as_bytes().as_slice());
            Ok(IsNull::No)
        }
    }

    impl FromSql<Uuid, Sqlite> for uuid::Uuid {
        fn from_sql(value: SqliteValue<'_, '_, '_>) -> deserialize::Result<Self> {
            let bytes = <Vec<u8> as FromSql<Binary, Sqlite>>::from_sql(value)?;
            Ok(uuid::Uuid::from_slice(&bytes)?)
        }
    }

    impl ToSql<Jsonb, Sqlite> for serde_json::Value {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            out.set_value(serde_json::to_string(self)?);
            Ok(IsNull::No)
        }
    }

    impl FromSql<Jsonb, Sqlite> for serde_json::Value {
        fn from_sql(value: SqliteValue<'_, '_, '_>) -> deserialize::Result<Self> {
            let text = <String as FromSql<Text, Sqlite>>::from_sql(value)?;
            Ok(serde_json::from_str(&text)?)
        }
    }

    /// Writes any serializable sequence as a JSON array.
    fn json_array<T: serde::Serialize + ?Sized>(
        value: &T,
        out: &mut Output<'_, '_, Sqlite>,
    ) -> serialize::Result {
        out.set_value(serde_json::to_string(value)?);
        Ok(IsNull::No)
    }

    impl ToSql<Array<Text>, Sqlite> for Vec<String> {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }
    impl ToSql<Array<Text>, Sqlite> for [String] {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }
    impl<'s> ToSql<Array<Text>, Sqlite> for [&'s str] {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }
    impl<'s> ToSql<Array<Text>, Sqlite> for Vec<&'s str> {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }
    impl ToSql<Array<Uuid>, Sqlite> for Vec<uuid::Uuid> {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }
    impl ToSql<Array<Uuid>, Sqlite> for [uuid::Uuid] {
        fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Sqlite>) -> serialize::Result {
            json_array(self, out)
        }
    }

    impl FromSql<Array<Text>, Sqlite> for Vec<String> {
        fn from_sql(value: SqliteValue<'_, '_, '_>) -> deserialize::Result<Self> {
            let text = <String as FromSql<Text, Sqlite>>::from_sql(value)?;
            Ok(serde_json::from_str(&text)?)
        }
    }

    impl FromSql<Array<Uuid>, Sqlite> for Vec<uuid::Uuid> {
        fn from_sql(value: SqliteValue<'_, '_, '_>) -> deserialize::Result<Self> {
            let text = <String as FromSql<Text, Sqlite>>::from_sql(value)?;
            Ok(serde_json::from_str(&text)?)
        }
    }
}

/// Runs `f` in a transaction. Use it for every transaction in the engine.
///
/// PostgreSQL: an ordinary `BEGIN` (read committed); row locks taken with
/// `FOR UPDATE` serialize the writers that need it.
///
/// SQLite: `BEGIN IMMEDIATE`, which takes the database write lock before the
/// first statement and holds it to the end, so the transaction runs alone
/// among writers. That is what stands in for every `FOR UPDATE` inside it.
/// Called inside a transaction, it opens a savepoint, as Diesel does.
pub(crate) async fn transaction<'a, R, E, F>(conn: &mut DbConn, f: F) -> Result<R, E>
where
    F: for<'r> FnOnce(&'r mut DbConn) -> ScopedBoxFuture<'a, 'r, Result<R, E>> + Send + 'a,
    E: From<diesel::result::Error> + Send + 'a,
    R: Send + 'a,
{
    use diesel_async::AsyncConnection;

    #[cfg(feature = "sqlite")]
    {
        use diesel_async::TransactionManager;
        let depth = <DbConn as AsyncConnection>::TransactionManager::transaction_manager_status_mut(
            conn,
        )
        .transaction_depth()?;
        if depth.is_none() {
            return conn.immediate_transaction(f).await;
        }
    }
    conn.transaction(f).await
}

/// Runs `f` in a read-only transaction that sees one snapshot throughout:
/// repeatable read on PostgreSQL, and a deferred (read) transaction on SQLite,
/// whose snapshot in WAL mode is fixed at its first read.
pub(crate) async fn read_only_transaction<'a, R, E, F>(conn: &mut DbConn, f: F) -> Result<R, E>
where
    F: for<'r> FnOnce(&'r mut DbConn) -> ScopedBoxFuture<'a, 'r, Result<R, E>> + Send + 'a,
    E: From<diesel::result::Error> + Send + 'a,
    R: Send + 'a,
{
    #[cfg(feature = "postgres")]
    {
        conn.build_transaction()
            .read_only()
            .repeatable_read()
            .run(f)
            .await
    }
    #[cfg(feature = "sqlite")]
    {
        use diesel_async::AsyncConnection;
        conn.transaction(f).await
    }
}

/// The SQLite file path in a `DATABASE_URL`: a bare path, or one prefixed
/// with `sqlite://` or `sqlite:`.
#[cfg(feature = "sqlite")]
fn sqlite_path(database_url: &str) -> &str {
    database_url
        .strip_prefix("sqlite://")
        .or_else(|| database_url.strip_prefix("sqlite:"))
        .unwrap_or(database_url)
}

/// Pragmas set on every SQLite connection. `busy_timeout` comes first so the
/// switch to WAL waits for, rather than fails on, a concurrent opener.
#[cfg(feature = "sqlite")]
const SQLITE_PRAGMAS: &str = "PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;";

#[cfg(feature = "postgres")]
pub(crate) fn build_pool(database_url: &str) -> Result<DbPool, anyhow::Error> {
    let manager = AsyncDieselConnectionManager::<DbConn>::new(database_url);
    Ok(Pool::builder(manager).build()?)
}

#[cfg(feature = "sqlite")]
pub(crate) fn build_pool(database_url: &str) -> Result<DbPool, anyhow::Error> {
    use diesel::ConnectionError;
    use diesel_async::pooled_connection::ManagerConfig;
    use diesel_async::{AsyncConnection, SimpleAsyncConnection};
    use futures_util::FutureExt;

    let mut config = ManagerConfig::<DbConn>::default();
    config.custom_setup = Box::new(|path| {
        let path = path.to_owned();
        async move {
            let mut conn = DbConn::establish(&path).await?;
            conn.batch_execute(SQLITE_PRAGMAS)
                .await
                .map_err(ConnectionError::CouldntSetupConfiguration)?;
            Ok(conn)
        }
        .boxed()
    });
    let manager =
        AsyncDieselConnectionManager::<DbConn>::new_with_config(sqlite_path(database_url), config);
    Ok(Pool::builder(manager).build()?)
}

/// Runs pending migrations on a dedicated blocking connection, holding a
/// lock across them so that concurrent starts migrate once.
#[cfg(feature = "postgres")]
pub(crate) async fn run_migrations(database_url: String) -> Result<(), anyhow::Error> {
    use diesel::{Connection, RunQueryDsl};
    use diesel_migrations::MigrationHarness;

    tokio::task::spawn_blocking(move || {
        let mut conn = diesel::PgConnection::establish(&database_url)?;
        // Hold the lock on this dedicated connection across all migration transactions.
        diesel::sql_query("SELECT pg_advisory_lock(1937076839, 1)").execute(&mut conn)?;
        conn.run_pending_migrations(crate::MIGRATIONS)
            .map_err(|e| anyhow::anyhow!("migration error: {e}"))?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

/// Runs pending migrations on a dedicated blocking connection inside one
/// `BEGIN EXCLUSIVE` transaction, so a concurrent start waits and then finds
/// nothing pending. Each migration runs in a savepoint within it.
#[cfg(feature = "sqlite")]
pub(crate) async fn run_migrations(database_url: String) -> Result<(), anyhow::Error> {
    use diesel::connection::SimpleConnection;
    use diesel::{Connection, SqliteConnection};
    use diesel_migrations::MigrationHarness;

    tokio::task::spawn_blocking(move || {
        let mut conn = SqliteConnection::establish(sqlite_path(&database_url))?;
        conn.batch_execute(SQLITE_PRAGMAS)?;
        conn.exclusive_transaction(|conn| {
            conn.run_pending_migrations(crate::MIGRATIONS)
                .map(|_| ())
                .map_err(|e| anyhow::anyhow!("migration error: {e}"))
        })?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
