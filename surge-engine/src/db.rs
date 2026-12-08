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
/// Rust values of these types go into queries wrapped in [`super::Db`].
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

    /// `Queryable` for a Rust type read as a single value of one of the local
    /// types above; Diesel has no blanket impl for single values, so each
    /// pairing needs one (what `#[derive(FromSqlRow)]` would write).
    macro_rules! queryable {
        ($($sql:ty => $rust:ty),+ $(,)?) => {$(
            impl diesel::deserialize::Queryable<$sql, Sqlite> for $rust {
                type Row = Self;
                fn build(row: Self) -> deserialize::Result<Self> {
                    Ok(row)
                }
            }
        )+};
    }

    queryable!(
        Uuid => uuid::Uuid,
        Jsonb => serde_json::Value,
    );
    // `Vec<T>` needs none: Diesel already implements `Queryable` for it
    // generically, over `FromSql`.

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
    impl ToSql<Array<Uuid>, Sqlite> for Vec<uuid::Uuid> {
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

/// A value bound into a query through the backend's own SQL type.
///
/// Diesel takes `uuid::Uuid`, `serde_json::Value` and `Vec<_>` as query
/// expressions only for its PostgreSQL types. On SQLite the engine maps them
/// to local SQL types (see [`sql_types`]), and a foreign type cannot be made
/// an expression of those: `impl AsExpression<sql_types::Uuid> for
/// uuid::Uuid` conflicts with Diesel's blanket impl over `Expression`. So
/// every value of these types that a query writes or filters on is wrapped in
/// `Db`, on both backends, so one build checks the other. Reads keep the
/// plain types, through `FromSql`.
///
/// On PostgreSQL `Db<T>` serializes exactly as `T`: same SQL, same bytes.
///
/// Wrap with [`ToDb::db`] at a call site (`session::id.eq(id.db())`), and
/// with `#[diesel(serialize_as = Db<T>)]` on an `Insertable` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Db<T>(pub T);

impl<T> From<T> for Db<T> {
    fn from(value: T) -> Self {
        Db(value)
    }
}

/// A UUID bound into a query.
pub type DbUuid = Db<uuid::Uuid>;
/// A JSON document bound into a query.
pub type DbJson = Db<serde_json::Value>;
/// A text array bound into a query.
pub type TextArray = Db<Vec<String>>;
/// A UUID array bound into a query.
pub type UuidArray = Db<Vec<uuid::Uuid>>;

impl<T, ST, B> diesel::serialize::ToSql<ST, B> for Db<T>
where
    T: diesel::serialize::ToSql<ST, B>,
    B: diesel::backend::Backend,
    ST: diesel::sql_types::SqlType,
    Self: std::fmt::Debug,
{
    fn to_sql<'b>(
        &'b self,
        out: &mut diesel::serialize::Output<'b, '_, B>,
    ) -> diesel::serialize::Result {
        self.0.to_sql(out)
    }
}

/// `AsExpression` for `Db<$rust>` (and a reference to it) as `$sql`, and as
/// `Nullable<$sql>` too unless the Rust type is itself optional; what
/// `#[derive(AsExpression)]` writes for a non-generic type.
macro_rules! db_expression {
    (@one $sql:ty => $rust:ty) => {
        impl diesel::expression::AsExpression<$sql> for Db<$rust> {
            type Expression = diesel::internal::derives::as_expression::Bound<$sql, Self>;
            fn as_expression(self) -> Self::Expression {
                diesel::internal::derives::as_expression::Bound::new(self)
            }
        }
        impl<'a> diesel::expression::AsExpression<$sql> for &'a Db<$rust> {
            type Expression = diesel::internal::derives::as_expression::Bound<$sql, Self>;
            fn as_expression(self) -> Self::Expression {
                diesel::internal::derives::as_expression::Bound::new(self)
            }
        }
    };
    // A non-null value where a nullable one is expected: bound as `$sql`
    // and marked nullable, which adds no SQL. (Binding it as
    // `Nullable<$sql>` would need `ToSql<Nullable<$sql>>` for the foreign
    // type, which the orphan rule forbids on SQLite.)
    (@nullable $sql:ty => $rust:ty) => {
        impl diesel::expression::AsExpression<sql_types::Nullable<$sql>> for Db<$rust> {
            type Expression = diesel::dsl::Nullable<diesel::internal::derives::as_expression::Bound<$sql, Self>>;
            fn as_expression(self) -> Self::Expression {
                diesel::NullableExpressionMethods::nullable(
                    diesel::internal::derives::as_expression::Bound::new(self),
                )
            }
        }
        impl<'a> diesel::expression::AsExpression<sql_types::Nullable<$sql>> for &'a Db<$rust> {
            type Expression = diesel::dsl::Nullable<diesel::internal::derives::as_expression::Bound<$sql, Self>>;
            fn as_expression(self) -> Self::Expression {
                diesel::NullableExpressionMethods::nullable(
                    diesel::internal::derives::as_expression::Bound::new(self),
                )
            }
        }
    };
    ($sql:ty => $rust:ty) => {
        db_expression!(@one $sql => $rust);
        db_expression!(@nullable $sql => $rust);
        db_expression!(@one sql_types::Nullable<$sql> => Option<$rust>);
    };
}

db_expression!(sql_types::Uuid => uuid::Uuid);
db_expression!(sql_types::Jsonb => serde_json::Value);
db_expression!(sql_types::Array<sql_types::Text> => Vec<String>);
db_expression!(sql_types::Array<sql_types::Uuid> => Vec<uuid::Uuid>);

/// Wraps a value in [`Db`] for a query. Scalars wrap as themselves; a
/// `Vec<Uuid>` or `&[Uuid]` becomes a list of wrapped UUIDs, for `eq_any`
/// (an array column takes `UuidArray::from(vec)` instead); text lists become
/// a [`TextArray`] for array columns.
pub trait ToDb {
    type Db;
    fn db(self) -> Self::Db;
}

impl ToDb for uuid::Uuid {
    type Db = DbUuid;
    fn db(self) -> DbUuid {
        Db(self)
    }
}
impl ToDb for &uuid::Uuid {
    type Db = DbUuid;
    fn db(self) -> DbUuid {
        Db(*self)
    }
}
impl ToDb for Option<uuid::Uuid> {
    type Db = Db<Option<uuid::Uuid>>;
    fn db(self) -> Self::Db {
        Db(self)
    }
}
impl ToDb for &[uuid::Uuid] {
    type Db = Vec<DbUuid>;
    fn db(self) -> Vec<DbUuid> {
        self.iter().copied().map(Db).collect()
    }
}
impl ToDb for &Vec<uuid::Uuid> {
    type Db = Vec<DbUuid>;
    fn db(self) -> Vec<DbUuid> {
        self.as_slice().db()
    }
}
impl ToDb for Vec<uuid::Uuid> {
    type Db = Vec<DbUuid>;
    fn db(self) -> Vec<DbUuid> {
        self.as_slice().db()
    }
}
impl ToDb for serde_json::Value {
    type Db = DbJson;
    fn db(self) -> DbJson {
        Db(self)
    }
}
impl ToDb for &serde_json::Value {
    type Db = DbJson;
    fn db(self) -> DbJson {
        Db(self.clone())
    }
}
impl ToDb for Option<serde_json::Value> {
    type Db = Db<Option<serde_json::Value>>;
    fn db(self) -> Self::Db {
        Db(self)
    }
}
impl ToDb for Vec<String> {
    type Db = TextArray;
    fn db(self) -> TextArray {
        Db(self)
    }
}
impl ToDb for &[String] {
    type Db = TextArray;
    fn db(self) -> TextArray {
        Db(self.to_vec())
    }
}
impl ToDb for &Vec<String> {
    type Db = TextArray;
    fn db(self) -> TextArray {
        Db(self.clone())
    }
}
impl ToDb for &[&str] {
    type Db = TextArray;
    fn db(self) -> TextArray {
        Db(self.iter().map(|s| s.to_string()).collect())
    }
}
impl ToDb for Vec<&str> {
    type Db = TextArray;
    fn db(self) -> TextArray {
        self.as_slice().db()
    }
}

/// Row locks. `lock!(for_update, query)` is `query.for_update()` on
/// PostgreSQL and `query` on SQLite, which has no row locks: there the
/// enclosing [`transaction`] already holds the database write lock
/// (`BEGIN IMMEDIATE`), which serializes every writer, a superset of what the
/// row lock did. Use it only inside [`transaction`]. Also `for_share` and
/// `for_update_skip_locked` (on SQLite nothing is ever locked by another
/// writer while this transaction runs, so nothing is skipped).
macro_rules! lock {
    (for_update, $query:expr) => {{
        #[cfg(feature = "postgres")]
        let query = diesel::QueryDsl::for_update($query);
        #[cfg(feature = "sqlite")]
        let query = $query;
        query
    }};
    (for_share, $query:expr) => {{
        #[cfg(feature = "postgres")]
        let query = diesel::QueryDsl::for_share($query);
        #[cfg(feature = "sqlite")]
        let query = $query;
        query
    }};
    (for_update_skip_locked, $query:expr) => {{
        #[cfg(feature = "postgres")]
        let query = diesel::QueryDsl::skip_locked(diesel::QueryDsl::for_update($query));
        #[cfg(feature = "sqlite")]
        let query = $query;
        query
    }};
}
pub(crate) use lock;

/// `column IS NOT DISTINCT FROM value` (PostgreSQL) or `column IS value`
/// (SQLite): equality that treats two NULLs as equal.
macro_rules! null_safe_eq {
    ($column:expr, $value:expr) => {{
        #[cfg(feature = "postgres")]
        let expr = diesel::PgExpressionMethods::is_not_distinct_from($column, $value);
        #[cfg(feature = "sqlite")]
        let expr = diesel::SqliteExpressionMethods::is($column, $value);
        expr
    }};
}
pub(crate) use null_safe_eq;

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
