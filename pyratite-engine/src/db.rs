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

/// Diesel's name for the backend, for boxed queries.
#[cfg(feature = "postgres")]
pub(crate) type Backend = diesel::pg::Pg;
/// Diesel's name for the backend, for boxed queries.
#[cfg(feature = "sqlite")]
pub(crate) type Backend = diesel::sqlite::Sqlite;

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
///
/// On SQLite nothing enforces "read only": a write inside it (or a
/// [`transaction`] nested in it, which becomes a savepoint of this deferred
/// transaction) would upgrade to a writer midway and can fail with
/// `SQLITE_BUSY_SNAPSHOT`, which `busy_timeout` does not retry. Only read
/// inside it.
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

/// The storage backend this build was compiled for, as operators name it.
#[cfg(feature = "postgres")]
pub const BACKEND: &str = "PostgreSQL";

/// The storage backend this build was compiled for, as operators name it.
#[cfg(feature = "sqlite")]
pub const BACKEND: &str = "SQLite";

/// The URL scheme of a `DATABASE_URL`, if it has one (`postgres` in
/// `postgres://...`, `sqlite` in `sqlite:path`). A Windows drive letter is not
/// a scheme.
fn url_scheme(database_url: &str) -> Option<&str> {
    let (scheme, _) = database_url.split_once(':')?;
    let mut chars = scheme.chars();
    let valid = scheme.len() > 1
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid.then_some(scheme)
}

/// Checks that `DATABASE_URL` names a database of the backend this build was
/// compiled for, so a mismatch fails at startup with a message saying so
/// rather than as a confusing connection error (or, on SQLite, a new file
/// named after a PostgreSQL URL).
///
/// PostgreSQL builds take `postgres://` or `postgresql://` URLs, or
/// `key=value` connection strings (the libpq format, parsed by tokio-postgres). SQLite builds take `sqlite://path`,
/// `sqlite:path` or a bare file path, and the file's directory must exist:
/// SQLite creates the file but not its directory, and creating one silently
/// would hide a mistyped path or an unmounted volume.
pub fn check_database_url(database_url: &str) -> Result<(), anyhow::Error> {
    let scheme = url_scheme(database_url).map(str::to_ascii_lowercase);
    let built_for = |backend: &str, feature: &str| {
        anyhow::anyhow!(
            "DATABASE_URL names a {backend} database, but this pyratite build supports \
             {BACKEND} only; rebuild with the `{feature}` feature or point DATABASE_URL \
             at a {BACKEND} database"
        )
    };
    #[cfg(feature = "postgres")]
    {
        match scheme.as_deref() {
            Some("postgres" | "postgresql") => Ok(()),
            Some("sqlite" | "file") => Err(built_for("SQLite", "sqlite")),
            Some(other) => anyhow::bail!(
                "DATABASE_URL has the unsupported scheme `{other}:`; this pyratite build \
                 supports {BACKEND} only (postgres://...)"
            ),
            None if database_url.contains('=') => Ok(()),
            None => anyhow::bail!(
                "DATABASE_URL looks like a SQLite file path, but this pyratite build supports \
                 {BACKEND} only; rebuild with the `sqlite` feature or set DATABASE_URL to \
                 postgres://..."
            ),
        }
    }
    #[cfg(feature = "sqlite")]
    {
        match scheme.as_deref() {
            Some("sqlite") | None => {}
            Some("postgres" | "postgresql") => return Err(built_for("PostgreSQL", "postgres")),
            Some(other) => anyhow::bail!(
                "DATABASE_URL has the unsupported scheme `{other}:`; this pyratite build \
                 supports {BACKEND} only (sqlite://path, sqlite:path or a file path)"
            ),
        }
        let path = sqlite_path(database_url);
        if path.is_empty() {
            anyhow::bail!("DATABASE_URL names no SQLite file");
        }
        let Some(file) = sqlite_file(path)? else {
            return Ok(());
        };
        let path = file.path;
        if path.is_dir() {
            anyhow::bail!(
                "DATABASE_URL names the directory {}, not a SQLite database file",
                path.display()
            );
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && !parent.is_dir()
        {
            anyhow::bail!(
                "the directory of the SQLite database {} does not exist; create it \
                 (pyratite creates the database file, not its directory)",
                path.display()
            );
        }
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
struct SqliteFile {
    path: std::path::PathBuf,
    #[cfg(unix)]
    create: bool,
    #[cfg(unix)]
    shared_cache: Option<bool>,
}

/// Parse only the SQLite URI options we support. None means no disk file.
/// In particular, never infer the effective mode from repeated options.
#[cfg(feature = "sqlite")]
fn sqlite_file(path: &str) -> anyhow::Result<Option<SqliteFile>> {
    anyhow::ensure!(!path.contains('\0'), "NUL in SQLite path");
    anyhow::ensure!(
        !path.starts_with("sqlite://"),
        "nested sqlite:// in DATABASE_URL"
    );
    let mut mode = None;
    let mut cache = None;
    let mut vfs = None;
    let path: std::path::PathBuf = if let Some(uri) = path.strip_prefix("file:") {
        let uri = uri.split('#').next().unwrap_or_default();
        let (file, query) = uri.split_once('?').unwrap_or((uri, ""));
        if !query.is_empty() {
            for pair in query.split('&') {
                let (option, value) = pair.split_once('=').unwrap_or((pair, ""));
                let slot = match (option, value) {
                    ("mode", "ro" | "rw" | "rwc" | "memory") => &mut mode,
                    ("cache", "shared" | "private") => &mut cache,
                    ("vfs", "memdb") => &mut vfs,
                    _ => anyhow::bail!("unsupported SQLite URI option or value in DATABASE_URL"),
                };
                anyhow::ensure!(
                    slot.replace(value).is_none(),
                    "duplicate SQLite URI option {option}"
                );
            }
        }
        let file = match file.strip_prefix("//") {
            Some(rest) => rest.strip_prefix("localhost").unwrap_or(rest),
            None => file,
        };
        anyhow::ensure!(
            !uri.starts_with("//") || file.starts_with('/'),
            "unsupported SQLite URI authority"
        );
        let bytes = percent_encoding::percent_decode_str(file).collect::<Vec<_>>();
        anyhow::ensure!(!bytes.contains(&0), "NUL in SQLite filename");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(bytes).into()
        }
        #[cfg(not(unix))]
        {
            String::from_utf8(bytes)?.into()
        }
    } else {
        path.into()
    };
    if path.as_os_str().is_empty()
        || path.as_os_str() == ":memory:"
        || mode == Some("memory")
        || vfs.is_some()
    {
        return Ok(None);
    }
    Ok(Some(SqliteFile {
        path,
        #[cfg(unix)]
        create: mode.is_none() || mode == Some("rwc"),
        #[cfg(unix)]
        shared_cache: cache.map(|value| value == "shared"),
    }))
}

/// Creates a missing database file readable and writable by its owner only,
/// before SQLite opens it. SQLite would create it with mode 0644 less the
/// umask; it gives the `-wal` and `-shm` files the mode of the database. An
/// existing file is left as it is.
#[cfg(all(feature = "sqlite", unix))]
fn create_sqlite_file(file: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    // Closing any descriptor of a file drops the process's POSIX locks on it,
    // SQLite's included. Every connection comes through here first, so under
    // this mutex none can have the file open while it is being created.
    static CREATING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let _creating = CREATING.lock().unwrap_or_else(|e| e.into_inner());
    if !file.try_exists()? {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(file)?;
    }
    Ok(())
}

#[cfg(all(feature = "sqlite", unix))]
impl SqliteFile {
    /// SQLite must never create a second file with its default permissions,
    /// even if the pre-created file disappeared before the open.
    fn open_existing_uri(&self) -> String {
        use std::os::unix::ffi::OsStrExt;
        let name = percent_encoding::percent_encode(
            self.path.as_os_str().as_bytes(),
            percent_encoding::NON_ALPHANUMERIC,
        );
        let mut uri = format!("file:{name}?mode=rw");
        if let Some(shared) = self.shared_cache {
            uri.push_str(if shared {
                "&cache=shared"
            } else {
                "&cache=private"
            });
        }
        uri
    }
}

/// Opens the SQLite database at `path`, creating its file if it is missing.
/// Blocks on file access.
#[cfg(feature = "sqlite")]
fn establish_sqlite(path: &str) -> diesel::ConnectionResult<diesel::SqliteConnection> {
    #[cfg(unix)]
    let uri;
    #[cfg(unix)]
    let path = match sqlite_file(path)
        .map_err(|e| diesel::ConnectionError::BadConnection(e.to_string()))?
    {
        Some(file) if file.create => {
            create_sqlite_file(&file.path).map_err(|error| {
                diesel::ConnectionError::BadConnection(format!(
                    "cannot create the SQLite database {path}: {error}"
                ))
            })?;
            uri = file.open_existing_uri();
            &uri
        }
        _ => path,
    };
    <diesel::SqliteConnection as diesel::Connection>::establish(path)
}

/// How long a SQLite connection waits for another one's lock.
#[cfg(feature = "sqlite")]
const SQLITE_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Sets the pragmas every SQLite connection needs. Blocks while it waits for
/// a lock, so async callers run it on a blocking thread.
///
/// Switching a new database to WAL takes an exclusive lock, and when several
/// connections race for it SQLite fails some at once with "database is
/// locked", without waiting for `busy_timeout`. So the switch is retried here
/// for as long as `busy_timeout` would have waited. The mode is stored in the
/// file: once one connection has switched it, the others find it done.
#[cfg(feature = "sqlite")]
fn configure_sqlite(conn: &mut diesel::SqliteConnection) -> diesel::QueryResult<()> {
    use diesel::connection::SimpleConnection;

    conn.batch_execute(&format!(
        "PRAGMA busy_timeout = {};",
        SQLITE_BUSY_TIMEOUT.as_millis()
    ))?;
    let deadline = std::time::Instant::now() + SQLITE_BUSY_TIMEOUT;
    loop {
        match conn.batch_execute("PRAGMA journal_mode = WAL;") {
            Err(error) if sqlite_locked(&error) && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => break result?,
        }
    }
    conn.batch_execute("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;")
}

/// Whether `error` is SQLite's `SQLITE_BUSY`. Diesel has no kind for it and
/// keeps only the message.
#[cfg(feature = "sqlite")]
fn sqlite_locked(error: &diesel::result::Error) -> bool {
    matches!(
        error,
        diesel::result::Error::DatabaseError(_, info) if info.message() == "database is locked"
    )
}

#[cfg(feature = "postgres")]
pub(crate) fn build_pool(database_url: &str) -> Result<DbPool, anyhow::Error> {
    use diesel_async::pooled_connection::ManagerConfig;
    use futures_util::FutureExt;

    let connector = crate::pg_tls::Connector::new(database_url)?;
    connector.report_plaintext();
    let mut config = ManagerConfig::<DbConn>::default();
    config.custom_setup = Box::new(move |_| {
        let connector = connector.clone();
        async move { connector.connect().await }.boxed()
    });
    let manager = AsyncDieselConnectionManager::<DbConn>::new_with_config(database_url, config);
    Ok(Pool::builder(manager).build()?)
}

#[cfg(feature = "sqlite")]
pub(crate) fn build_pool(database_url: &str) -> Result<DbPool, anyhow::Error> {
    use diesel::ConnectionError;
    use diesel_async::pooled_connection::ManagerConfig;
    use futures_util::FutureExt;

    let mut config = ManagerConfig::<DbConn>::default();
    config.custom_setup = Box::new(|path| {
        let path = path.to_owned();
        async move {
            let conn = tokio::task::spawn_blocking(move || establish_sqlite(&path))
                .await
                .map_err(|e| ConnectionError::BadConnection(e.to_string()))??;
            let mut conn = DbConn::new(conn);
            conn.spawn_blocking(configure_sqlite)
                .await
                .map_err(ConnectionError::CouldntSetupConfiguration)?;
            Ok(conn)
        }
        .boxed()
    });
    let manager =
        AsyncDieselConnectionManager::<DbConn>::new_with_config(sqlite_path(database_url), config);
    Ok(Pool::builder(manager)
        .pre_recycle(deadpool::managed::Hook::async_fn(|conn, _| {
            Box::pin(sqlite_recyclable(conn))
        }))
        .build()?)
}

/// How long a checkout waits for a returned connection to finish work left
/// over from a cancelled future before discarding it instead.
#[cfg(feature = "sqlite")]
const SQLITE_RECYCLE_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

/// Decides whether a SQLite connection returned to the pool may be handed out
/// again. Runs before diesel-async's own recycle check, which it makes safe.
///
/// A query future dropped mid-flight (a request cancelled by its client, a
/// timeout) returns its connection to the pool at once, while the blocking
/// task running the statement still holds the connection; a cancelled
/// `BEGIN IMMEDIATE` may wait there for up to `busy_timeout`. diesel-async's
/// check, `is_broken`, needs exclusive access to the connection and panics
/// ("Cannot access shared transaction state") when it is still shared, which
/// would panic the next caller of `Pool::get`. So this hook first waits
/// briefly for leftover work and discards the connection if it does not
/// finish, then checks `is_broken` itself, treating a panic from the
/// remaining race as broken.
///
/// A connection left inside a transaction (cancelled between `BEGIN` and
/// `COMMIT`) is broken by that check and discarded; closing it rolls the
/// transaction back and releases the write lock. It is never reused.
#[cfg(feature = "sqlite")]
async fn sqlite_recyclable(
    conn: &mut DbConn,
) -> deadpool::managed::HookResult<diesel_async::pooled_connection::PoolError> {
    use deadpool::managed::HookError;
    use diesel_async::pooled_connection::PoolableConnection;

    let idle = tokio::time::timeout(SQLITE_RECYCLE_WAIT, conn.spawn_blocking(|_| Ok(()))).await;
    if !matches!(idle, Ok(Ok(()))) {
        return Err(HookError::message("connection still busy after a cancelled query"));
    }
    let broken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conn.is_broken()))
        .unwrap_or(true);
    if broken {
        return Err(HookError::message("connection left inside a transaction"));
    }
    Ok(())
}

/// Runs pending migrations on a dedicated connection, holding a lock across
/// them so that concurrent starts migrate once.
///
/// The connection is the runtime's own `AsyncPgConnection` (tokio-postgres)
/// behind diesel-async's blocking wrapper, which the synchronous migration
/// harness needs; the build links no libpq. The wrapper blocks on the current
/// runtime's handle, so it runs on a blocking thread.
#[cfg(feature = "postgres")]
pub(crate) async fn run_migrations(database_url: String) -> Result<(), anyhow::Error> {
    use diesel::RunQueryDsl;
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
    use diesel_migrations::MigrationHarness;

    let conn = crate::pg_tls::Connector::new(&database_url)?.connect().await?;
    tokio::task::spawn_blocking(move || {
        let mut conn = AsyncConnectionWrapper::<DbConn>::from(conn);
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
    use diesel_migrations::MigrationHarness;

    tokio::task::spawn_blocking(move || {
        let mut conn = establish_sqlite(sqlite_path(&database_url))?;
        configure_sqlite(&mut conn)?;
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

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_tests {
    use super::*;
    use diesel_async::scoped_futures::ScopedFutureExt;
    use diesel_async::{RunQueryDsl, SimpleAsyncConnection};

    async fn count(conn: &mut DbConn) -> i64 {
        diesel::select(diesel::dsl::sql::<sql_types::BigInt>("(SELECT count(*) FROM t)"))
            .get_result(conn)
            .await
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn only_a_database_sqlite_would_create_names_a_file() {
        for (path, file) in [
            ("data/pyratite.db", Some("data/pyratite.db")),
            ("name?mode=memory", Some("name?mode=memory")),
            ("/data/a b+c&d.db", Some("/data/a b+c&d.db")),
            (
                "file:data/a%20b+c&d.db?cache=shared",
                Some("data/a b+c&d.db"),
            ),
            (
                "file:///data/pyratite.db?mode=rwc#x",
                Some("/data/pyratite.db"),
            ),
            (
                "file://localhost/data/pyratite.db",
                Some("/data/pyratite.db"),
            ),
            ("file:pyratite.db?mode=rw", None),
            ("file:shared?mode=memory&cache=shared", None),
            ("file:/shared?vfs=memdb", None),
            ("file::memory:?cache=shared", None),
            (":memory:", None),
            ("", None),
        ] {
            assert_eq!(
                sqlite_file(path)
                    .unwrap()
                    .filter(|f| f.create)
                    .map(|f| f.path)
                    .as_deref(),
                file.map(std::path::Path::new),
                "{path}"
            );
        }
    }

    #[test]
    fn reject_ambiguous_or_unsupported_sqlite_uris() {
        for uri in [
            "file:test.db?mode=memory&mode=rwc",
            "file:test.db?mode=rwc&mode=rwc",
            "file:test.db?vfs=memdb&vfs=unix",
            "file:test.db?cache=shared&cache=private",
            "file:test.db?%6dode=memory",
            "file:test.db?mode=unknown",
            "file:test.db?immutable=1",
            "file:test.db?cache",
            "file://other/test.db",
            "file:test%00.db",
            "sqlite://test.db",
        ] {
            assert!(
                check_database_url(&format!("sqlite:{uri}")).is_err(),
                "{uri}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_agrees_on_which_files_to_create() {
        use diesel::{Connection, SqliteConnection};
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        for (suffix, creates) in [
            ("", true),
            ("?mode=rwc&cache=private#fragment", true),
            ("?cache=shared", true),
            ("?mode=rw", false),
            ("?mode=ro", false),
            ("?mode=memory&cache=shared", false),
            ("?vfs=memdb", false),
        ] {
            let path = dir.join("a b+#?%.db");
            let uri = format!("file:{}/a%20b+%23%3F%25.db{suffix}", dir.display());
            let file = sqlite_file(&uri).unwrap().filter(|file| file.create);
            assert_eq!(file.is_some(), creates, "{uri}");
            if let Some(file) = file {
                assert_eq!(file.path, path);
                // The file disappeared between preparation and SQLite's open.
                assert!(SqliteConnection::establish(&file.open_existing_uri()).is_err());
                assert!(!path.exists());
            }
            // Ask the bundled SQLite directly, without our pre-creation step.
            let conn = SqliteConnection::establish(&uri);
            assert_eq!(
                conn.is_ok(),
                !matches!(suffix, "?mode=ro" | "?mode=rw"),
                "{uri}"
            );
            drop(conn);
            assert_eq!(path.exists(), creates, "{uri}");
            if creates {
                std::fs::remove_file(&path).unwrap();
                drop(establish_sqlite(&uri).unwrap());
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
                std::fs::remove_file(path).unwrap();
            }
        }
        std::fs::remove_dir(dir).unwrap();
    }

    /// A transaction future dropped between statements leaves its
    /// connection inside `BEGIN IMMEDIATE`. The pool must not hand that
    /// connection out again: its writes are rolled back and the write lock
    /// is released for the next writer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transaction_dropped_midway_is_rolled_back_and_not_reused() {
        let path = std::env::temp_dir().join(format!(
            "pyratite-db-cancel-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let pool = build_pool(path.to_str().unwrap()).unwrap();
        pool.get()
            .await
            .unwrap()
            .batch_execute("CREATE TABLE t (x INTEGER)")
            .await
            .unwrap();
        {
            let mut conn = pool.get().await.unwrap();
            let stuck = transaction::<(), diesel::result::Error, _>(&mut conn, |conn| {
                async move {
                    conn.batch_execute("INSERT INTO t VALUES (1)").await?;
                    std::future::pending::<()>().await;
                    Ok(())
                }
                .scope_boxed()
            });
            let timed_out =
                tokio::time::timeout(std::time::Duration::from_millis(100), stuck).await;
            assert!(timed_out.is_err());
        }

        let mut conn = pool.get().await.unwrap();
        transaction::<_, diesel::result::Error, _>(&mut conn, |conn| {
            async move { conn.batch_execute("INSERT INTO t VALUES (2)").await }.scope_boxed()
        })
        .await
        .expect("the write lock was released");
        assert_eq!(count(&mut conn).await, 1, "the dropped transaction's insert is gone");

        drop(conn);
        drop(pool);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }
}
