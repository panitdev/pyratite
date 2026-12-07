//! The storage backend, in one place.
//!
//! Everything else in the engine names the connection, pool and SQL types
//! through this module, never `AsyncPgConnection` or `diesel::sql_types`
//! directly. Today the only backend is PostgreSQL. A SQLite backend is planned,
//! chosen at compile time by swapping the definitions here, so the code that
//! uses them stays unchanged.

use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;

/// The async connection every query runs on.
pub(crate) type DbConn = diesel_async::AsyncPgConnection;

/// The connection pool the engine holds.
pub(crate) type DbPool = Pool<DbConn>;

/// A connection checked out of [`DbPool`].
pub(crate) type PooledConn = deadpool::managed::Object<AsyncDieselConnectionManager<DbConn>>;

/// SQL types for `schema.rs` and raw-SQL binds. A backend whose types differ
/// from Diesel's (UUIDs, timestamps with time zone, arrays, JSON) shadows the
/// glob re-export with its own types of the same names.
pub mod sql_types {
    pub use diesel::sql_types::*;
}

pub(crate) fn build_pool(database_url: &str) -> Result<DbPool, anyhow::Error> {
    let manager = AsyncDieselConnectionManager::<DbConn>::new(database_url);
    Ok(Pool::builder(manager).build()?)
}

/// Runs pending migrations on a dedicated blocking connection, holding a
/// lock across them so that concurrent starts migrate once.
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
