//! Table definitions, one file per storage backend. Exactly one is compiled,
//! re-exported here as `crate::schema`, so the rest of the engine names tables
//! the same way on either backend.

#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "postgres")]
pub use postgres::*;

#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "sqlite")]
pub use sqlite::*;
