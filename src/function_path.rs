//! The `search_path` the functions the engine writes run under: `pg_catalog`, then any schema a
//! function needs, then `pg_temp`, so temporary objects are searched last.
//!
//! Every path the engine pins comes from here, and the suites check what a push leaves.

/// `pg_catalog`, then the schemas given, then `pg_temp`.
macro_rules! pinned_path {
    () => {
        "pg_catalog, pg_temp"
    };
    ($($schema:literal),+) => {
        concat!("pg_catalog, ", $($schema, ", ",)+ "pg_temp")
    };
}
pub(crate) use pinned_path;

/// For a body whose names are all qualified or built in.
pub const PINNED_PATH: &str = pinned_path!();
