// Library root: exposes all modules so the engine logic can be reused
// in WASM builds and tests without the CLI layer.
//
// Modules that depend on sqlx/tokio (introspector, state, differ) are gated
// from the wasm32 target so the library can be compiled to WASM cleanly.

pub mod capabilities;
pub mod function_path;
pub mod generator;
pub mod parser;
pub mod seed;
pub mod wasm;

pub mod managed;
pub mod rule_names;
pub mod sql_quote;

// DB-dependent modules, not needed in WASM context
#[cfg(not(target_arch = "wasm32"))]
pub mod access_changes;
#[cfg(not(target_arch = "wasm32"))]
pub mod access_summary;
#[cfg(not(target_arch = "wasm32"))]
pub mod adopt;
#[cfg(not(target_arch = "wasm32"))]
pub mod backfills;
#[cfg(not(target_arch = "wasm32"))]
pub mod baseline_versions;
#[cfg(not(target_arch = "wasm32"))]
pub mod database_owner;
#[cfg(not(target_arch = "wasm32"))]
pub mod db;
#[cfg(not(target_arch = "wasm32"))]
pub mod desired;
#[cfg(not(target_arch = "wasm32"))]
pub mod differ;
/// Keeping rows published when a push turns drafts on.
#[cfg(not(target_arch = "wasm32"))]
pub mod drafts_on;
#[cfg(not(target_arch = "wasm32"))]
pub mod flat_blocks;
#[cfg(not(target_arch = "wasm32"))]
pub mod hooks_marker;
#[cfg(not(target_arch = "wasm32"))]
pub mod inspect;
#[cfg(not(target_arch = "wasm32"))]
pub mod introspector;
#[cfg(not(target_arch = "wasm32"))]
pub mod ledger;
#[cfg(not(target_arch = "wasm32"))]
pub mod legacy_names;
#[cfg(not(target_arch = "wasm32"))]
pub mod mcp_check;
#[cfg(not(target_arch = "wasm32"))]
pub mod migrate_file;
#[cfg(not(target_arch = "wasm32"))]
pub mod online;
#[cfg(not(target_arch = "wasm32"))]
pub mod push;
#[cfg(not(target_arch = "wasm32"))]
pub mod refusal;
#[cfg(not(target_arch = "wasm32"))]
pub mod remote_calls;
#[cfg(not(target_arch = "wasm32"))]
pub mod state;
#[cfg(not(target_arch = "wasm32"))]
pub mod versions_reshape;

// HTTP server module, only used by the server binary, not WASM
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
