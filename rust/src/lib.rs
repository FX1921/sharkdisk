//! SharkDisk — Rust edition (std only, zero crates, single exe).
//! Functional parity with the Python edition in ../python:
//! scan+classify, safe cleanup, super cleanup + rogue deep cleanup,
//! drive health, virtual-disk partition
//! engine, MCP stdio server, local web page.

pub mod aomei;
pub mod audit;
pub mod core;
pub mod engine;
pub mod health_pro;
pub mod hidden_process;
pub mod json;
pub mod mcp;
pub mod native;
pub mod p1;
pub mod pe_executor;
pub mod server;
pub mod software_icon;
pub mod sha256;
pub mod super_cleanup;
