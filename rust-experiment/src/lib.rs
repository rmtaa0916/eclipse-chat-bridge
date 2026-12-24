//! Offline experimental modules. This crate is not a production watcher.
#![forbid(unsafe_op_in_unsafe_fn)]
pub mod queue;

pub mod protocol;

pub mod docs_sync;

pub mod runner;

pub mod docs_http;

pub mod auth;

pub mod auth_bootstrap;
#[cfg(target_os="linux")]
pub mod staging_worker;

#[cfg(target_os="linux")]
pub mod policy;

#[cfg(target_os="linux")]
pub mod supervisor;

#[cfg(target_os="linux")]
pub mod read_actions;
