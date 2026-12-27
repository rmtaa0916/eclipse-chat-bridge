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

#[cfg(target_os="linux")]
pub mod device_policy;
pub mod scheduler;
pub mod receipt_sync;
#[cfg(target_os="linux")]
pub mod approved_runner;
#[cfg(target_os="linux")]
pub mod staged_script_trial;
#[cfg(target_os="linux")]
pub mod context_actions;

#[cfg(target_os="linux")]
pub mod migration;
pub mod worker_pool;
#[cfg(target_os="linux")]
pub mod approval_journal;
#[cfg(target_os="linux")]
pub mod action_dispatch;
#[cfg(target_os="linux")]
pub mod unified_trial;

#[cfg(target_os="linux")]
pub mod resource_metrics;

#[cfg(target_os="linux")]
pub mod device_readiness;

#[cfg(target_os="linux")]
pub mod approved_dispatch_pool;

#[cfg(target_os="linux")]
pub mod telegram_http;

#[cfg(target_os="linux")]
pub mod pool_docs_stage;

#[cfg(target_os="linux")]
pub mod pool_binding;

#[cfg(target_os="linux")]
pub mod runtime_profile;

pub mod legacy_docs_compat;
#[cfg(target_os="linux")]
pub mod legacy_history;

#[cfg(target_os="linux")]
pub mod tool_smoke;

#[cfg(target_os="linux")]
pub mod actual_history;

#[cfg(target_os="linux")]
pub mod global_admission;

#[cfg(target_os="linux")]
pub mod legacy_docs_transport;

#[cfg(target_os="linux")]
pub mod legacy_runtime_stage;

#[cfg(target_os="linux")]
pub mod managed_native_stage;

#[cfg(target_os="linux")]
pub mod review_registry;
#[cfg(target_os="linux")]
pub mod managed_runtime;
#[cfg(target_os="linux")]
pub mod legacy_rolling;

pub mod terminal_dashboard;
#[cfg(target_os="linux")]
pub mod android_notifications;

#[cfg(target_os="linux")]
pub mod rollback_guard;

#[cfg(target_os="linux")]
pub mod production_route;
#[cfg(target_os="linux")]
pub mod owner_review;

#[cfg(target_os="linux")]
pub mod production_docs_read;
#[cfg(target_os="linux")] mod docs_owner_enrollment;

#[cfg(target_os="linux")]
pub mod production_interlock;

#[cfg(target_os="linux")]
pub mod production_review;

#[cfg(target_os="linux")]
pub mod production_dispatch;

#[cfg(target_os="linux")]
pub mod production_receipts;

#[cfg(target_os="linux")]
pub mod production_controller;

#[cfg(target_os="linux")]
pub mod production_rollback_prepare;

#[cfg(target_os="linux")]
pub mod production_drain;
#[cfg(target_os="linux")]
pub mod visual_dashboard;

#[cfg(target_os="linux")]
pub mod installed_tasks;
#[cfg(target_os="linux")]
pub mod installed_recipes;

pub mod worker_poll;

#[cfg(target_os="linux")]
pub mod https_ingress;
#[cfg(target_os="linux")]
pub mod https_ingress_wire;

#[cfg(target_os="linux")]
pub mod https_ingress_service;

#[cfg(target_os="linux")]
pub mod tunnel_discovery;

#[cfg(target_os="linux")]
pub mod owner_client_rotation;
#[cfg(target_os="linux")]
pub mod owner_client_rotation_shape;

#[cfg(target_os="linux")]
pub mod tunnel_discovery_docs;

#[cfg(target_os="linux")]
pub mod tunnel_discovery_state;

#[cfg(target_os="linux")]
pub mod tunnel_supervisor;

#[cfg(target_os="linux")]
pub mod https_ingress_crypto;

#[cfg(target_os="linux")]
pub mod https_encrypted_client;

#[cfg(target_os="linux")]
pub mod managed_transport;

#[cfg(target_os="linux")]
pub mod production_native_fs;

#[cfg(target_os="linux")]
pub mod owner_capabilities;

#[cfg(target_os="linux")]
pub mod generation_chain;

#[cfg(target_os="linux")]
pub mod checkpoint_guard;

pub mod capability_tool_adapters;

pub mod provider_credential_scope;

pub(crate) mod reviewed_tool_execution;

pub(crate) mod trusted_git_index;

#[cfg(target_os="linux")]
pub mod trusted_workspace_script;

#[cfg(target_os="linux")]
pub mod core_artifact_install;
