//! ValanceRMM Server. A library so other crates' tests (e.g. the Agent's) can run it in-process.

pub mod agent_service;
pub mod agent_updates;
pub mod audit;
pub mod auth;
pub mod ca;
pub mod commands;
pub mod compliance;
pub mod db;
pub mod email;
pub mod holds;
pub mod ingest;
pub mod jobs;
pub mod login_limit;
pub mod operator_service;
pub mod operators;
pub mod pairing;
pub mod resource_alerts;
pub mod service_alerts;
pub mod sessions;
pub mod update_installs;
pub mod update_policy_runs;
pub mod update_window;
pub mod web_ui;
pub mod webhooks;
