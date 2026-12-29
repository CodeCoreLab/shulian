//! shulian-core —— 平台无关核心：模型 / SQLite / 加密 / 探活 / .rdp 生成 / 业务门面。
pub mod crypto;
pub mod db;
pub mod model;
pub mod probe;
pub mod platform;
pub mod rdp;
pub mod server_ops;
pub mod service;
pub mod service_launch;
pub mod settings;

