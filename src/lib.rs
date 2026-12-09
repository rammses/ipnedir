pub mod app;
pub mod cli;
pub mod model;
pub mod platform;
pub mod public;
pub mod render;
pub mod report;
pub mod sample;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod presentation;
pub mod terminal_size;
pub mod tui;

mod nameservers;
mod route_report;
