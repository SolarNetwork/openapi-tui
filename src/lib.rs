//! openapi-tui as a library, so that another program can run the app: with its own names for its
//! directories, logs and environment variables ([`utils::set_identity`]), and with its own changes
//! to the state, such as security schemes it implements.

pub mod action;
pub mod app;
pub mod auth;
pub mod cli;
pub mod components;
pub mod config;
pub mod exporters;
pub mod formatters;
pub mod pages;
pub mod panes;
pub mod request;
pub mod response;
pub mod state;
pub mod tui;
pub mod utils;

/// The HTTP client openapi-tui builds requests with, so that a program works with the same types.
pub use reqwest;
/// The YAML values openapi-tui parses specs into.
pub use serde_yaml;
