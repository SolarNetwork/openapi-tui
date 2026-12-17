use std::{path::PathBuf, sync::OnceLock};

use color_eyre::eyre::{eyre, Result};
use directories::ProjectDirs;
use lazy_static::lazy_static;
use tracing::error;
use tracing_error::ErrorLayer;
use tracing_subscriber::{prelude::__tracing_subscriber_SubscriberExt, util::SubscriberInitExt, Layer};

const VERSION_MESSAGE: &str =
  concat!(env!("CARGO_PKG_VERSION"), "-", env!("VERGEN_GIT_DESCRIBE"), " (", env!("VERGEN_BUILD_DATE"), ")");

/// What a program that runs openapi-tui as a library calls itself, in place of openapi-tui's own
/// names: for its configuration and data directories, its log file, its environment variables and
/// its panic message. See [`set_identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
  /// The name for the log file (`<name>.log`) and the default directories, such as `openapi-tui`.
  pub name: String,
  /// The version for the panic message.
  pub version: String,
  /// The prefix of the environment variables `<PREFIX>_CONFIG`, `<PREFIX>_DATA`,
  /// `<PREFIX>_LOGLEVEL` and `<PREFIX>_DEFAULT_SERVER`, such as `OPENAPI_TUI`.
  pub env_prefix: String,
  /// The configuration directory. `None` uses the platform's usual place for `name`. The
  /// `<PREFIX>_CONFIG` variable takes precedence.
  pub config_dir: Option<PathBuf>,
  /// The data directory, which holds the log file. `None` uses the platform's usual place for
  /// `name`. The `<PREFIX>_DATA` variable takes precedence.
  pub data_dir: Option<PathBuf>,
  /// Where the panic message asks for bug reports.
  pub bug_report_url: String,
}

impl Default for AppIdentity {
  /// openapi-tui's own names.
  fn default() -> Self {
    Self {
      name: env!("CARGO_PKG_NAME").into(),
      version: env!("CARGO_PKG_VERSION").into(),
      env_prefix: env!("CARGO_CRATE_NAME").to_uppercase(),
      config_dir: None,
      data_dir: None,
      bug_report_url: env!("CARGO_PKG_REPOSITORY").into(),
    }
  }
}

impl AppIdentity {
  /// The name of one of the program's environment variables, such as `OPENAPI_TUI_DATA`.
  pub fn env_var(&self, suffix: &str) -> String {
    format!("{}_{suffix}", self.env_prefix)
  }

  /// The default filter for the log file: openapi-tui's own events, and the program's, at `info`.
  fn default_log_filter(&self) -> String {
    let program = self.name.replace('-', "_");
    let openapi_tui = env!("CARGO_CRATE_NAME");
    if program == openapi_tui {
      format!("{openapi_tui}=info")
    } else {
      format!("{openapi_tui}=info,{program}=info")
    }
  }

  fn project_directory(&self) -> Option<ProjectDirs> {
    ProjectDirs::from("com", "zaghaghi", &self.name)
  }
}

static IDENTITY: OnceLock<AppIdentity> = OnceLock::new();

/// Use `identity` in place of openapi-tui's own names. A program that runs openapi-tui as a library
/// calls this once, before anything else in openapi-tui, such as [`initialize_logging`]. It fails
/// if the names are already set or in use.
pub fn set_identity(identity: AppIdentity) -> Result<()> {
  IDENTITY.set(identity).map_err(|_| eyre!("the app identity is already set or in use"))
}

/// The names in use: those given to [`set_identity`], else openapi-tui's own.
pub fn identity() -> &'static AppIdentity {
  IDENTITY.get_or_init(AppIdentity::default)
}

lazy_static! {
  pub static ref PROJECT_NAME: String = identity().env_prefix.clone();
  pub static ref DATA_FOLDER: Option<PathBuf> = std::env::var(identity().env_var("DATA")).ok().map(PathBuf::from);
  pub static ref CONFIG_FOLDER: Option<PathBuf> = std::env::var(identity().env_var("CONFIG")).ok().map(PathBuf::from);
  pub static ref LOG_ENV: String = identity().env_var("LOGLEVEL");
  pub static ref LOG_FILE: String = format!("{}.log", identity().name);
}

fn project_directory() -> Option<ProjectDirs> {
  identity().project_directory()
}

pub fn initialize_panic_handler() -> Result<()> {
  let (panic_hook, eyre_hook) = color_eyre::config::HookBuilder::default()
    .panic_section(format!("This is a bug. Consider reporting it at {}", identity().bug_report_url))
    .capture_span_trace_by_default(false)
    .display_location_section(false)
    .display_env_section(false)
    .into_hooks();
  eyre_hook.install()?;
  std::panic::set_hook(Box::new(move |panic_info| {
    if let Ok(mut t) = crate::tui::Tui::new() {
      if let Err(r) = t.exit() {
        error!("Unable to exit Terminal: {:?}", r);
      }
    }

    #[cfg(not(debug_assertions))]
    {
      use human_panic::{handle_dump, print_msg, Metadata};
      let meta = Metadata::new(identity().name.clone(), identity().version.clone())
        .authors(env!("CARGO_PKG_AUTHORS").replace(':', ", "))
        .homepage(identity().bug_report_url.clone());

      let file_path = handle_dump(&meta, panic_info);
      // prints human-panic message
      print_msg(file_path, &meta).expect("human-panic: printing error message to console failed");
      eprintln!("{}", panic_hook.panic_report(panic_info)); // prints color-eyre stack trace to stderr
    }
    let msg = format!("{}", panic_hook.panic_report(panic_info));
    log::error!("Error: {}", strip_ansi_escapes::strip_str(msg));

    #[cfg(debug_assertions)]
    {
      // Better Panic stacktrace that is only enabled when debugging.
      better_panic::Settings::auto()
        .most_recent_first(false)
        .lineno_suffix(true)
        .verbosity(better_panic::Verbosity::Full)
        .create_panic_handler()(panic_info);
    }

    std::process::exit(libc::EXIT_FAILURE);
  }));
  Ok(())
}

pub fn get_data_dir() -> PathBuf {
  let directory = if let Some(s) = DATA_FOLDER.clone().or_else(|| identity().data_dir.clone()) {
    s
  } else if let Some(proj_dirs) = project_directory() {
    proj_dirs.data_local_dir().to_path_buf()
  } else {
    PathBuf::from(".").join(".data")
  };
  directory
}

pub fn get_config_dir() -> PathBuf {
  let directory = if let Some(s) = CONFIG_FOLDER.clone().or_else(|| identity().config_dir.clone()) {
    s
  } else if let Some(proj_dirs) = project_directory() {
    proj_dirs.config_local_dir().to_path_buf()
  } else {
    PathBuf::from(".").join(".config")
  };
  directory
}

pub fn initialize_logging() -> Result<()> {
  let directory = get_data_dir();
  std::fs::create_dir_all(directory.clone())?;
  let log_path = directory.join(LOG_FILE.clone());
  let log_file = std::fs::File::create(log_path)?;
  std::env::set_var(
    "RUST_LOG",
    std::env::var("RUST_LOG")
      .or_else(|_| std::env::var(LOG_ENV.clone()))
      .unwrap_or_else(|_| identity().default_log_filter()),
  );
  let file_subscriber = tracing_subscriber::fmt::layer()
    .with_file(true)
    .with_line_number(true)
    .with_writer(log_file)
    .with_target(false)
    .with_ansi(false)
    .with_filter(tracing_subscriber::filter::EnvFilter::from_default_env());
  tracing_subscriber::registry().with(file_subscriber).with(ErrorLayer::default()).init();
  Ok(())
}

/// Similar to the `std::dbg!` macro, but generates `tracing` events rather
/// than printing to stdout.
///
/// By default, the verbosity level for the generated events is `DEBUG`, but
/// this can be customized.
#[macro_export]
macro_rules! trace_dbg {
    (target: $target:expr, level: $level:expr, $ex:expr) => {{
        match $ex {
            value => {
                tracing::event!(target: $target, $level, ?value, stringify!($ex));
                value
            }
        }
    }};
    (level: $level:expr, $ex:expr) => {
        trace_dbg!(target: module_path!(), level: $level, $ex)
    };
    (target: $target:expr, $ex:expr) => {
        trace_dbg!(target: $target, level: tracing::Level::DEBUG, $ex)
    };
    ($ex:expr) => {
        trace_dbg!(level: tracing::Level::DEBUG, $ex)
    };
}

pub fn version() -> String {
  let author = clap::crate_authors!();

  // let current_exe_path = PathBuf::from(clap::crate_name!()).display().to_string();
  let config_dir_path = get_config_dir().display().to_string();
  let data_dir_path = get_data_dir().display().to_string();

  format!(
    "\
{VERSION_MESSAGE}

Authors: {author}

Config directory: {config_dir_path}
Data directory: {data_dir_path}"
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_default_identity_is_openapi_tui() {
    let identity = AppIdentity::default();
    assert_eq!(identity.name, "openapi-tui");
    assert_eq!(identity.env_var("DATA"), "OPENAPI_TUI_DATA");
    assert_eq!(identity.default_log_filter(), "openapi_tui=info");
  }

  #[test]
  fn another_identity_names_its_variables_and_logs() {
    let identity = AppIdentity {
      name: "my-explorer".into(),
      env_prefix: "MY_EXPLORER".into(),
      config_dir: Some("/etc/my-explorer".into()),
      ..AppIdentity::default()
    };
    assert_eq!(identity.env_var("DEFAULT_SERVER"), "MY_EXPLORER_DEFAULT_SERVER");
    assert_eq!(identity.default_log_filter(), "openapi_tui=info,my_explorer=info");
    let dirs = identity.project_directory().expect("a home directory");
    assert!(dirs.config_local_dir().to_string_lossy().contains("my-explorer"));
  }
}
