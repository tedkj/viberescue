//! VibeRescue: Files off a dying disk, gently: documents and pictures first, every copy checked, and a report of what was not saved. A VibeWare app: Rust and Slint on the software renderer,
//! one small exe, no runtime beside it.
//!
//! `controller` ties the app to the window, which only lays out and draws.

pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod companion;
pub mod companion_run;
pub mod controller;
pub mod dest;
#[cfg(feature = "dev-hooks")]
pub mod dev;
pub mod dialogs;
pub mod engine;
pub mod fmt;
pub mod hash;
pub mod health;
pub mod helper;
pub mod host;
pub mod identity;
pub mod job;
pub mod launch;
pub mod portable;
pub mod prefs;
pub mod profiles;
pub mod report;
pub mod report_text;
pub mod rescue;
pub mod source;
pub mod state;
pub mod sums;
pub mod text;
pub mod tiers;
pub mod trust;
pub mod walk;
pub mod win;
pub mod world;
pub mod writer;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.viberescue).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The last destination folder (its UTF-16 units as hex: kept exactly), offered again at
    /// start when it still answers.
    pub last_dest: Option<String>,
    /// The technician line under the report (e.g. "Your name · phone").
    pub tech: String,
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        if self.last_dest.as_deref().is_some_and(|h| h.len() > 4 * 32_767 || win::units_unhex(h).is_none_or(|u| u.is_empty())) {
            self.last_dest = None;
        }
        self.tech = text::clean_max(&self.tech, 200);
        self
    }
}

/// The window with its basics wired: theme, version, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load().sanitized();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
