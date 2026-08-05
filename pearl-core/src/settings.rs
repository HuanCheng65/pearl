//! What Pearl remembers between runs.
//!
//! This sits in the configuration directory beside the identity key and the
//! control token rather than in whatever storage the interface happens to
//! have. Two reasons. A name is not a preference of one screen: it is what the
//! room shows other players, the command line takes it as `--name`, and a
//! launcher driving the sidecar passes the same thing — one machine should
//! answer to one name whichever of those is asked. And the interface's own
//! storage is the WebView's, which is cleared by things that have nothing to
//! do with Pearl.
//!
//! Nothing here is secret, so unlike the identity and the token this file is
//! written with ordinary permissions. Nothing here is required either: a file
//! that cannot be read is a machine with no memory of a name, which is the
//! same state as a machine that has never run Pearl.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The bound the room service enforces on a display name.
const NAME_MAX_UTF16: usize = 48;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// The name shown to the other players in a room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// Everything this version does not know about.
    ///
    /// Settings files outlive the code that writes them, and a newer Pearl
    /// that stored something here must not have it deleted by an older one
    /// reading the file, changing a name and writing it back.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl Settings {
    /// Reads the settings, or returns the defaults.
    ///
    /// Failure is not reported: there is nothing for a caller to do about a
    /// settings file that will not parse, and refusing to start over it would
    /// be worse than starting without a remembered name.
    pub fn load() -> Self {
        match default_path().and_then(|path| Self::read(&path)) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::debug!("no settings were read: {error:#}");
                Self::default()
            }
        }
    }

    fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
    }

    pub fn save(&self) -> Result<()> {
        let path = default_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        let mut text = serde_json::to_string_pretty(self).context("encode the settings")?;
        text.push('\n');
        // Written to one side and moved into place: a process that dies
        // half-way through writing this file would otherwise leave behind
        // something that parses as nothing, and the name would be forgotten
        // rather than merely not updated.
        let temporary = path.with_extension("json.new");
        fs::write(&temporary, text).with_context(|| format!("write {}", temporary.display()))?;
        fs::rename(&temporary, &path).with_context(|| format!("move into {}", path.display()))
    }

    /// Remembers `name`, having checked it is one a room would accept.
    pub fn remember_display_name(name: &str) -> Result<Self> {
        let name = validate_display_name(name)?;
        let mut settings = Self::load();
        settings.display_name = Some(name);
        settings.save()?;
        Ok(settings)
    }
}

/// Trims a name and checks it against the bound rooms enforce.
///
/// Shared so that the interface, the command line and the sidecar all reject
/// the same names, and reject them before a room is created rather than after.
pub fn validate_display_name(name: &str) -> Result<String> {
    let name = name.trim();
    let length = name.encode_utf16().count();
    if length == 0 {
        bail!("a name cannot be empty");
    }
    if length > NAME_MAX_UTF16 {
        bail!("a name can hold at most {NAME_MAX_UTF16} characters");
    }
    Ok(name.to_owned())
}

fn default_path() -> Result<PathBuf> {
    let project = ProjectDirs::from("dev", "pearl", "Pearl")
        .context("locate the platform configuration directory")?;
    Ok(project.config_dir().join("settings.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_trimmed_and_bounded() {
        assert_eq!(validate_display_name("  Steve  ").unwrap(), "Steve");
        assert!(validate_display_name("   ").is_err());
        assert!(validate_display_name(&"a".repeat(49)).is_err());
        assert!(validate_display_name(&"a".repeat(48)).is_ok());
    }

    /// Emoji and most Chinese characters cost more than one UTF-16 unit, and
    /// the bound is in the units the service counts, not in characters.
    #[test]
    fn the_bound_is_the_one_the_service_counts_in() {
        assert!(validate_display_name(&"🐟".repeat(24)).is_ok());
        assert!(validate_display_name(&"🐟".repeat(25)).is_err());
    }

    #[test]
    fn a_setting_this_version_does_not_know_survives_a_write() {
        let stored: Settings =
            serde_json::from_str(r#"{"display_name":"Steve","theme":"warm"}"#).unwrap();
        let written = serde_json::to_string(&stored).unwrap();
        assert!(
            written.contains(r#""theme":"warm""#),
            "an unknown setting has to be written back, got {written}",
        );
    }

    #[test]
    fn nothing_is_written_for_a_name_that_was_never_set() {
        let written = serde_json::to_string(&Settings::default()).unwrap();
        assert_eq!(written, "{}");
    }
}
