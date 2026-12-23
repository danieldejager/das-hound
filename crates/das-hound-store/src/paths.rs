use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Environment override for the data directory, used by tests and local runs.
pub const HOME_ENV: &str = "DAS_HOUND_HOME";

/// Directory that holds the SQLite database.
///
/// Defaults:
/// - macOS: `~/Library/Application Support/das-hound`
/// - Linux: `$XDG_DATA_HOME/das-hound` or `~/.local/share/das-hound`
/// - Windows: `%LOCALAPPDATA%\das-hound`
pub fn default_data_dir() -> PathBuf {
    if let Ok(home) = env::var(HOME_ENV) {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }

    #[cfg(target_os = "macos")]
    {
        home_dir()
            .join("Library")
            .join("Application Support")
            .join("das-hound")
    }

    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join("AppData").join("Local"))
            .join("das-hound")
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local").join("share"))
            .join("das-hound")
    }
}

/// Default SQLite path: `<data dir>/das-hound.db`.
pub fn default_database_path() -> PathBuf {
    default_data_dir().join("das-hound.db")
}

/// Default config path. The file never stores the AusCert API key.
///
/// Defaults:
/// - macOS: `~/Library/Application Support/das-hound/config.toml`
/// - Linux: `$XDG_CONFIG_HOME/das-hound/config.toml` or `~/.config/das-hound/config.toml`
/// - Windows: `%LOCALAPPDATA%\das-hound\config.toml`
pub fn default_config_path() -> PathBuf {
    if let Ok(home) = env::var(HOME_ENV) {
        if !home.is_empty() {
            return PathBuf::from(home).join("config.toml");
        }
    }

    #[cfg(target_os = "macos")]
    {
        default_data_dir().join("config.toml")
    }

    #[cfg(target_os = "windows")]
    {
        default_data_dir().join("config.toml")
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".config"))
            .join("das-hound")
            .join("config.toml")
    }
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Create a directory readable and writable only by the current user.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    restrict_private_dir(path)
}

/// Restrict an existing directory to the current user.
pub fn restrict_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Restrict a file to the current user.
pub fn restrict_private_file(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_override_sets_database_path() {
        let _guard = EnvGuard::set(HOME_ENV, "/tmp/das-hound-test-home");
        assert_eq!(
            default_database_path(),
            PathBuf::from("/tmp/das-hound-test-home/das-hound.db")
        );
    }

    struct EnvGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = env::var(key).ok();
            env::set_var(key, value);
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.key, value),
                None => env::remove_var(self.key),
            }
        }
    }
}
