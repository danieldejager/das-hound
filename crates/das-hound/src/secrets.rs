use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::error::{AppError, Result};

pub const KEYRING_SERVICE: &str = "das-hound";
pub const KEYRING_ACCOUNT: &str = "auscert-api-key";

pub trait SecretStore: Send + Sync {
    fn get_api_key(&self) -> Result<Option<Zeroizing<String>>>;
    fn set_api_key(&self, key: &str) -> Result<()>;
}

pub struct KeyringSecretStore;

impl SecretStore for KeyringSecretStore {
    fn get_api_key(&self) -> Result<Option<Zeroizing<String>>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(|err| {
            AppError::Secret(format!("could not open the OS secret store: {err}"))
        })?;
        match entry.get_password() {
            Ok(password) => {
                let trimmed = password.trim().to_string();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(Zeroizing::new(trimmed)))
                }
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(keyring::Error::NoStorageAccess(err))
                if err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("no result found") =>
            {
                Ok(None)
            }
            Err(err) => Err(AppError::Secret(format!(
                "could not read the AusCert API key from the OS secret store: {err}"
            ))),
        }
    }

    fn set_api_key(&self, key: &str) -> Result<()> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(AppError::Secret("API key is empty".into()));
        }
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(|err| {
            AppError::Secret(format!("could not open the OS secret store: {err}"))
        })?;
        entry.set_password(trimmed).map_err(|err| {
            AppError::Secret(format!(
                "could not save the AusCert API key in the OS secret store: {err}"
            ))
        })?;
        Ok(())
    }
}

#[derive(Default)]
pub struct MemorySecretStore {
    key: Mutex<Option<String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_key(key: impl Into<String>) -> Self {
        Self {
            key: Mutex::new(Some(key.into())),
        }
    }
}

impl SecretStore for MemorySecretStore {
    fn get_api_key(&self) -> Result<Option<Zeroizing<String>>> {
        let guard = self
            .key
            .lock()
            .map_err(|_| AppError::Secret("memory secret store lock poisoned".into()))?;
        Ok(guard.as_ref().map(|value| Zeroizing::new(value.clone())))
    }

    fn set_api_key(&self, key: &str) -> Result<()> {
        let mut guard = self
            .key
            .lock()
            .map_err(|_| AppError::Secret("memory secret store lock poisoned".into()))?;
        *guard = Some(key.to_string());
        Ok(())
    }
}

pub fn read_api_key_from_tty_or_stdin() -> Result<Zeroizing<String>> {
    let key = if atty_stdin() {
        rpassword::prompt_password("AusCert API key: ")
            .map_err(|err| AppError::Secret(format!("could not read API key: {err}")))?
    } else {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|err| AppError::Secret(format!("could not read API key from stdin: {err}")))?;
        line
    };
    let trimmed = key.trim().to_string();
    if trimmed.is_empty() {
        return Err(AppError::Secret("API key is empty".into()));
    }
    Ok(Zeroizing::new(trimmed))
}

fn atty_stdin() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}
