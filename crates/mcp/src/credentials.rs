// SPDX-License-Identifier: AGPL-3.0-only

//! Isolated credential resolution for local MCP servers and local MCP brokers.
//!
//! Supports optional credentials from `token_env`, `token_file` (enforcing
//! owner-only permissions on Unix), OS `keyring` (for desktop GUI sessions),
//! and `token_command` (executed directly without shell interpolation).
//! Resolved secrets remain wrapped in [`SecretString`] and are never logged,
//! exposed in `Debug`, or forwarded into child runtime environments.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::McpServerConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::is_allowed_subprocess_env_key;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::traits::CredentialProvider;
use secrecy::{ExposeSecret, SecretString};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::Zeroizing;

const TOKEN_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Environment-variable credential resolver that never exposes secrets in `Debug`.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvCredentialProvider;

impl CredentialProvider for EnvCredentialProvider {
    fn resolve(&self, key: &str) -> Result<SecretString, CoreError> {
        let value = Zeroizing::new(std::env::var(key).map_err(|_| {
            CoreError::Credential(format!("environment variable '{key}' is not set"))
        })?);
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Credential(format!(
                "environment variable '{key}' is empty"
            )));
        }
        Ok(SecretString::from(trimmed.to_owned()))
    }

    fn is_available(&self, key: &str) -> bool {
        std::env::var(key)
            .map(|v| {
                let z = Zeroizing::new(v);
                !z.trim().is_empty()
            })
            .unwrap_or(false)
    }
}

/// Dependency-inversion boundary for OS desktop keyring lookups.
pub(crate) trait KeyringBackend: Send + Sync {
    /// Looks up a secret stored under `(service, account)`.
    fn get_password(&self, service: &str, account: &str)
    -> Result<Option<SecretString>, CoreError>;
}

/// Native OS keyring implementation backed by the `keyring` crate (no OpenSSL).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OsKeyringBackend;

impl KeyringBackend for OsKeyringBackend {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretString>, CoreError> {
        let entry = keyring::Entry::new(service, account).map_err(|err| {
            CoreError::Credential(format!(
                "failed to open OS keyring entry '{service}/{account}': {err}"
            ))
        })?;
        match entry.get_password() {
            Ok(raw) => {
                let secret = Zeroizing::new(raw);
                let trimmed = secret.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(SecretString::from(trimmed.to_owned())))
                }
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CoreError::Credential(format!(
                "OS keyring lookup failed for '{service}/{account}': {err}"
            ))),
        }
    }
}

/// Resolved credential paired with a safe, non-secret origin label.
#[derive(Clone)]
pub(crate) struct ResolvedCredential {
    /// Safe human-readable source identifier (never contains the secret value).
    pub source: String,
    /// Resolved secret value wrapped for automatic zeroization.
    pub secret: SecretString,
}

impl fmt::Debug for ResolvedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedCredential")
            .field("source", &self.source)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Resolves optional upstream MCP credentials strictly inside `kat0-nexus` and
/// registers every discovered secret in [`SharedRedactor`].
#[derive(Clone)]
pub struct BrokerCredentialResolver {
    env_provider: EnvCredentialProvider,
    keyring: Arc<dyn KeyringBackend>,
}

impl Default for BrokerCredentialResolver {
    fn default() -> Self {
        Self::new(Arc::new(OsKeyringBackend))
    }
}

impl fmt::Debug for BrokerCredentialResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerCredentialResolver")
            .field("env_provider", &self.env_provider)
            .field("keyring", &"<KeyringBackend>")
            .finish()
    }
}

impl BrokerCredentialResolver {
    /// Creates a credential resolver backed by `keyring`.
    #[must_use]
    pub(crate) fn new(keyring: Arc<dyn KeyringBackend>) -> Self {
        Self {
            env_provider: EnvCredentialProvider,
            keyring,
        }
    }

    /// Resolves an optional credential for `server` using precedence:
    /// `token_env` -> `token_file` -> `keyring` -> `token_command`.
    ///
    /// Returns `Ok(None)` when the server configures no credential sources.
    /// Every resolved secret is immediately registered in `redactor`.
    pub(crate) async fn resolve_optional(
        &self,
        server_name: &str,
        server: &McpServerConfig,
        redactor: &SharedRedactor,
    ) -> Result<Option<ResolvedCredential>, CoreError> {
        if !server.has_credential_source() {
            return Ok(None);
        }

        let mut errors = Vec::new();

        if let Some(env_key) = &server.token_env {
            match self.env_provider.resolve(env_key) {
                Ok(secret) => {
                    redactor.register(secret.clone());
                    return Ok(Some(ResolvedCredential {
                        source: format!("env:{env_key}"),
                        secret,
                    }));
                }
                Err(err) => errors.push(err.to_string()),
            }
        }

        if let Some(file_path) = &server.token_file {
            match read_restricted_token_file(Path::new(file_path)) {
                Ok(secret) => {
                    redactor.register(secret.clone());
                    return Ok(Some(ResolvedCredential {
                        source: format!("token_file:{file_path}"),
                        secret,
                    }));
                }
                Err(err) => errors.push(err.to_string()),
            }
        }

        if let (Some(service), Some(account)) = (&server.keyring_service, &server.keyring_account) {
            let keyring = Arc::clone(&self.keyring);
            let service_owned = service.clone();
            let account_owned = account.clone();
            let lookup = tokio::task::spawn_blocking(move || {
                keyring.get_password(&service_owned, &account_owned)
            })
            .await
            .map_err(|err| CoreError::Credential(format!("keyring task failed: {err}")))?;

            match lookup {
                Ok(Some(secret)) => {
                    redactor.register(secret.clone());
                    return Ok(Some(ResolvedCredential {
                        source: format!("keyring:{service}/{account}"),
                        secret,
                    }));
                }
                Ok(None) => errors.push(format!("keyring entry '{service}/{account}' is empty")),
                Err(err) => errors.push(err.to_string()),
            }
        }

        if let Some(cmd) = &server.token_command {
            match run_token_command(cmd).await {
                Ok(secret) => {
                    redactor.register(secret.clone());
                    let program = cmd.first().map(String::as_str).unwrap_or("unknown");
                    return Ok(Some(ResolvedCredential {
                        source: format!("token_command:{program}"),
                        secret,
                    }));
                }
                Err(err) => errors.push(err.to_string()),
            }
        }

        Err(CoreError::Credential(format!(
            "failed to resolve configured credential for MCP server '{server_name}': {}",
            errors.join("; ")
        )))
    }

    /// Describes configured credential sources and their readiness for `doctor`
    /// output without revealing any secret values.
    #[must_use]
    pub fn describe_sources(&self, server: &McpServerConfig) -> String {
        let mut sources = Vec::new();
        if let Some(env_key) = &server.token_env {
            let status = if self.env_provider.is_available(env_key) {
                "present"
            } else {
                "missing"
            };
            sources.push(format!("env:{env_key}={status}"));
        }
        if let Some(file_path) = &server.token_file {
            let path = Path::new(file_path);
            let status = if !path.exists() {
                "missing"
            } else if verify_restricted_file_permissions(path).is_ok() {
                "present(owner-only)"
            } else {
                "present(insecure-perms)"
            };
            sources.push(format!("token_file={status}"));
        }
        if let (Some(service), Some(account)) = (&server.keyring_service, &server.keyring_account) {
            sources.push(format!("keyring:{service}/{account}=configured"));
        }
        if let Some(cmd) = &server.token_command
            && let Some(program) = cmd.first()
        {
            sources.push(format!("token_command:{program}=configured"));
        }
        if sources.is_empty() {
            "none(unauthenticated-local)".to_owned()
        } else {
            sources.join(", ")
        }
    }
}

fn verify_token_file_metadata(path: &Path, metadata: &std::fs::Metadata) -> Result<(), CoreError> {
    if !metadata.is_file() {
        return Err(CoreError::Credential(format!(
            "token_file '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CoreError::Credential(format!(
                "token_file '{}' has overly broad permissions ({mode:04o}); expected owner-only (0600 or 0400)",
                path.display()
            )));
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if metadata.uid() != expected_uid {
            return Err(CoreError::Credential(format!(
                "token_file '{}' is owned by uid {}, expected current effective uid {expected_uid}",
                path.display(),
                metadata.uid()
            )));
        }
    }
    Ok(())
}

fn verify_restricted_file_permissions(path: &Path) -> Result<(), CoreError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|err| {
        CoreError::Credential(format!(
            "failed to inspect token_file '{}': {err}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(CoreError::Credential(format!(
            "token_file '{}' must not be a symlink",
            path.display()
        )));
    }
    verify_token_file_metadata(path, &metadata)
}

fn read_restricted_token_file(path: &Path) -> Result<SecretString, CoreError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        opts.custom_flags(flags);
    }
    let file = opts.open(path).map_err(|err| {
        CoreError::Credential(format!(
            "failed to open token_file '{}': {err}",
            path.display()
        ))
    })?;
    let metadata = file.metadata().map_err(|err| {
        CoreError::Credential(format!(
            "failed to inspect open token_file '{}': {err}",
            path.display()
        ))
    })?;
    verify_token_file_metadata(path, &metadata)?;

    let mut buf = Zeroizing::new(Vec::new());
    file.take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| {
            CoreError::Credential(format!(
                "failed to read token_file '{}': {err}",
                path.display()
            ))
        })?;
    if buf.len() > MAX_TOKEN_BYTES {
        return Err(CoreError::Credential(format!(
            "token_file '{}' exceeds maximum allowed size ({MAX_TOKEN_BYTES} bytes)",
            path.display()
        )));
    }
    let raw = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
        CoreError::Credential(format!(
            "token_file '{}' contains non-UTF-8 bytes",
            path.display()
        ))
    })?);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Credential(format!(
            "token_file '{}' is empty",
            path.display()
        )));
    }
    Ok(SecretString::from(trimmed.to_owned()))
}

fn is_allowed_token_command_env_key(key: &str) -> bool {
    if key.starts_with("KAT0_NEXUS_MCP_SESSION_TOKEN") {
        return false;
    }
    is_allowed_subprocess_env_key(key)
        || matches!(
            key,
            "GNUPGHOME"
                | "GPG_TTY"
                | "PASSWORD_STORE_DIR"
                | "DBUS_SESSION_BUS_ADDRESS"
                | "DISPLAY"
                | "WAYLAND_DISPLAY"
        )
}

async fn run_token_command(argv: &[String]) -> Result<SecretString, CoreError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(CoreError::Credential(
            "token_command must specify an executable".to_owned(),
        ));
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(std::env::vars().filter(|(k, _)| is_allowed_token_command_env_key(k)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|err| {
        CoreError::Credential(format!("failed to spawn token_command '{program}': {err}"))
    })?;

    let mut stdout = child.stdout.take().ok_or_else(|| {
        CoreError::Credential(format!("token_command '{program}' missing stdout pipe"))
    })?;

    let read_future = async {
        let mut buf = Zeroizing::new(Vec::new());
        let mut limited = (&mut stdout).take((MAX_TOKEN_BYTES + 1) as u64);
        limited.read_to_end(&mut buf).await.map_err(|err| {
            CoreError::Credential(format!(
                "failed reading stdout from token_command '{program}': {err}"
            ))
        })?;
        let status = child.wait().await.map_err(|err| {
            CoreError::Credential(format!(
                "failed waiting for token_command '{program}': {err}"
            ))
        })?;
        Ok::<(Zeroizing<Vec<u8>>, std::process::ExitStatus), CoreError>((buf, status))
    };

    let (mut buf, status) = tokio::time::timeout(TOKEN_COMMAND_TIMEOUT, read_future)
        .await
        .map_err(|_| {
            CoreError::Credential(format!(
                "token_command '{program}' timed out after {}s",
                TOKEN_COMMAND_TIMEOUT.as_secs()
            ))
        })??;

    if !status.success() {
        return Err(CoreError::Credential(format!(
            "token_command '{program}' exited with status {status}"
        )));
    }
    if buf.len() > MAX_TOKEN_BYTES {
        return Err(CoreError::Credential(format!(
            "token_command '{program}' output exceeds {MAX_TOKEN_BYTES} bytes"
        )));
    }

    let raw = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
        CoreError::Credential(format!(
            "token_command '{program}' emitted non-UTF-8 output"
        ))
    })?);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Credential(format!(
            "token_command '{program}' returned an empty token"
        )));
    }
    let secret = SecretString::from(trimmed.to_owned());
    // Ensure non-empty after wrapping.
    if secret.expose_secret().is_empty() {
        return Err(CoreError::Credential(format!(
            "token_command '{program}' returned an empty token"
        )));
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kat0_nexus_core::config::McpServerRole;
    use tempfile::TempDir;

    use super::*;

    struct MockKeyring {
        values: BTreeMap<(String, String), String>,
    }

    impl KeyringBackend for MockKeyring {
        fn get_password(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretString>, CoreError> {
            Ok(self
                .values
                .get(&(service.to_owned(), account.to_owned()))
                .map(|v| SecretString::from(v.clone())))
        }
    }

    fn base_http_server() -> McpServerConfig {
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Broker,
            transport: "streamable-http".to_owned(),
            url: Some("http://127.0.0.1:3000/mcp".to_owned()),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            token_env: None,
            token_file: None,
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        }
    }

    #[tokio::test]
    async fn unauthenticated_local_server_resolves_to_none()
    -> Result<(), Box<dyn std::error::Error>> {
        let resolver = BrokerCredentialResolver::new(Arc::new(MockKeyring {
            values: BTreeMap::new(),
        }));
        let redactor = SharedRedactor::default();
        let resolved = resolver
            .resolve_optional("local_tool", &base_http_server(), &redactor)
            .await?;
        assert!(resolved.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn resolves_restricted_token_file_and_rejects_world_readable()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let token_path = dir.path().join("mcp.token");
        std::fs::write(&token_path, "super-secret-local-token\n")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644))?;
        }

        let mut cfg = base_http_server();
        cfg.token_file = Some(token_path.to_string_lossy().into_owned());

        let resolver = BrokerCredentialResolver::new(Arc::new(MockKeyring {
            values: BTreeMap::new(),
        }));
        let redactor = SharedRedactor::default();

        #[cfg(unix)]
        assert!(
            resolver
                .resolve_optional("mcphub", &cfg, &redactor)
                .await
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
        }

        let resolved = resolver
            .resolve_optional("mcphub", &cfg, &redactor)
            .await?
            .ok_or("expected resolved credential")?;
        assert_eq!(resolved.secret.expose_secret(), "super-secret-local-token");
        assert!(!format!("{resolved:?}").contains("super-secret-local-token"));
        assert_eq!(
            redactor.redact("header Bearer super-secret-local-token"),
            "header Bearer [REDACTED]"
        );
        Ok(())
    }

    #[tokio::test]
    async fn resolves_from_keyring_and_token_command_without_shell()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut values = BTreeMap::new();
        values.insert(
            ("kat0-nexus".to_owned(), "local-hub".to_owned()),
            "keyring-secret-value".to_owned(),
        );
        let resolver = BrokerCredentialResolver::new(Arc::new(MockKeyring { values }));

        let mut cfg = base_http_server();
        cfg.keyring_service = Some("kat0-nexus".to_owned());
        cfg.keyring_account = Some("local-hub".to_owned());

        let redactor = SharedRedactor::default();
        let resolved = resolver
            .resolve_optional("local-hub", &cfg, &redactor)
            .await?
            .ok_or("expected keyring secret")?;
        assert_eq!(resolved.secret.expose_secret(), "keyring-secret-value");
        assert_eq!(
            redactor.redact("token=keyring-secret-value"),
            "token=[REDACTED]"
        );

        let mut cmd_cfg = base_http_server();
        cmd_cfg.token_command = Some(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'cmd-secret-token-42\\n'".to_owned(),
        ]);
        let cmd_resolved = resolver
            .resolve_optional("local-hub", &cmd_cfg, &redactor)
            .await?
            .ok_or("expected command secret")?;
        assert_eq!(cmd_resolved.secret.expose_secret(), "cmd-secret-token-42");
        assert_eq!(
            redactor.redact("leak cmd-secret-token-42"),
            "leak [REDACTED]"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stage1_token_command_strips_unallowlisted_parent_env()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(is_allowed_token_command_env_key("PATH"));
        assert!(is_allowed_token_command_env_key("GNUPGHOME"));
        assert!(!is_allowed_token_command_env_key("MCPHUB_TOKEN"));
        assert!(!is_allowed_token_command_env_key("CARGO_PKG_NAME"));
        assert!(!is_allowed_token_command_env_key(
            "KAT0_NEXUS_MCP_SESSION_TOKEN"
        ));

        let argv = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "if [ -n \"${CARGO_PKG_NAME:-}\" ]; then exit 99; fi; printf 'clean-token\\n'"
                .to_owned(),
        ];
        let secret = run_token_command(&argv).await?;
        assert_eq!(secret.expose_secret(), "clean-token");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stage2_token_file_rejects_symlinks_via_o_nofollow()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = TempDir::new()?;
        let real_file = dir.path().join("real.token");
        std::fs::write(&real_file, "real-secret-value\n")?;
        std::fs::set_permissions(&real_file, std::fs::Permissions::from_mode(0o600))?;

        let link_file = dir.path().join("link.token");
        symlink(&real_file, &link_file)?;

        let mut cfg = base_http_server();
        cfg.token_file = Some(link_file.to_string_lossy().into_owned());

        let resolver = BrokerCredentialResolver::new(Arc::new(MockKeyring {
            values: BTreeMap::new(),
        }));
        let redactor = SharedRedactor::default();
        assert!(
            resolver
                .resolve_optional("mcphub", &cfg, &redactor)
                .await
                .is_err(),
            "symlink token_file must be rejected by O_NOFOLLOW"
        );
        Ok(())
    }
}
