// SPDX-License-Identifier: AGPL-3.0-only

//! Shared Unix helpers for runtime adapter STDIO mock-script integration tests.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, NexusConfig, RuntimeType};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::RuntimeAdapter;
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_runtimes::AgentRegistry;

/// Writes an executable shell script and guards against Linux `ETXTBSY` races
/// when concurrent test threads fork while the file descriptor is closing.
pub(crate) fn write_executable_script(
    path: &Path,
    body: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, body)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    for _ in 0..10 {
        match std::process::Command::new(path).arg("--version").output() {
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => return Err(Box::new(err)),
        }
    }
    Ok(())
}

/// Constructs a single real runtime adapter via the public [`AgentRegistry::from_config`] API.
pub(crate) fn build_adapter(
    name: &str,
    runtime_type: RuntimeType,
    script: &Path,
    args: Vec<String>,
    idle_timeout_secs: Option<u64>,
) -> Result<Arc<dyn RuntimeAdapter>, Box<dyn std::error::Error>> {
    let mut cfg = NexusConfig::default();
    if let Some(secs) = idle_timeout_secs {
        cfg.orchestrator.turn_idle_timeout_secs = secs;
        cfg.orchestrator.turn_max_timeout_secs = secs.saturating_mul(6).max(3);
    }
    cfg.agents = BTreeMap::from([(
        name.to_owned(),
        AgentConfig {
            enabled: true,
            runtime_type,
            command: script.to_string_lossy().into_owned(),
            args,
            discover_models: true,
        },
    )]);
    let tracer = WireTracer::new(false, 4096, SecretRedactor::new())?;
    let registry = AgentRegistry::from_config(&cfg, tracer, None)?;
    let id = RuntimeId::new(name)?;
    registry
        .adapter(&id)
        .ok_or_else(|| format!("missing adapter '{name}' in registry").into())
}
