//! Layer-1 capability provider trait, canonical capability IDs (`SPEC.md` §8.2),
//! and thread-safe [`FyreCapabilityRegistry`] shared cleanly across Layer-2 runtimes
//! and Layer-3 privacy-isolated opt-in modules (`fyre-location`, `fyre-motion`, `fyre-notifications`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::mock_host::CapabilityHookFn;

/// Canonical dot-separated Fyre capability identifiers (`SPEC.md` §8.2).
pub mod capability_ids {
    pub const CLIPBOARD: &str = "fyre.clipboard";
    pub const FILE_PICKER: &str = "fyre.filePicker";
    pub const SHARE: &str = "fyre.share";
    pub const HAPTICS: &str = "fyre.haptics";
    pub const GEOLOCATION: &str = "fyre.geolocation";
    pub const MOTION: &str = "fyre.motion";
    pub const NOTIFICATIONS: &str = "fyre.notifications";

    /// All 7 canonical Fyre capability IDs (Tier A + Tier B).
    pub const ALL_CANONICAL: [&str; 7] = [
        CLIPBOARD,
        FILE_PICKER,
        SHARE,
        HAPTICS,
        GEOLOCATION,
        MOTION,
        NOTIFICATIONS,
    ];

    /// Returns `true` iff `id` exactly matches one of the 7 canonical dot-separated IDs.
    #[must_use]
    pub fn is_canonical(id: &str) -> bool {
        ALL_CANONICAL.contains(&id)
    }
}

/// Trait implemented by native capability providers registered on a Fyre engine (`SPEC.md` §8).
///
/// Layer-3 opt-in privacy modules (`fyre-location`, `fyre-motion`, `fyre-notifications`) depend
/// strictly on `fyre-bridge` and implement this trait without pulling in Layer-2 UI crates.
pub trait FyreCapabilityProvider: Send + Sync {
    /// Canonical dot-separated capability ID (e.g., `"fyre.clipboard"`, `"fyre.geolocation"`).
    fn capability_id(&self) -> &str;

    /// Supported method names for DevTools / MCP introspection.
    fn supported_methods(&self) -> &[&str] {
        &[]
    }

    /// Handles a JSON-RPC capability invocation `(method, payload_json)` and returns UTF-8 JSON.
    fn invoke(&self, method: &str, payload_json: &str) -> Result<String, String>;
}

/// Thread-safe registry of active [`FyreCapabilityProvider`] implementations.
#[derive(Default, Clone)]
pub struct FyreCapabilityRegistry {
    providers: Arc<RwLock<BTreeMap<String, Arc<dyn FyreCapabilityProvider>>>>,
}

impl fmt::Debug for FyreCapabilityRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FyreCapabilityRegistry")
            .field("ids", &self.capability_ids())
            .finish()
    }
}

impl FyreCapabilityRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provider under its [`FyreCapabilityProvider::capability_id`].
    pub fn register(&self, provider: Arc<dyn FyreCapabilityProvider>) -> String {
        let id = provider.capability_id().to_owned();
        if let Ok(mut guard) = self.providers.write() {
            guard.insert(id.clone(), provider);
        }
        id
    }

    /// Unregisters a provider by capability ID.
    pub fn unregister(&self, capability_id: &str) -> bool {
        self.providers
            .write()
            .map(|mut g| g.remove(capability_id).is_some())
            .unwrap_or(false)
    }

    /// Looks up a registered provider by capability ID.
    #[must_use]
    pub fn get(&self, capability_id: &str) -> Option<Arc<dyn FyreCapabilityProvider>> {
        self.providers
            .read()
            .ok()
            .and_then(|g| g.get(capability_id).cloned())
    }

    /// Returns all registered capability IDs in deterministic sorted order.
    #[must_use]
    pub fn capability_ids(&self) -> Vec<String> {
        self.providers
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Invokes a registered capability provider synchronously.
    pub fn invoke(
        &self,
        capability_id: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<String, String> {
        let provider = self
            .get(capability_id)
            .ok_or_else(|| format!("Capability '{capability_id}' is not registered"))?;
        provider.invoke(method, payload_json)
    }

    /// Builds a [`CapabilityHookFn`] delegating host C-ABI invocations into this registry.
    #[must_use]
    pub fn as_hook(&self) -> CapabilityHookFn {
        let reg = self.clone();
        Arc::new(move |cap_id, method, payload_json| reg.invoke(cap_id, method, payload_json))
    }
}
