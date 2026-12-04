#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Tickets,
    Webhooks,
    Cmdb,
    Workflows,
    KnowledgeBase,
    SovereignAi,
    Vault,
    Siem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleRegistry {
    enabled: BTreeSet<ModuleId>,
}

impl Default for ModuleRegistry {
    fn default() -> Self {
        Self {
            enabled: BTreeSet::from([ModuleId::Tickets, ModuleId::Webhooks]),
        }
    }
}

impl ModuleRegistry {
    pub fn from_enabled(ids: impl IntoIterator<Item = ModuleId>) -> Self {
        Self {
            enabled: ids.into_iter().collect(),
        }
    }

    pub fn is_enabled(&self, id: ModuleId) -> bool {
        self.enabled.contains(&id)
    }

    pub fn enabled_modules(&self) -> Vec<ModuleId> {
        self.enabled.iter().copied().collect()
    }
}
