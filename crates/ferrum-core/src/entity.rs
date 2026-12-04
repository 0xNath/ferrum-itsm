#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EntityError {
    #[error("invalid entity slug '{0}': must be 1..=64 ASCII lowercase letters, digits, or '-'")]
    InvalidSlug(String),
    #[error("invalid entity path '{0}': must start and end with '/' and contain valid slugs")]
    InvalidPath(String),
}

/// Validates a single path segment (slug) for an entity.
pub fn validate_slug(slug: &str) -> Result<(), EntityError> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(EntityError::InvalidSlug(slug.to_string()));
    }
    if slug.starts_with('-') || slug.ends_with('-') {
        return Err(EntityError::InvalidSlug(slug.to_string()));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(EntityError::InvalidSlug(slug.to_string()));
    }
    Ok(())
}

/// A validated materialized path for an entity, e.g. `/root/` or `/root/corp/fr/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EntityPath(String);

impl EntityPath {
    pub fn root() -> Self {
        Self("/root/".to_string())
    }

    pub fn parse(raw: &str) -> Result<Self, EntityError> {
        if !raw.starts_with('/') || !raw.ends_with('/') || raw.len() < 3 {
            return Err(EntityError::InvalidPath(raw.to_string()));
        }
        let inner = &raw[1..raw.len() - 1];
        for segment in inner.split('/') {
            validate_slug(segment).map_err(|_| EntityError::InvalidPath(raw.to_string()))?;
        }
        Ok(Self(raw.to_string()))
    }

    pub fn child_path(&self, slug: &str) -> Result<Self, EntityError> {
        validate_slug(slug)?;
        Ok(Self(format!("{}{slug}/", self.0)))
    }

    /// Returns `true` if `self` is an ancestor of (or equal to) `other`.
    /// Because paths are canonicalized with trailing `/`, prefix matching
    /// is exact and cannot confuse `/root/fr/` with `/root/france/`.
    pub fn is_ancestor_of(&self, other: &EntityPath) -> bool {
        other.0.starts_with(&self.0)
    }

    /// Returns `true` if `self` is strictly an ancestor of `other` (not equal).
    pub fn is_strict_ancestor_of(&self, other: &EntityPath) -> bool {
        other.0.len() > self.0.len() && other.0.starts_with(&self.0)
    }

    pub fn depth(&self) -> usize {
        self.0.matches('/').count().saturating_sub(1)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EntityPath {
    type Error = EntityError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<EntityPath> for String {
    fn from(value: EntityPath) -> Self {
        value.0
    }
}

impl std::fmt::Display for EntityPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entity {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub slug: String,
    pub name: String,
    pub path: EntityPath,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialized_path_hierarchy_prevents_prefix_confusion() {
        let root = EntityPath::root();
        let fr = root.child_path("fr").expect("valid slug");
        let france = root.child_path("france").expect("valid slug");
        let paris = fr.child_path("paris").expect("valid slug");

        assert!(root.is_ancestor_of(&fr));
        assert!(root.is_ancestor_of(&paris));
        assert!(fr.is_ancestor_of(&fr));
        assert!(fr.is_ancestor_of(&paris));
        assert!(!fr.is_ancestor_of(&france));
        assert!(!paris.is_ancestor_of(&fr));
        assert_eq!(root.depth(), 1);
        assert_eq!(fr.depth(), 2);
        assert_eq!(paris.depth(), 3);
    }

    #[test]
    fn invalid_slugs_and_paths_are_rejected() {
        assert!(validate_slug("").is_err());
        assert!(validate_slug("UPPER").is_err());
        assert!(validate_slug("-bad").is_err());
        assert!(validate_slug("bad-").is_err());
        assert!(validate_slug("a/b").is_err());
        assert!(EntityPath::parse("/").is_err());
        assert!(EntityPath::parse("root/").is_err());
        assert!(EntityPath::parse("/root").is_err());
        assert!(EntityPath::parse("/root//sub/").is_err());
    }
}
