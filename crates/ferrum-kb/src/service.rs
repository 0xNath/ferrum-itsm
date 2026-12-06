#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::Utc;
use ferrum_blobs::{SecretGuard, SecretGuardPolicy};
use ferrum_core::{AuthorizedContext, AuthzError, EntityPath, Permission};
use ferrum_db::{
    AuditRepo, EntityRepo, EntityScope, KbArticleRecord, KbRepo, KbRevisionRecord, KbSearchFilter,
    NewAuditEntry,
};
use serde_json::json;
use uuid::Uuid;

use crate::extract::compute_text_embedding;
use crate::model::{
    CreateKbArticleInput, DeflectionSuggestion, KbArticle, KbError, KbRevision, KbVisibility,
    UpdateKbArticleInput,
};

fn require_anywhere(ctx: &AuthorizedContext, permission: Permission) -> Result<(), KbError> {
    if ctx.can_anywhere(permission) {
        Ok(())
    } else {
        Err(KbError::Authz(AuthzError::Forbidden {
            permission,
            entity_path: "/root/".into(),
        }))
    }
}

#[derive(Clone)]
pub struct KbService<R> {
    repo: Arc<R>,
}

impl<R> KbService<R>
where
    R: KbRepo + EntityRepo + AuditRepo + Send + Sync + 'static,
{
    pub fn new(repo: Arc<R>) -> Self {
        Self { repo }
    }

    pub async fn create_article(
        &self,
        ctx: &AuthorizedContext,
        input: CreateKbArticleInput,
    ) -> Result<KbArticle, KbError> {
        require_anywhere(ctx, Permission::KbWrite)?;
        let entity = self
            .repo
            .get_entity(input.entity_id)
            .await?
            .ok_or_else(|| KbError::NotFound(format!("entity {}", input.entity_id)))?;
        ctx.require(Permission::KbWrite, &entity.path)?;
        if input.visibility == KbVisibility::Internal {
            ctx.require(Permission::KbReadInternal, &entity.path)?;
        }

        let title = input.title.trim().to_string();
        let body_md = input.body_md.trim().to_string();
        if title.is_empty() || body_md.is_empty() {
            return Err(KbError::InvalidInput(
                "title and body_md must not be empty".into(),
            ));
        }

        let slug = normalize_slug(&input.slug, &title);
        if slug.is_empty() {
            return Err(KbError::InvalidInput("slug must not be empty".into()));
        }

        // Prevent accidental credential / PII leaks in Public KB articles!
        if input.visibility == KbVisibility::Public {
            check_public_secrets(&title, &body_md)?;
        }

        let tags = normalize_tags(&input.tags);
        let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
        let embed_text = format!("{title} {} {body_md}", tags.join(" "));
        let embedding_json = serde_json::to_string(&compute_text_embedding(&embed_text))
            .unwrap_or_else(|_| "[]".into());

        let now = Utc::now();
        let article_id = Uuid::new_v4();
        let rec = KbArticleRecord {
            id: article_id,
            entity_id: entity.id,
            entity_path: entity.path.as_str().to_string(),
            slug,
            title,
            body_md,
            tags_json,
            visibility: input.visibility.as_str().to_string(),
            version: 1,
            embedding_json,
            author_id: ctx.user_id,
            created_at: now,
            updated_at: now,
        };
        self.repo.create_kb_article(&rec).await?;

        let rev = KbRevisionRecord {
            id: Uuid::new_v4(),
            article_id,
            version: 1,
            title: rec.title.clone(),
            body_md: rec.body_md.clone(),
            tags_json: rec.tags_json.clone(),
            visibility: rec.visibility.clone(),
            author_id: ctx.user_id,
            created_at: now,
        };
        self.repo.create_kb_revision(&rev).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: rec.entity_path.clone(),
                action: "kb.article_created".into(),
                target_type: "kb_article".into(),
                target_id: rec.id.to_string(),
                payload_json: json!({
                    "slug": rec.slug,
                    "visibility": rec.visibility,
                    "version": rec.version,
                })
                .to_string(),
                created_at: now,
            })
            .await?;

        record_to_article(rec)
    }

    pub async fn update_article(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
        input: UpdateKbArticleInput,
    ) -> Result<KbArticle, KbError> {
        require_anywhere(ctx, Permission::KbWrite)?;
        let mut rec = self
            .repo
            .get_kb_article(id)
            .await?
            .ok_or_else(|| KbError::NotFound(id.to_string()))?;
        let entity_path = EntityPath::parse(&rec.entity_path)
            .map_err(|e| KbError::InvalidInput(e.to_string()))?;
        ctx.require(Permission::KbWrite, &entity_path)?;
        if rec.visibility == "Internal" || input.visibility == Some(KbVisibility::Internal) {
            ctx.require(Permission::KbReadInternal, &entity_path)?;
        }

        if let Some(title) = input.title {
            let trimmed = title.trim().to_string();
            if trimmed.is_empty() {
                return Err(KbError::InvalidInput("title must not be empty".into()));
            }
            rec.title = trimmed;
        }
        if let Some(body) = input.body_md {
            let trimmed = body.trim().to_string();
            if trimmed.is_empty() {
                return Err(KbError::InvalidInput("body_md must not be empty".into()));
            }
            rec.body_md = trimmed;
        }
        if let Some(tags) = input.tags {
            let clean = normalize_tags(&tags);
            rec.tags_json = serde_json::to_string(&clean).unwrap_or_else(|_| "[]".into());
        }
        if let Some(vis) = input.visibility {
            rec.visibility = vis.as_str().to_string();
        }

        if rec.visibility == "Public" {
            check_public_secrets(&rec.title, &rec.body_md)?;
        }

        let tags: Vec<String> = serde_json::from_str(&rec.tags_json).unwrap_or_default();
        let embed_text = format!("{} {} {}", rec.title, tags.join(" "), rec.body_md);
        rec.embedding_json = serde_json::to_string(&compute_text_embedding(&embed_text))
            .unwrap_or_else(|_| "[]".into());
        rec.version += 1;
        rec.updated_at = Utc::now();

        self.repo.update_kb_article(&rec).await?;

        let rev = KbRevisionRecord {
            id: Uuid::new_v4(),
            article_id: rec.id,
            version: rec.version,
            title: rec.title.clone(),
            body_md: rec.body_md.clone(),
            tags_json: rec.tags_json.clone(),
            visibility: rec.visibility.clone(),
            author_id: ctx.user_id,
            created_at: rec.updated_at,
        };
        self.repo.create_kb_revision(&rev).await?;

        self.repo
            .append_audit(NewAuditEntry {
                actor_id: Some(ctx.user_id),
                entity_path: rec.entity_path.clone(),
                action: "kb.article_updated".into(),
                target_type: "kb_article".into(),
                target_id: rec.id.to_string(),
                payload_json: json!({
                    "slug": rec.slug,
                    "visibility": rec.visibility,
                    "version": rec.version,
                })
                .to_string(),
                created_at: rec.updated_at,
            })
            .await?;

        record_to_article(rec)
    }

    pub async fn get_article(
        &self,
        ctx: &AuthorizedContext,
        id: Uuid,
    ) -> Result<KbArticle, KbError> {
        require_anywhere(ctx, Permission::KbRead)?;
        let rec = self
            .repo
            .get_kb_article(id)
            .await?
            .ok_or_else(|| KbError::NotFound(id.to_string()))?;
        let entity_path = EntityPath::parse(&rec.entity_path)
            .map_err(|e| KbError::InvalidInput(e.to_string()))?;
        ctx.require(Permission::KbRead, &entity_path)?;
        if rec.visibility == "Internal" {
            ctx.require(Permission::KbReadInternal, &entity_path)?;
        }
        record_to_article(rec)
    }

    pub async fn list_articles(
        &self,
        ctx: &AuthorizedContext,
        q: Option<String>,
        limit: Option<i64>,
    ) -> Result<Vec<KbArticle>, KbError> {
        let filter = build_acl_search_filter(ctx, q, limit);
        let rows = self.repo.search_kb_articles(&filter).await?;
        rows.into_iter().map(record_to_article).collect()
    }

    pub async fn list_revisions(
        &self,
        ctx: &AuthorizedContext,
        article_id: Uuid,
    ) -> Result<Vec<KbRevision>, KbError> {
        // Enforce entity + visibility ACL on parent article first!
        let article = self.get_article(ctx, article_id).await?;
        let can_read_internal = ctx.can(Permission::KbReadInternal, &article.entity_path);
        let rows = self.repo.list_kb_revisions(article_id).await?;
        rows.into_iter()
            .filter(|r| r.visibility != "Internal" || can_read_internal)
            .map(record_to_revision)
            .collect()
    }

    /// Native FTS self-service deflection matcher, strictly pre-filtered by `AuthorizedContext`.
    pub async fn suggest_deflections(
        &self,
        ctx: &AuthorizedContext,
        draft_title_and_desc: &str,
        limit: usize,
    ) -> Result<Vec<DeflectionSuggestion>, KbError> {
        let trimmed = draft_title_and_desc.trim();
        if trimmed.len() < 2 {
            return Ok(Vec::new());
        }
        let filter = build_acl_search_filter(
            ctx,
            Some(trimmed.to_string()),
            Some(limit.clamp(1, 20) as i64),
        );
        let rows = self.repo.search_kb_articles(&filter).await?;
        let mut out = Vec::with_capacity(rows.len());
        for rec in rows {
            let art = record_to_article(rec)?;
            let snippet = build_snippet(&art.body_md, 160);
            out.push(DeflectionSuggestion {
                article_id: art.id,
                slug: art.slug,
                title: art.title,
                snippet,
                visibility: art.visibility,
                entity_path: art.entity_path.as_str().to_string(),
                tags: art.tags,
            });
        }
        Ok(out)
    }
}

pub fn build_acl_search_filter(
    ctx: &AuthorizedContext,
    q: Option<String>,
    limit: Option<i64>,
) -> KbSearchFilter {
    let mut public_scopes = Vec::new();
    let mut internal_scopes = Vec::new();
    for a in &ctx.assignments {
        if a.permissions.contains(&Permission::KbRead) {
            public_scopes.push(EntityScope {
                path: a.entity_path.as_str().to_string(),
                recursive: a.recursive,
            });
            if a.permissions.contains(&Permission::KbReadInternal) {
                internal_scopes.push(EntityScope {
                    path: a.entity_path.as_str().to_string(),
                    recursive: a.recursive,
                });
            }
        }
    }
    KbSearchFilter {
        q,
        public_scopes,
        internal_scopes,
        limit,
    }
}

fn check_public_secrets(title: &str, body_md: &str) -> Result<(), KbError> {
    let guard = SecretGuard::new(SecretGuardPolicy::Block);
    let combined = format!("{title}\n{body_md}");
    let outcome = guard.scan(&combined);
    if outcome.blocked {
        return Err(KbError::SecretBlocked(format!(
            "{} sensitive item(s) detected in Public KB article",
            outcome.findings.len()
        )));
    }
    Ok(())
}

fn normalize_slug(raw_slug: &str, fallback_title: &str) -> String {
    let src = if raw_slug.trim().is_empty() {
        fallback_title
    } else {
        raw_slug
    };
    let mut out = String::new();
    for ch in src.trim().to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(64).collect()
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags {
        let clean = t.trim().to_lowercase();
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}

fn build_snippet(body_md: &str, max_chars: usize) -> String {
    let collapsed: String = body_md.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

fn record_to_article(r: KbArticleRecord) -> Result<KbArticle, KbError> {
    let entity_path =
        EntityPath::parse(&r.entity_path).map_err(|e| KbError::InvalidInput(e.to_string()))?;
    let visibility = KbVisibility::parse(&r.visibility)
        .ok_or_else(|| KbError::InvalidInput(format!("invalid visibility '{}'", r.visibility)))?;
    let tags: Vec<String> = serde_json::from_str(&r.tags_json).unwrap_or_default();
    Ok(KbArticle {
        id: r.id,
        entity_id: r.entity_id,
        entity_path,
        slug: r.slug,
        title: r.title,
        body_md: r.body_md,
        tags,
        visibility,
        version: r.version,
        author_id: r.author_id,
        created_at: r.created_at,
        updated_at: r.updated_at,
    })
}

fn record_to_revision(r: KbRevisionRecord) -> Result<KbRevision, KbError> {
    let visibility = KbVisibility::parse(&r.visibility)
        .ok_or_else(|| KbError::InvalidInput(format!("invalid visibility '{}'", r.visibility)))?;
    let tags: Vec<String> = serde_json::from_str(&r.tags_json).unwrap_or_default();
    Ok(KbRevision {
        id: r.id,
        article_id: r.article_id,
        version: r.version,
        title: r.title,
        body_md: r.body_md,
        tags,
        visibility,
        author_id: r.author_id,
        created_at: r.created_at,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferrum_core::{Entity, RoleAssignment};
    use ferrum_db::{Database, UserRecord, UserRepo};

    use super::*;

    async fn setup() -> (
        Arc<Database>,
        KbService<Database>,
        Entity,
        Entity,
        AuthorizedContext,
        AuthorizedContext,
    ) {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let fr = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "fr".into(),
            name: "France".into(),
            path: EntityPath::parse("/root/corp/fr/").unwrap(),
            created_at: now,
        };
        let de = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "de".into(),
            name: "Germany".into(),
            path: EntityPath::parse("/root/corp/de/").unwrap(),
            created_at: now,
        };
        db.create_entity(&fr).await.unwrap();
        db.create_entity(&de).await.unwrap();

        let tech_u = UserRecord {
            id: Uuid::new_v4(),
            username: "tech".into(),
            display_name: "Tech".into(),
            email: "tech@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let req_u = UserRecord {
            id: Uuid::new_v4(),
            username: "req".into(),
            display_name: "Req".into(),
            email: "req@test.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&tech_u).await.unwrap();
        db.create_user(&req_u).await.unwrap();

        let tech_ctx = AuthorizedContext::new(
            tech_u.id,
            "tech",
            "Tech",
            vec![RoleAssignment {
                user_id: tech_u.id,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::KbRead,
                    Permission::KbWrite,
                    Permission::KbReadInternal,
                ]),
            }],
        );
        let req_ctx = AuthorizedContext::new(
            req_u.id,
            "req",
            "Req",
            vec![RoleAssignment {
                user_id: req_u.id,
                entity_id: fr.id,
                entity_path: fr.path.clone(),
                recursive: false,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::KbRead]),
            }],
        );
        let svc = KbService::new(db.clone());
        (db, svc, fr, de, tech_ctx, req_ctx)
    }

    #[tokio::test]
    async fn kb_acl_revisions_secret_guard_and_deflection() {
        let (_db, svc, fr, _de, tech_ctx, req_ctx) = setup().await;

        // Public article with a leaked IBAN MUST be blocked by SecretGuard!
        let leak_err = svc
            .create_article(
                &tech_ctx,
                CreateKbArticleInput {
                    entity_id: fr.id,
                    slug: "billing-iban".into(),
                    title: "Wire transfer IBAN".into(),
                    body_md: "Send funds to FR76 3000 6000 0112 3456 7890 189".into(),
                    tags: vec!["finance".into()],
                    visibility: KbVisibility::Public,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(leak_err, KbError::SecretBlocked(_)));

        // Create Public and Internal articles
        let pub_art = svc
            .create_article(
                &tech_ctx,
                CreateKbArticleInput {
                    entity_id: fr.id,
                    slug: "vpn-wireguard".into(),
                    title: "WireGuard VPN Troubleshooting".into(),
                    body_md: "Check UDP 51820 and restart the WireGuard client.".into(),
                    tags: vec!["vpn".into(), "wireguard".into()],
                    visibility: KbVisibility::Public,
                },
            )
            .await
            .unwrap();
        let int_art = svc
            .create_article(
                &tech_ctx,
                CreateKbArticleInput {
                    entity_id: fr.id,
                    slug: "bgp-wireguard-core".into(),
                    title: "Internal WireGuard Backbone BGP Runbook".into(),
                    body_md: "SSH to par-edge-02 and inspect BGP sessions.".into(),
                    tags: vec!["bgp".into(), "wireguard".into()],
                    visibility: KbVisibility::Internal,
                },
            )
            .await
            .unwrap();

        // Update Public article -> version 2 + 2 revisions
        let updated = svc
            .update_article(
                &tech_ctx,
                pub_art.id,
                UpdateKbArticleInput {
                    title: None,
                    body_md: Some(
                        "Check UDP 51820, flush DNS cache, and restart WireGuard.".into(),
                    ),
                    tags: None,
                    visibility: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(
            svc.list_revisions(&tech_ctx, pub_art.id)
                .await
                .unwrap()
                .len(),
            2
        );

        // Requester CANNOT read Internal article directly or via deflection FTS!
        assert!(matches!(
            svc.get_article(&req_ctx, int_art.id).await,
            Err(KbError::Authz(_))
        ));
        let req_deflections = svc
            .suggest_deflections(&req_ctx, "WireGuard VPN latency", 5)
            .await
            .unwrap();
        assert_eq!(req_deflections.len(), 1);
        assert_eq!(req_deflections[0].article_id, pub_art.id);

        // Technician sees BOTH in deflection
        let tech_deflections = svc
            .suggest_deflections(&tech_ctx, "WireGuard", 5)
            .await
            .unwrap();
        assert_eq!(tech_deflections.len(), 2);
    }

    #[tokio::test]
    async fn writer_without_read_internal_cannot_read_back_or_declassify_internal_article() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();

        let internal_writer = UserRecord {
            id: Uuid::new_v4(),
            username: "kb-internal-writer".into(),
            display_name: "Internal Writer".into(),
            email: "int@kb.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let public_writer = UserRecord {
            id: Uuid::new_v4(),
            username: "kb-public-writer".into(),
            display_name: "Public Writer".into(),
            email: "pub@kb.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&internal_writer).await.unwrap();
        db.create_user(&public_writer).await.unwrap();

        let int_ctx = AuthorizedContext::new(
            internal_writer.id,
            "kb-internal-writer",
            "Internal Writer",
            vec![RoleAssignment {
                user_id: internal_writer.id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::KbRead,
                    Permission::KbWrite,
                    Permission::KbReadInternal,
                ]),
            }],
        );
        let pub_writer_ctx = AuthorizedContext::new(
            public_writer.id,
            "kb-public-writer",
            "Public Writer",
            vec![RoleAssignment {
                user_id: public_writer.id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::KbRead, Permission::KbWrite]),
            }],
        );

        let svc = KbService::new(db);
        let internal_art = svc
            .create_article(
                &int_ctx,
                CreateKbArticleInput {
                    entity_id: root.id,
                    slug: "secret-runbook".into(),
                    title: "Secret BGP Runbook".into(),
                    body_md: "Internal-only core router steps.".into(),
                    tags: vec!["bgp".into()],
                    visibility: KbVisibility::Internal,
                },
            )
            .await
            .unwrap();

        // Public-only writer CANNOT create an Internal article
        assert!(matches!(
            svc.create_article(
                &pub_writer_ctx,
                CreateKbArticleInput {
                    entity_id: root.id,
                    slug: "attempt-internal".into(),
                    title: "Attempt Internal".into(),
                    body_md: "Body".into(),
                    tags: vec![],
                    visibility: KbVisibility::Internal,
                },
            )
            .await,
            Err(KbError::Authz(_))
        ));

        // Public-only writer CANNOT update an Internal article with an empty patch (read-back oracle)
        assert!(matches!(
            svc.update_article(
                &pub_writer_ctx,
                internal_art.id,
                UpdateKbArticleInput {
                    title: None,
                    body_md: None,
                    tags: None,
                    visibility: None,
                },
            )
            .await,
            Err(KbError::Authz(_))
        ));

        // Public-only writer CANNOT declassify an Internal article to Public
        assert!(matches!(
            svc.update_article(
                &pub_writer_ctx,
                internal_art.id,
                UpdateKbArticleInput {
                    title: None,
                    body_md: None,
                    tags: None,
                    visibility: Some(KbVisibility::Public),
                },
            )
            .await,
            Err(KbError::Authz(_))
        ));
    }

    #[tokio::test]
    async fn list_revisions_hides_former_internal_revisions_from_public_only_readers() {
        let db = Arc::new(Database::connect("sqlite::memory:", 1).await.unwrap());
        let now = Utc::now();
        let root = Entity {
            id: Uuid::new_v4(),
            parent_id: None,
            slug: "root".into(),
            name: "Root".into(),
            path: EntityPath::root(),
            created_at: now,
        };
        db.create_entity(&root).await.unwrap();

        let author = UserRecord {
            id: Uuid::new_v4(),
            username: "kb-author".into(),
            display_name: "KB Author".into(),
            email: "author@kb.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        let reader = UserRecord {
            id: Uuid::new_v4(),
            username: "kb-reader".into(),
            display_name: "KB Reader".into(),
            email: "reader@kb.local".into(),
            password_hash: "x".into(),
            active: true,
            created_at: now,
        };
        db.create_user(&author).await.unwrap();
        db.create_user(&reader).await.unwrap();

        let author_ctx = AuthorizedContext::new(
            author.id,
            "kb-author",
            "KB Author",
            vec![RoleAssignment {
                user_id: author.id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([
                    Permission::KbRead,
                    Permission::KbWrite,
                    Permission::KbReadInternal,
                ]),
            }],
        );
        let reader_ctx = AuthorizedContext::new(
            reader.id,
            "kb-reader",
            "KB Reader",
            vec![RoleAssignment {
                user_id: reader.id,
                entity_id: root.id,
                entity_path: root.path.clone(),
                recursive: true,
                role_id: Uuid::new_v4(),
                permissions: BTreeSet::from([Permission::KbRead]),
            }],
        );

        let svc = KbService::new(db);
        let art = svc
            .create_article(
                &author_ctx,
                CreateKbArticleInput {
                    entity_id: root.id,
                    slug: "sanitized-guide".into(),
                    title: "VPN Guide".into(),
                    body_md: "INTERNAL DRAFT DO NOT PUBLISH: internal-bastion.corp".into(),
                    tags: vec![],
                    visibility: KbVisibility::Internal,
                },
            )
            .await
            .unwrap();

        svc.update_article(
            &author_ctx,
            art.id,
            UpdateKbArticleInput {
                title: None,
                body_md: Some("Sanitized public VPN guide.".into()),
                tags: None,
                visibility: Some(KbVisibility::Public),
            },
        )
        .await
        .unwrap();

        let reader_revs = svc.list_revisions(&reader_ctx, art.id).await.unwrap();
        assert_eq!(reader_revs.len(), 1);
        assert_eq!(reader_revs[0].version, 2);
        assert_eq!(reader_revs[0].visibility, KbVisibility::Public);
        assert!(!reader_revs[0].body_md.contains("INTERNAL DRAFT"));

        let author_revs = svc.list_revisions(&author_ctx, art.id).await.unwrap();
        assert_eq!(author_revs.len(), 2);
    }
}
