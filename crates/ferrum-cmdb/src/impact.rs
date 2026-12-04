#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{CiItem, CiRelation, Criticality, RelationKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactedService {
    pub ci_id: Uuid,
    pub name: String,
    pub criticality: Criticality,
    pub depth: usize,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub root_ci_ids: Vec<Uuid>,
    pub impacted_ci_ids: Vec<Uuid>,
    pub impacted_business_services: Vec<ImpactedService>,
    pub highest_criticality: Criticality,
    pub dependency_paths: Vec<Vec<String>>,
    /// Deterministic impact score in `0..=100`.
    pub impact_score: u8,
}

/// Cycle-safe in-memory dependency and business-service impact graph.
pub struct ImpactGraph {
    nodes: HashMap<Uuid, CiItem>,
    /// Directed impact propagation adjacency list: if key fails, values are impacted.
    downstream: HashMap<Uuid, Vec<Uuid>>,
}

impl ImpactGraph {
    pub fn build(items: &[CiItem], relations: &[CiRelation]) -> Self {
        let mut nodes = HashMap::with_capacity(items.len());
        for item in items {
            nodes.insert(item.id, item.clone());
        }

        let mut adj: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
        for rel in relations {
            if !nodes.contains_key(&rel.source_ci_id) || !nodes.contains_key(&rel.target_ci_id) {
                continue;
            }
            match rel.relation_kind {
                // `source` runs on / depends on `target` => failure of `target` impacts `source`.
                RelationKind::RunsOn | RelationKind::DependsOn => {
                    adj.entry(rel.target_ci_id)
                        .or_default()
                        .insert(rel.source_ci_id);
                }
                // `source` directly impacts `target`.
                RelationKind::Impacts => {
                    adj.entry(rel.source_ci_id)
                        .or_default()
                        .insert(rel.target_ci_id);
                }
                // Network/logical link propagates connectivity impact in both directions.
                RelationKind::ConnectsTo => {
                    adj.entry(rel.source_ci_id)
                        .or_default()
                        .insert(rel.target_ci_id);
                    adj.entry(rel.target_ci_id)
                        .or_default()
                        .insert(rel.source_ci_id);
                }
                // Ownership metadata does not propagate operational outages.
                RelationKind::OwnedBy => {}
            }
        }

        let downstream = adj
            .into_iter()
            .map(|(k, set)| (k, set.into_iter().collect()))
            .collect();

        Self { nodes, downstream }
    }

    /// Runs a cycle-safe BFS from `root_ci_ids` up to `max_depth` hops and computes
    /// impacted business services, exact dependency paths, highest criticality, and
    /// a deterministic 0–100 `impact_score`.
    pub fn compute_blast_radius(
        &self,
        root_ci_ids: &[Uuid],
        max_depth: usize,
    ) -> BlastRadiusReport {
        let mut roots: Vec<Uuid> = root_ci_ids
            .iter()
            .copied()
            .filter(|id| self.nodes.contains_key(id))
            .collect();
        roots.sort();
        roots.dedup();

        if roots.is_empty() {
            return BlastRadiusReport {
                root_ci_ids: Vec::new(),
                impacted_ci_ids: Vec::new(),
                impacted_business_services: Vec::new(),
                highest_criticality: Criticality::Low,
                dependency_paths: Vec::new(),
                impact_score: 0,
            };
        }

        let root_set: BTreeSet<Uuid> = roots.iter().copied().collect();
        let mut visited: BTreeMap<Uuid, (usize, Vec<String>)> = BTreeMap::new();
        let mut queue: VecDeque<(Uuid, usize, Vec<String>)> = VecDeque::new();

        for &root_id in &roots {
            let name = self.nodes[&root_id].name.clone();
            let path = vec![name];
            visited.insert(root_id, (0, path.clone()));
            queue.push_back((root_id, 0, path));
        }

        while let Some((current, depth, path)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let Some(neighbors) = self.downstream.get(&current) else {
                continue;
            };
            for &next_id in neighbors {
                if visited.contains_key(&next_id) {
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(self.nodes[&next_id].name.clone());
                visited.insert(next_id, (depth + 1, next_path.clone()));
                queue.push_back((next_id, depth + 1, next_path));
            }
        }

        let mut highest_criticality = Criticality::Low;
        let mut impacted_ci_ids = Vec::new();
        let mut impacted_business_services = Vec::new();
        let mut dependency_paths = Vec::new();

        for (&ci_id, (depth, path)) in &visited {
            let ci = &self.nodes[&ci_id];
            if ci.criticality > highest_criticality {
                highest_criticality = ci.criticality;
            }
            if !root_set.contains(&ci_id) {
                impacted_ci_ids.push(ci_id);
                dependency_paths.push(path.clone());
            }
            if ci.ci_type_slug == "business_service" {
                impacted_business_services.push(ImpactedService {
                    ci_id,
                    name: ci.name.clone(),
                    criticality: ci.criticality,
                    depth: *depth,
                    path: path.clone(),
                });
            }
        }

        impacted_business_services.sort_by(|a, b| {
            b.criticality
                .cmp(&a.criticality)
                .then_with(|| a.name.cmp(&b.name))
        });
        dependency_paths.sort();

        // Deterministic score: base from highest criticality + 8 per impacted business service
        // + 3 per additional impacted CI, capped at 100.
        let base = u16::from(highest_criticality.base_score());
        let svc_bonus = (impacted_business_services.len() as u16).saturating_mul(8);
        let ci_bonus = (impacted_ci_ids.len() as u16).saturating_mul(3);
        let impact_score = base
            .saturating_add(svc_bonus)
            .saturating_add(ci_bonus)
            .min(100) as u8;

        BlastRadiusReport {
            root_ci_ids: roots,
            impacted_ci_ids,
            impacted_business_services,
            highest_criticality,
            dependency_paths,
            impact_score,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ferrum_core::EntityPath;
    use serde_json::json;

    use crate::model::CiStatus;

    fn mk_ci(name: &str, slug: &str, crit: Criticality) -> CiItem {
        let now = Utc::now();
        CiItem {
            id: Uuid::new_v4(),
            entity_id: Uuid::new_v4(),
            entity_path: EntityPath::root(),
            ci_type_slug: slug.into(),
            name: name.into(),
            external_key: name.into(),
            status: CiStatus::Active,
            criticality: crit,
            attributes: json!({}),
            last_seen_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    fn mk_rel(src: Uuid, dst: Uuid, kind: RelationKind) -> CiRelation {
        CiRelation {
            id: Uuid::new_v4(),
            source_ci_id: src,
            target_ci_id: dst,
            relation_kind: kind,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn computes_business_service_blast_radius_and_handles_cycles() {
        let db = mk_ci("prd-db-01", "server", Criticality::High);
        let app = mk_ci("prd-app-01", "application", Criticality::High);
        let erp = mk_ci("ERP Billing", "business_service", Criticality::Critical);

        // app DependsOn db; erp DependsOn app; plus a cycle db DependsOn erp!
        let rels = vec![
            mk_rel(app.id, db.id, RelationKind::DependsOn),
            mk_rel(erp.id, app.id, RelationKind::DependsOn),
            mk_rel(db.id, erp.id, RelationKind::DependsOn),
        ];

        let graph = ImpactGraph::build(&[db.clone(), app.clone(), erp.clone()], &rels);
        let report = graph.compute_blast_radius(&[db.id], 10);

        assert_eq!(report.impacted_ci_ids.len(), 2);
        assert_eq!(report.impacted_business_services.len(), 1);
        assert_eq!(report.impacted_business_services[0].name, "ERP Billing");
        assert_eq!(
            report.impacted_business_services[0].path,
            vec!["prd-db-01", "prd-app-01", "ERP Billing"]
        );
        assert_eq!(report.highest_criticality, Criticality::Critical);
        assert!(report.impact_score >= 90 && report.impact_score <= 100);

        // Depth limit 1 stops at prd-app-01 and does not reach ERP Billing
        let shallow = graph.compute_blast_radius(&[db.id], 1);
        assert_eq!(shallow.impacted_ci_ids, vec![app.id]);
        assert!(shallow.impacted_business_services.is_empty());
    }
}
