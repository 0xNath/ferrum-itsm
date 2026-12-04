#![forbid(unsafe_code)]

use chrono::Utc;
use thiserror::Error;

use crate::model::{AttributeFieldKind, AttributeFieldSpec, CiType};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SchemaError {
    #[error("CI attributes must be a JSON object")]
    NotAnObject,
    #[error("missing required attribute '{field}' for CI type '{ci_type}'")]
    MissingRequired { ci_type: String, field: String },
    #[error("invalid type for attribute '{field}' on CI type '{ci_type}': expected {expected}")]
    InvalidType {
        ci_type: String,
        field: String,
        expected: String,
    },
    #[error(
        "invalid enum value '{value}' for attribute '{field}' on CI type '{ci_type}'; allowed: {allowed}"
    )]
    InvalidEnum {
        ci_type: String,
        field: String,
        value: String,
        allowed: String,
    },
}

fn field(name: &str, kind: AttributeFieldKind, required: bool) -> AttributeFieldSpec {
    AttributeFieldSpec {
        name: name.to_string(),
        kind,
        required,
    }
}

/// Built-in CI types seeded on startup / `--seed-demo`.
pub fn builtin_ci_types() -> Vec<CiType> {
    let now = Utc::now();
    vec![
        CiType {
            slug: "server".into(),
            name: "Server".into(),
            icon: "server".into(),
            attribute_schema: vec![
                field("os_name", AttributeFieldKind::String, false),
                field("os_version", AttributeFieldKind::String, false),
                field("cpu_cores", AttributeFieldKind::Integer, false),
                field("memory_mb", AttributeFieldKind::Integer, false),
                field("ip_addresses", AttributeFieldKind::StringList, false),
                field("listening_ports", AttributeFieldKind::StringList, false),
                field("storage_summary", AttributeFieldKind::String, false),
                field("container_runtime", AttributeFieldKind::String, false),
                field(
                    "environment",
                    AttributeFieldKind::Enum(vec![
                        "prod".into(),
                        "staging".into(),
                        "dev".into(),
                        "dr".into(),
                    ]),
                    false,
                ),
                field("virtualized", AttributeFieldKind::Boolean, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "workstation".into(),
            name: "Workstation".into(),
            icon: "laptop".into(),
            attribute_schema: vec![
                field("os_name", AttributeFieldKind::String, false),
                field("os_version", AttributeFieldKind::String, false),
                field("serial", AttributeFieldKind::String, false),
                field("assigned_user", AttributeFieldKind::String, false),
                field("disk_encrypted", AttributeFieldKind::Boolean, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "network_device".into(),
            name: "Network Device".into(),
            icon: "router".into(),
            attribute_schema: vec![
                field("vendor", AttributeFieldKind::String, false),
                field("model", AttributeFieldKind::String, false),
                field("firmware", AttributeFieldKind::String, false),
                field("mgmt_ip", AttributeFieldKind::String, false),
                field("vlans", AttributeFieldKind::StringList, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "business_service".into(),
            name: "Business Service".into(),
            icon: "briefcase".into(),
            attribute_schema: vec![
                field("owner_team", AttributeFieldKind::String, false),
                field(
                    "sla_tier",
                    AttributeFieldKind::Enum(vec![
                        "platinum".into(),
                        "gold".into(),
                        "silver".into(),
                        "bronze".into(),
                    ]),
                    false,
                ),
                field("rto_minutes", AttributeFieldKind::Integer, false),
                field("customer_facing", AttributeFieldKind::Boolean, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "application".into(),
            name: "Application".into(),
            icon: "app".into(),
            attribute_schema: vec![
                field("version", AttributeFieldKind::String, false),
                field("runtime", AttributeFieldKind::String, false),
                field("repo_url", AttributeFieldKind::String, false),
                field("ports", AttributeFieldKind::StringList, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "certificate".into(),
            name: "TLS Certificate".into(),
            icon: "lock".into(),
            attribute_schema: vec![
                field("common_name", AttributeFieldKind::String, true),
                field("issuer", AttributeFieldKind::String, false),
                field("expires_at", AttributeFieldKind::String, false),
                field("san_list", AttributeFieldKind::StringList, false),
                field("auto_renew", AttributeFieldKind::Boolean, false),
            ],
            created_at: now,
        },
        CiType {
            slug: "license".into(),
            name: "Software License".into(),
            icon: "key".into(),
            attribute_schema: vec![
                field("vendor", AttributeFieldKind::String, true),
                field("seats_total", AttributeFieldKind::Integer, false),
                field("seats_used", AttributeFieldKind::Integer, false),
                field("expires_at", AttributeFieldKind::String, false),
            ],
            created_at: now,
        },
    ]
}

/// Strictly validates a CI item's JSON attributes against its `CiType` schema.
pub fn validate_attributes(
    ci_type: &CiType,
    attributes: &serde_json::Value,
) -> Result<(), SchemaError> {
    let Some(map) = attributes.as_object() else {
        return Err(SchemaError::NotAnObject);
    };

    for spec in &ci_type.attribute_schema {
        let Some(val) = map.get(&spec.name) else {
            if spec.required {
                return Err(SchemaError::MissingRequired {
                    ci_type: ci_type.slug.clone(),
                    field: spec.name.clone(),
                });
            }
            continue;
        };

        if val.is_null() {
            if spec.required {
                return Err(SchemaError::MissingRequired {
                    ci_type: ci_type.slug.clone(),
                    field: spec.name.clone(),
                });
            }
            continue;
        }

        match &spec.kind {
            AttributeFieldKind::String => {
                if !val.is_string() {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: "string".into(),
                    });
                }
            }
            AttributeFieldKind::Integer => {
                if !(val.is_i64() || val.is_u64()) {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: "integer".into(),
                    });
                }
            }
            AttributeFieldKind::Boolean => {
                if !val.is_boolean() {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: "boolean".into(),
                    });
                }
            }
            AttributeFieldKind::Enum(allowed) => {
                let Some(s) = val.as_str() else {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: format!("enum({})", allowed.join("|")),
                    });
                };
                if !allowed.iter().any(|a| a == s) {
                    return Err(SchemaError::InvalidEnum {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        value: s.to_string(),
                        allowed: allowed.join(", "),
                    });
                }
            }
            AttributeFieldKind::StringList => {
                let Some(arr) = val.as_array() else {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: "string[]".into(),
                    });
                };
                if !arr.iter().all(serde_json::Value::is_string) {
                    return Err(SchemaError::InvalidType {
                        ci_type: ci_type.slug.clone(),
                        field: spec.name.clone(),
                        expected: "string[]".into(),
                    });
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_builtin_types_and_rejects_bad_attributes() {
        let types = builtin_ci_types();
        assert_eq!(types.len(), 7);

        let server = types.iter().find(|t| t.slug == "server").unwrap();
        assert!(
            validate_attributes(
                server,
                &json!({
                    "os_name": "Debian",
                    "cpu_cores": 16,
                    "memory_mb": 65536,
                    "ip_addresses": ["10.10.1.10"],
                    "environment": "prod",
                    "virtualized": true
                })
            )
            .is_ok()
        );

        // Wrong integer type
        assert!(matches!(
            validate_attributes(server, &json!({"cpu_cores": "sixteen"})),
            Err(SchemaError::InvalidType { .. })
        ));

        // Invalid enum value
        assert!(matches!(
            validate_attributes(server, &json!({"environment": "sandbox"})),
            Err(SchemaError::InvalidEnum { .. })
        ));

        // Non-string element in StringList
        assert!(matches!(
            validate_attributes(server, &json!({"ip_addresses": [1234]})),
            Err(SchemaError::InvalidType { .. })
        ));

        // Missing required field on certificate
        let cert = types.iter().find(|t| t.slug == "certificate").unwrap();
        assert!(matches!(
            validate_attributes(cert, &json!({"issuer": "Let's Encrypt"})),
            Err(SchemaError::MissingRequired { .. })
        ));
        assert!(validate_attributes(cert, &json!({"common_name": "*.corp.local"})).is_ok());

        // Non-object root
        assert_eq!(
            validate_attributes(server, &json!(["not-an-object"])),
            Err(SchemaError::NotAnObject)
        );
    }
}
