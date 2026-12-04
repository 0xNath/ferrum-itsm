#![forbid(unsafe_code)]

//! Dynamic Self-Service Form definitions and strict typed submission validation.

use chrono::{DateTime, Utc};
use ferrum_core::EntityPath;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use uuid::Uuid;

use crate::dag::TargetKind;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FormError {
    #[error("missing required field '{0}'")]
    MissingRequired(String),
    #[error("field '{key}' expects a {expected}")]
    InvalidType { key: String, expected: &'static str },
    #[error("field '{key}' value '{value}' is not in allowed options")]
    InvalidOption { key: String, value: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuestionKind {
    Text,
    Number,
    Select,
    Boolean,
    CiReference,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormQuestion {
    pub key: String,
    pub label: String,
    pub kind: QuestionKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub placeholder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormDefinition {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub entity_id: Uuid,
    pub entity_path: EntityPath,
    pub target_kind: TargetKind,
    pub workflow_definition_id: Option<Uuid>,
    pub questions: Vec<FormQuestion>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Validates submitted JSON answers against `form.questions` and returns a normalized
/// JSON object suitable for embedding under `context["form"]`.
pub fn validate_submission(
    form: &FormDefinition,
    answers: &Map<String, Value>,
) -> Result<Map<String, Value>, FormError> {
    let mut normalized = Map::new();

    for q in &form.questions {
        let raw = answers.get(&q.key);
        let is_empty = match raw {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };

        if is_empty {
            if q.required {
                return Err(FormError::MissingRequired(q.key.clone()));
            }
            continue;
        }

        let val = raw.unwrap();
        let coerced = match q.kind {
            QuestionKind::Text => match val {
                Value::String(s) => Value::String(s.trim().to_string()),
                _ => {
                    return Err(FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "string",
                    });
                }
            },
            QuestionKind::Number => match val {
                Value::Number(n) => Value::Number(n.clone()),
                Value::String(s) => {
                    let parsed: f64 = s.trim().parse().map_err(|_| FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "number",
                    })?;
                    let num = serde_json::Number::from_f64(parsed).ok_or_else(|| {
                        FormError::InvalidType {
                            key: q.key.clone(),
                            expected: "finite number",
                        }
                    })?;
                    Value::Number(num)
                }
                _ => {
                    return Err(FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "number",
                    });
                }
            },
            QuestionKind::Boolean => match val {
                Value::Bool(b) => Value::Bool(*b),
                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => Value::Bool(true),
                    "false" | "0" | "no" | "off" => Value::Bool(false),
                    _ => {
                        return Err(FormError::InvalidType {
                            key: q.key.clone(),
                            expected: "boolean",
                        });
                    }
                },
                _ => {
                    return Err(FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "boolean",
                    });
                }
            },
            QuestionKind::Select => {
                let s = val
                    .as_str()
                    .ok_or_else(|| FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "string option",
                    })?
                    .trim()
                    .to_string();
                if !q.options.is_empty() && !q.options.contains(&s) {
                    return Err(FormError::InvalidOption {
                        key: q.key.clone(),
                        value: s,
                    });
                }
                Value::String(s)
            }
            QuestionKind::CiReference => {
                let s = val
                    .as_str()
                    .ok_or_else(|| FormError::InvalidType {
                        key: q.key.clone(),
                        expected: "CI identifier",
                    })?
                    .trim()
                    .to_string();
                Value::String(s)
            }
        };

        normalized.insert(q.key.clone(), coerced);
    }

    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_and_coerces_typed_form_answers() {
        let now = Utc::now();
        let form = FormDefinition {
            id: Uuid::new_v4(),
            slug: "hardware-request".into(),
            name: "Hardware Request".into(),
            description: "Order workstation".into(),
            entity_id: Uuid::new_v4(),
            entity_path: EntityPath::root(),
            target_kind: TargetKind::Form,
            workflow_definition_id: None,
            enabled: true,
            created_at: now,
            updated_at: now,
            questions: vec![
                FormQuestion {
                    key: "item".into(),
                    label: "Equipment".into(),
                    kind: QuestionKind::Select,
                    required: true,
                    options: vec!["ThinkPad X1".into(), "MacBook Pro 16".into()],
                    placeholder: None,
                },
                FormQuestion {
                    key: "amount".into(),
                    label: "Estimated Cost (EUR)".into(),
                    kind: QuestionKind::Number,
                    required: true,
                    options: vec![],
                    placeholder: Some("1800".into()),
                },
                FormQuestion {
                    key: "urgent".into(),
                    label: "Urgent delivery".into(),
                    kind: QuestionKind::Boolean,
                    required: false,
                    options: vec![],
                    placeholder: None,
                },
            ],
        };

        let raw: Map<String, Value> = serde_json::from_value(json!({
            "item": "ThinkPad X1",
            "amount": "2400",
            "urgent": "true"
        }))
        .unwrap();

        let validated = validate_submission(&form, &raw).unwrap();
        assert_eq!(validated["item"], json!("ThinkPad X1"));
        assert_eq!(validated["amount"], json!(2400.0));
        assert_eq!(validated["urgent"], json!(true));

        let bad: Map<String, Value> = serde_json::from_value(json!({
            "item": "Gaming Rig",
            "amount": 500
        }))
        .unwrap();
        assert!(matches!(
            validate_submission(&form, &bad),
            Err(FormError::InvalidOption { .. })
        ));
    }
}
