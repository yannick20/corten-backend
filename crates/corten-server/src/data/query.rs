//! Filtrage et tri des documents (cahier §2.3 : opérateurs `==`, `in`,
//! `<`, `>`, `contains` et tri sur champ arbitraire).
//!
//! Syntaxe des query params :
//!   - `f.<champ>=<valeur>`          → égalité (==)
//!   - `f.<champ>.in=<v1>,<v2>…`     → appartenance (in)
//!   - `f.<champ>.lt / .gt=<nombre>` → comparaison numérique stricte
//!   - `f.<champ>.lte / .gte=<n>`    → comparaison inclusive
//!   - `f.<champ>.contains=<texte>`  → sous-chaîne (ILIKE sur le texte JSON)
//!   - `sort=<champ>` ou `sort=<champ>:desc` (et `sort=created_at`,
//!     `sort=updated_at` acceptés sans préfixe)
//!
//! Sécurité :
//!   - noms de champs validés `[a-zA-Z0-9_]+` — interpolation interdite
//!     ailleurs, valeurs TOUJOURS bindées ($n)
//!   - les comparaisons numériques castent la valeur JSONB en numeric et
//!     valident le paramètre en f64 côté Rust : pas de cast SQL d'une
//!     entrée non numérique
//!   - les valeurs `in` sont découpées et bindées individuellement ($n)

use corten_core::ApiError;

/// Un filtre parsé, prêt à être compilé en SQL bindé.
#[derive(Debug, Clone)]
pub enum Filter {
    /// data->>'champ' = $n
    Eq { field: String, value: String },
    /// data->'champ' ?| array[$n…]
    In { field: String, values: Vec<String> },
    /// (data->>'champ')::numeric > $n  (gt), et lt/lte/gte pareil
    Numeric {
        field: String,
        op: NumericOp,
        value: f64,
    },
    /// data->>'champ' ILIKE '%' || $n || '%'
    Contains { field: String, value: String },
}

#[derive(Debug, Clone, Copy)]
pub enum NumericOp {
    Lt,
    Lte,
    Gt,
    Gte,
}

impl NumericOp {
    fn sql(self) -> &'static str {
        match self {
            NumericOp::Lt => "<",
            NumericOp::Lte => "<=",
            NumericOp::Gt => ">",
            NumericOp::Gte => ">=",
        }
    }
}

/// Tri : champ JSONB, created_at/updated_at, ou id.
#[derive(Debug, Clone)]
pub struct Sort {
    pub field: SortField,
    pub descending: bool,
}

#[derive(Debug, Clone)]
pub enum SortField {
    CreatedAt,
    UpdatedAt,
    /// Champ JSONB (validé alphanumérique).
    Data(String),
}

fn validate_field(field: &str) -> Result<(), ApiError> {
    if field.is_empty() || !field.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(ApiError::BadRequest(format!(
            "invalid field `{field}`: alphanumeric and _ only"
        )));
    }
    Ok(())
}

/// Requête structurée produite par le parseur.
#[derive(Debug)]
pub struct ParsedQuery {
    pub filters: Vec<Filter>,
    pub sort: Option<Sort>,
    pub limit: i64,
    pub offset: i64,
    pub collection: String,
}

/// Parse les query params en requête structurée.
/// `collection` n'est PAS un filtre — paramètre obligatoire séparé.
pub fn parse_query_params(params: &[(String, String)]) -> Result<ParsedQuery, ApiError> {
    let mut filters = Vec::new();
    let mut sort: Option<Sort> = None;

    for (k, v) in params {
        // Tri : sort=<champ>[:asc|:desc]
        if k == "sort" {
            let (field, dir) = v.split_once(':').unwrap_or((v.as_str(), "asc"));
            let descending = match dir {
                "asc" => false,
                "desc" => true,
                other => {
                    return Err(ApiError::BadRequest(format!(
                        "invalid sort direction `{other}` (asc|desc)"
                    )))
                }
            };
            let field = match field {
                "created_at" => SortField::CreatedAt,
                "updated_at" => SortField::UpdatedAt,
                f => {
                    validate_field(f)?;
                    SortField::Data(f.to_string())
                }
            };
            sort = Some(Sort { field, descending });
            continue;
        }

        let Some(spec) = k.strip_prefix("f.") else {
            continue; // collection/limit/offset et inconnus : ignorés ici
        };

        // f.<champ>            → Eq
        // f.<champ>.<op>       → opérateur
        match spec.split_once('.') {
            None => {
                validate_field(spec)?;
                filters.push(Filter::Eq {
                    field: spec.to_string(),
                    value: v.clone(),
                });
            }
            Some((field, op)) => {
                validate_field(field)?;
                let field = field.to_string();
                match op {
                    "in" => {
                        if v.is_empty() {
                            return Err(ApiError::BadRequest("in requires values".into()));
                        }
                        let values: Vec<String> =
                            v.split(',').map(str::trim).map(str::to_string).collect();
                        filters.push(Filter::In { field, values });
                    }
                    "lt" | "lte" | "gt" | "gte" => {
                        let value: f64 = v.parse().map_err(|_| {
                            ApiError::BadRequest(format!("`{op}` expects a number, got `{v}`"))
                        })?;
                        let num_op = match op {
                            "lt" => NumericOp::Lt,
                            "lte" => NumericOp::Lte,
                            "gt" => NumericOp::Gt,
                            _ => NumericOp::Gte,
                        };
                        filters.push(Filter::Numeric {
                            field,
                            op: num_op,
                            value,
                        });
                    }
                    "contains" => {
                        filters.push(Filter::Contains {
                            field,
                            value: v.clone(),
                        });
                    }
                    other => {
                        return Err(ApiError::BadRequest(format!(
                            "unknown operator `.{other}` (in, lt, lte, gt, gte, contains)"
                        )))
                    }
                }
            }
        }
    }

    // Les paramètres structurants ne sont pas des filtres : on les lit à part
    let get = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };

    let collection = get("collection")
        .ok_or_else(|| ApiError::BadRequest("missing `collection` parameter".into()))?;
    let limit: i64 = get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let offset: i64 = get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .max(0);

    Ok(ParsedQuery {
        filters,
        sort,
        limit,
        offset,
        collection,
    })
}

/// Bind kinds — les valeurs bindées doivent garder leur type (String vs
/// f64 vs Vec<String> éclaté en binds individuels).
#[derive(Debug, Clone)]
pub enum Bind {
    Text(String),
    Number(f64),
    /// Les N valeurs d'un In (chacune un $ à part entière).
    Texts(Vec<String>),
}

/// Compile les filtres en clause WHERE + binds typés.
/// `start_param` : numéro du premier $ à allouer ($1, $2 = project/collection).
pub fn compile_filters(filters: &[Filter], start_param: usize) -> (String, Vec<Bind>) {
    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    let mut n = start_param;

    for f in filters {
        match f {
            Filter::Eq { field, value } => {
                clauses.push(format!("data->>'{field}' = ${n}"));
                binds.push(Bind::Text(value.clone()));
                n += 1;
            }
            Filter::In { field, values } => {
                // data->'field' ?| array[...] — un $ par valeur.
                let placeholders: Vec<String> = values
                    .iter()
                    .map(|_| {
                        let p = format!("${n}");
                        n += 1;
                        p
                    })
                    .collect();
                clauses.push(format!(
                    "data->'{field}' ?| array[{}]",
                    placeholders.join(", ")
                ));
                binds.push(Bind::Texts(values.clone()));
            }
            Filter::Numeric { field, op, value } => {
                clauses.push(format!("(data->>'{field}')::numeric {} ${n}", op.sql()));
                binds.push(Bind::Number(*value));
                n += 1;
            }
            Filter::Contains { field, value } => {
                clauses.push(format!("data->>'{field}' ILIKE '%' || ${n} || '%'"));
                binds.push(Bind::Text(value.clone()));
                n += 1;
            }
        }
    }

    (clauses.join(" AND "), binds)
}

/// Valide une clé de champ fournie par l'utilisateur avant interpolation
/// SQL : alphanumérique + underscore uniquement, 1..=64 caractères.
/// Retourne None (tri par défaut) plutôt qu'une erreur — un champ invalide
/// est juste un tri non supporté.
fn sanitize_key(f: &str) -> Option<&str> {
    let ok =
        !f.is_empty() && f.len() <= 64 && f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then_some(f)
}

/// ORDER BY correspondant au tri demandé (défaut : updated_at DESC).
pub fn compile_order(sort: &Option<Sort>) -> String {
    match sort {
        None => "ORDER BY updated_at DESC".into(),
        Some(s) => {
            let dir = if s.descending { "DESC" } else { "ASC" };
            match &s.field {
                SortField::CreatedAt => format!("ORDER BY created_at {dir}"),
                SortField::UpdatedAt => format!("ORDER BY updated_at {dir}"),
                SortField::Data(f) => {
                    // Champ JSONB : tri lexical sur le texte, NULLS LAST pour
                    // que les documents sans ce champ restent en fin de
                    // liste. Le tri numérique par champ viendra avec les
                    // index V2 (avec la détection de type par collection).
                    //
                    // Sécurité : `f` vient de la query string — whitelist
                    // stricte (alnum + underscore) AVANT interpolation, sinon
                    // injection SQL dans la clause ORDER BY (audit 15/12).
                    match sanitize_key(f) {
                        Some(f) => format!("ORDER BY data->>'{f}' {dir} NULLS LAST"),
                        None => "ORDER BY updated_at DESC".into(),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod sanitize_tests {
    use super::sanitize_key;

    #[test]
    fn accepts_simple_fields() {
        assert_eq!(sanitize_key("status"), Some("status"));
        assert_eq!(sanitize_key("user_name2"), Some("user_name2"));
    }

    #[test]
    fn rejects_injection_attempts() {
        // Sortie de guillemets SQL : le champ est rejeté → tri par défaut.
        assert_eq!(sanitize_key("x' IS NOT NULL; --"), None);
        assert_eq!(sanitize_key("a\"; DROP TABLE documents; --"), None);
        assert_eq!(sanitize_key("(SELECT 1)"), None);
        assert_eq!(sanitize_key(""), None);
        assert_eq!(sanitize_key(&"a".repeat(65)), None);
    }
}
