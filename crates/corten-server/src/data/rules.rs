//! Règles de sécurité V1 (cahier §2.3) : langage déclaratif simple,
//! évalué côté serveur à chaque requête.
//!
//! Sous-ensemble V1 — une règle par collection, forme :
//! ```text
//! allow read:  true | false | auth != null | owner == auth.uid
//! allow write: true | false | auth != null | owner == auth.uid
//! ```
//! (une ligne par opération, dans n'importe quel ordre ; opération absente
//! = deny par défaut — posture secure-by-default, comme Firebase).
//!
//! Exemples valides :
//!   "allow read: true\nallow write: owner == auth.uid"
//!   "allow read: auth != null\nallow write: false"
//!   "allow read: owner == auth.uid"          (write implicite = deny)
//!   "allow read: true\nallow write: true"    (public total)
//!
//! V2 : langage complet (conditions sur champs du document, `in`, `&&`…).

use corten_core::ApiError;

/// Condition d'une règle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Condition {
    /// Toujours vrai.
    True,
    /// Toujours faux (deny explicite).
    False,
    /// L'utilisateur doit être authentifié (JWT, pas api_key seule).
    AuthNotNull,
    /// `owner == auth.uid` : le document appartient à l'utilisateur.
    /// (Pour read : owner du doc ; pour create : owner_id fourni = self.)
    OwnerEqAuth,
}

/// Règle d'une collection : condition par opération.
#[derive(Debug, Clone, Copy)]
pub struct CollectionRule {
    pub read: Condition,
    pub write: Condition,
}

/// Parse le `rule_text` d'une collection. Erreur sur syntaxe invalide
/// (détectée au PUT console — une règle invalide ne doit jamais passer
/// inaperçue en production).
pub fn parse(rule_text: &str) -> Result<CollectionRule, ApiError> {
    let mut read: Option<Condition> = None;
    let mut write: Option<Condition> = None;

    for line in rule_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue; // lignes vides et commentaires
        }

        let Some((op_part, cond_part)) = line.split_once(':') else {
            return Err(ApiError::BadRequest(format!(
                "invalid rule line `{line}` — expected `allow <op>: <condition>`"
            )));
        };
        let op = op_part.trim();
        let cond = parse_condition(cond_part.trim(), line)?;

        match op {
            "allow read" => read = Some(cond),
            "allow write" => write = Some(cond),
            "allow" => {
                // `allow: <cond>` = read ET write avec la même condition
                read = Some(cond);
                write = Some(cond);
            }
            other => {
                return Err(ApiError::BadRequest(format!(
                    "invalid rule operation `{other}` — expected `allow read` or `allow write`"
                )))
            }
        }
    }

    // Opération absente = deny (secure-by-default).
    Ok(CollectionRule {
        read: read.unwrap_or(Condition::False),
        write: write.unwrap_or(Condition::False),
    })
}

fn parse_condition(cond: &str, line: &str) -> Result<Condition, ApiError> {
    match cond {
        "true" => Ok(Condition::True),
        "false" => Ok(Condition::False),
        "auth != null" | "auth!=null" => Ok(Condition::AuthNotNull),
        "owner == auth.uid" | "owner==auth.uid" => Ok(Condition::OwnerEqAuth),
        _ => Err(ApiError::BadRequest(format!(
            "invalid condition in `{line}` — V1 supports: true, false, \
             `auth != null`, `owner == auth.uid`"
        ))),
    }
}

/// Charge la règle d'une collection (règle par défaut si absente :
/// auth + owner — le comportement le plus sûr ET le plus utile :
/// chacun gère SES documents sans configuration).
pub async fn load_rule(
    db: &sqlx::PgPool,
    project_id: uuid::Uuid,
    collection: &str,
) -> Result<CollectionRule, ApiError> {
    let text = sqlx::query_scalar!(
        "SELECT rule_text FROM rules WHERE project_id = $1 AND collection = $2",
        project_id,
        collection,
    )
    .fetch_optional(db)
    .await?
    .unwrap_or_else(|| "allow read: auth != null\nallow write: owner == auth.uid".into());

    parse(&text)
}

/// Évalue une condition pour une opération donnée.
///
/// - `user_id` : Some = JWT utilisateur final ; None = api_key (serveur).
///   Une api_key est un accès serveur de confiance : elle passe
///   `AuthNotNull` et `OwnerEqAuth` (comme l'admin SDK Firebase).
/// - `owner_id` : l'owner du document concerné (None si absent).
pub fn evaluate(
    condition: Condition,
    user_id: Option<uuid::Uuid>,
    owner_id: Option<uuid::Uuid>,
) -> bool {
    match condition {
        Condition::True => true,
        Condition::False => false,
        Condition::AuthNotNull => user_id.is_some(),
        Condition::OwnerEqAuth => match (user_id, owner_id) {
            // api_key = confiance serveur : accès total (admin SDK pattern).
            (None, _) => true,
            (Some(uid), Some(owner)) => uid == owner,
            // Doc sans owner (système) : seul l'accès serveur passe — géré
            // en amont (user_id None). Un user sur doc sans owner : deny.
            (Some(_), None) => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_rule() {
        let r = parse("allow read: true\nallow write: owner == auth.uid").unwrap();
        assert_eq!(r.read, Condition::True);
        assert_eq!(r.write, Condition::OwnerEqAuth);
    }

    #[test]
    fn parse_compact_no_spaces() {
        let r = parse("allow read:auth != null\nallow write:false").unwrap();
        assert_eq!(r.read, Condition::AuthNotNull);
        assert_eq!(r.write, Condition::False);
    }

    #[test]
    fn parse_allow_only() {
        // `allow:` = read et write avec la même condition
        let r = parse("allow: true").unwrap();
        assert_eq!(r.read, Condition::True);
        assert_eq!(r.write, Condition::True);
    }

    #[test]
    fn missing_op_is_deny() {
        // Opération absente = deny par défaut (secure-by-default)
        let r = parse("allow read: true").unwrap();
        assert_eq!(r.write, Condition::False);
        let r = parse("").unwrap();
        assert_eq!(r.read, Condition::False);
    }

    #[test]
    fn comments_and_blanks_ignored() {
        let r = parse("// commentaire\n\nallow read: true\n# autre\n").unwrap();
        assert_eq!(r.read, Condition::True);
    }

    #[test]
    fn invalid_syntax_rejected() {
        assert!(parse("allow read:").is_err());
        assert!(parse("allow delete: true").is_err());
        assert!(parse("allow read: nonsense").is_err());
        assert!(parse("garbage line").is_err());
    }

    #[test]
    fn evaluate_matrix() {
        let uid = Some(uuid::Uuid::now_v7());
        let other = Some(uuid::Uuid::now_v7());

        // AuthNotNull : JWT ok, api_key refuse
        assert!(evaluate(Condition::AuthNotNull, uid, None));
        assert!(!evaluate(Condition::AuthNotNull, None, None));

        // OwnerEqAuth : owner == uid ok, autre user non, api_key OK (admin pattern)
        assert!(evaluate(Condition::OwnerEqAuth, uid, uid));
        assert!(!evaluate(Condition::OwnerEqAuth, other, uid));
        assert!(evaluate(Condition::OwnerEqAuth, None, uid));

        // Doc sans owner : utilisateur deny, api_key ok
        assert!(!evaluate(Condition::OwnerEqAuth, uid, None));
        assert!(evaluate(Condition::OwnerEqAuth, None, None));
    }
}
