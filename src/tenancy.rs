use serde::Serialize;
use sqlx::SqlitePool;

use crate::{
    db::{audit, new_id, now},
    error::{ApiError, ApiResult},
    identity::{normalize_email, Principal},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Member,
    Admin,
    Owner,
}

impl Role {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "member" => Some(Self::Member),
            "admin" => Some(Self::Admin),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }
}

/// A principal resolved against one organization. Every organization-scoped
/// handler obtains an Actor first, so the tenant check happens in one place.
#[derive(Debug, Clone)]
pub struct Actor {
    pub user_id: String,
    pub is_agent: bool,
    pub org_id: String,
    pub role: Role,
}

impl Actor {
    /// Admin or owner, human only. Agents never manage members, tokens or approvals.
    pub fn can_manage(&self) -> bool {
        !self.is_agent && self.role >= Role::Admin
    }

    pub fn is_owner(&self) -> bool {
        !self.is_agent && self.role == Role::Owner
    }

    /// Value stored in tasks.requester_kind for work this actor requests.
    pub fn requester_kind(&self) -> &'static str {
        if self.is_agent {
            "agent"
        } else {
            "human"
        }
    }
}

/// Non-members and wrong-tenant tokens both get NotFound, so organization IDs cannot be probed.
pub async fn resolve_actor(
    pool: &SqlitePool,
    principal: &Principal,
    org_id: &str,
) -> ApiResult<Actor> {
    if principal
        .token_org_id
        .as_deref()
        .is_some_and(|bound| bound != org_id)
    {
        return Err(ApiError::NotFound);
    }
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(org_id)
            .bind(&principal.user_id)
            .fetch_optional(pool)
            .await?;
    let role = role
        .as_deref()
        .and_then(Role::parse)
        .ok_or(ApiError::NotFound)?;
    Ok(Actor {
        user_id: principal.user_id.clone(),
        is_agent: principal.is_agent,
        org_id: org_id.to_string(),
        role,
    })
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct OrgView {
    pub id: String,
    pub name: String,
    pub role: String,
}

pub async fn create_org(pool: &SqlitePool, creator: &Principal, name: &str) -> ApiResult<OrgView> {
    creator.require_human()?;
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::BadRequest("name must be 1-100 characters".into()));
    }
    let id = new_id();
    let created = now();
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO organizations (id, name, created_by, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id)
        .bind(name)
        .bind(&creator.user_id)
        .bind(created)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
    )
    .bind(&id)
    .bind(&creator.user_id)
    .bind(created)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    audit(
        pool,
        Some(id.as_str()),
        Some(creator.user_id.as_str()),
        "org.create",
        &id,
    )
    .await?;
    Ok(OrgView {
        id,
        name: name.to_string(),
        role: Role::Owner.as_str().to_string(),
    })
}

pub async fn list_orgs(pool: &SqlitePool, principal: &Principal) -> ApiResult<Vec<OrgView>> {
    let rows = sqlx::query_as::<_, OrgView>(
        "SELECT o.id, o.name, m.role FROM memberships m \
         JOIN organizations o ON o.id = m.org_id \
         WHERE m.user_id = ? AND (? IS NULL OR m.org_id = ?) \
         ORDER BY o.name, o.id",
    )
    .bind(&principal.user_id)
    .bind(principal.token_org_id.as_deref())
    .bind(principal.token_org_id.as_deref())
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Admins add members. Only owners grant or change the owner role.
pub async fn add_member(
    pool: &SqlitePool,
    actor: &Actor,
    email: &str,
    role: &str,
) -> ApiResult<()> {
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let role = Role::parse(role)
        .ok_or_else(|| ApiError::BadRequest("role must be member, admin or owner".into()))?;
    if role == Role::Owner && !actor.is_owner() {
        return Err(ApiError::Forbidden);
    }
    let email = normalize_email(email)?;
    let target: String = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(pool)
        .await?
        .ok_or(ApiError::NotFound)?;
    let existing: Option<String> =
        sqlx::query_scalar("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&actor.org_id)
            .bind(&target)
            .fetch_optional(pool)
            .await?;
    if existing.as_deref().and_then(Role::parse) == Some(Role::Owner) && !actor.is_owner() {
        return Err(ApiError::Forbidden);
    }
    sqlx::query(
        "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(&actor.org_id)
    .bind(&target)
    .bind(role.as_str())
    .bind(now())
    .execute(pool)
    .await?;
    let target_label = format!("{target}:{}", role.as_str());
    audit(
        pool,
        Some(actor.org_id.as_str()),
        Some(actor.user_id.as_str()),
        "membership.set",
        &target_label,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_order_and_parse() {
        assert!(Role::Owner > Role::Admin);
        assert!(Role::Admin > Role::Member);
        assert_eq!(Role::parse("admin"), Some(Role::Admin));
        assert_eq!(Role::parse("root"), None);
    }

    #[test]
    fn agents_cannot_manage() {
        let agent = Actor {
            user_id: "u".into(),
            is_agent: true,
            org_id: "o".into(),
            role: Role::Owner,
        };
        assert!(!agent.can_manage());
        assert!(!agent.is_owner());
    }
}
