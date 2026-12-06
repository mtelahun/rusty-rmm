use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit;

pub const MIN_PASSWORD_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum AddOperatorError {
    #[error("username must not be empty or contain whitespace")]
    InvalidUsername,
    #[error("password must be at least {MIN_PASSWORD_LEN} characters")]
    PasswordTooShort,
    #[error("an Operator named {0:?} already exists")]
    UsernameTaken(String),
    #[error("email address is required")]
    EmptyEmail,
    #[error("email address is not valid")]
    InvalidEmail,
    #[error("an Operator with email {0:?} already exists")]
    EmailTaken(String),
    #[error("could not hash password: {0}")]
    Hash(String),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum HashPasswordError {
    #[error("password must be at least {MIN_PASSWORD_LEN} characters")]
    TooShort,
    #[error("could not hash password: {0}")]
    Hash(String),
}

/// Checks the password rule and returns the argon2id PHC hash.
fn hash_new_password(password: &str) -> Result<String, HashPasswordError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(HashPasswordError::TooShort);
    }
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| HashPasswordError::Hash(e.to_string()))?
        .to_string())
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EmailError {
    #[error("email address is required")]
    Empty,
    #[error("email address is not valid")]
    Invalid,
}

/// Trims an email address and checks its shape: one `@`, a local part, a domain containing a
/// `.`, and no whitespace. Format only; nothing is verified.
pub fn validate_email(email: &str) -> Result<&str, EmailError> {
    let email = email.trim();
    if email.is_empty() {
        return Err(EmailError::Empty);
    }
    let ok = !email.chars().any(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.contains('@') && domain.contains('.')
        });
    if ok {
        Ok(email)
    } else {
        Err(EmailError::Invalid)
    }
}

impl From<EmailError> for AddOperatorError {
    fn from(e: EmailError) -> Self {
        match e {
            EmailError::Empty => Self::EmptyEmail,
            EmailError::Invalid => Self::InvalidEmail,
        }
    }
}

/// Creates an Operator with an argon2id password hash and returns its id. The first Operator
/// becomes an Admin; later ones are not. Writes no audit entry.
pub async fn add_operator(
    pool: &PgPool,
    username: &str,
    password: &str,
    email: &str,
) -> Result<Uuid, AddOperatorError> {
    add_operator_as(pool, None, username, password, email).await
}

/// `add_operator`, writing an audit entry for `actor` in the same transaction when given.
pub async fn add_operator_as(
    pool: &PgPool,
    actor: Option<&str>,
    username: &str,
    password: &str,
    email: &str,
) -> Result<Uuid, AddOperatorError> {
    // `policy` is the requester of scheduled Update Installs.
    if username.is_empty()
        || username.chars().any(char::is_whitespace)
        || username.eq_ignore_ascii_case(crate::update_policy_runs::REQUESTER)
    {
        return Err(AddOperatorError::InvalidUsername);
    }
    let hashed = hash_new_password(password);
    if matches!(hashed, Err(HashPasswordError::TooShort)) {
        return Err(AddOperatorError::PasswordTooShort);
    }
    let email = validate_email(email)?;
    let password_hash = hashed.map_err(|e| AddOperatorError::Hash(e.to_string()))?;

    let id = Uuid::now_v7();
    let mut tx = pool.begin().await?;
    // Blocks other writers so two first Operators can't both see an empty table.
    sqlx::query("LOCK TABLE operators IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO operators (id, username, password_hash, email, is_admin)
         SELECT $1, $2, $3, $4, NOT EXISTS (SELECT 1 FROM operators)",
    )
    .bind(id)
    .bind(username)
    .bind(password_hash)
    .bind(email)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(db) if db.constraint() == Some("operators_email_lower") => {
            AddOperatorError::EmailTaken(email.to_owned())
        }
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            AddOperatorError::UsernameTaken(username.to_owned())
        }
        e => AddOperatorError::Db(e),
    })?;
    if let Some(actor) = actor {
        audit::record(
            &mut *tx,
            audit::Entry {
                actor,
                action: audit::ADD_OPERATOR,
                environment_id: None,
                target_id: Some(id),
                target_name: username,
                detail: json!({ "email": email }),
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(id)
}

#[derive(Debug, thiserror::Error)]
pub enum SetEmailError {
    #[error(transparent)]
    Invalid(#[from] EmailError),
    #[error("an Operator with email {0:?} already exists")]
    EmailTaken(String),
    #[error("no Operator named {0:?}")]
    NoSuchOperator(String),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Changes an Operator's email address.
pub async fn set_email(pool: &PgPool, username: &str, email: &str) -> Result<(), SetEmailError> {
    let email = validate_email(email)?;
    let found = sqlx::query("UPDATE operators SET email = $2 WHERE username = $1")
        .bind(username)
        .bind(email)
        .execute(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                SetEmailError::EmailTaken(email.to_owned())
            }
            e => SetEmailError::Db(e),
        })?
        .rows_affected();
    if found == 0 {
        return Err(SetEmailError::NoSuchOperator(username.to_owned()));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum SetAdminError {
    #[error("no Operator named {0:?}")]
    NoSuchOperator(String),
    #[error("at least one Operator must remain an Admin")]
    LastAdmin,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Adds or removes an Operator from the Admin group. The last enabled Admin can't be removed.
pub async fn set_admin(
    pool: &PgPool,
    actor: &str,
    username: &str,
    is_admin: bool,
) -> Result<(), SetAdminError> {
    let mut tx = pool.begin().await?;
    // Locking every Admin row makes concurrent removals take turns, so each sees the other's result.
    let admins: Vec<String> =
        sqlx::query_scalar("SELECT username FROM operators WHERE is_admin AND disabled_at IS NULL ORDER BY id FOR UPDATE")
            .fetch_all(&mut *tx)
            .await?;
    if !is_admin && admins.len() == 1 && admins[0] == username {
        return Err(SetAdminError::LastAdmin);
    }
    let Some(id) = sqlx::query_scalar::<_, Uuid>(
        "UPDATE operators SET is_admin = $2 WHERE username = $1 RETURNING id",
    )
    .bind(username)
    .bind(is_admin)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(SetAdminError::NoSuchOperator(username.to_owned()));
    };
    audit::record(
        &mut *tx,
        audit::Entry {
            actor,
            action: audit::SET_ADMIN,
            environment_id: None,
            target_id: Some(id),
            target_name: username,
            detail: json!({ "is_admin": is_admin }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Disables or enables an Operator. Disabling ends their sign-in sessions and drops their queued
/// email; the last enabled Admin can't be disabled. Repeating either is a no-op.
pub async fn set_disabled(
    pool: &PgPool,
    actor: &str,
    username: &str,
    disabled: bool,
) -> Result<(), SetAdminError> {
    let mut tx = pool.begin().await?;
    // Same lock as set_admin, so a disable and an Admin removal can't both pass the guard.
    let admins: Vec<String> = sqlx::query_scalar(
        "SELECT username FROM operators WHERE is_admin AND disabled_at IS NULL ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;
    if disabled && admins.len() == 1 && admins[0] == username {
        return Err(SetAdminError::LastAdmin);
    }
    let old: Option<(Uuid, bool)> =
        sqlx::query_as("SELECT id, disabled_at IS NOT NULL FROM operators WHERE username = $1")
            .bind(username)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((id, was_disabled)) = old else {
        return Err(SetAdminError::NoSuchOperator(username.to_owned()));
    };
    sqlx::query(
        "UPDATE operators
         SET disabled_at = CASE WHEN $2 THEN coalesce(disabled_at, now()) END
         WHERE id = $1",
    )
    .bind(id)
    .bind(disabled)
    .execute(&mut *tx)
    .await?;
    if was_disabled != disabled {
        crate::audit::record(
            &mut *tx,
            crate::audit::Entry {
                actor,
                action: if disabled {
                    crate::audit::DISABLE_OPERATOR
                } else {
                    crate::audit::ENABLE_OPERATOR
                },
                environment_id: None,
                target_id: Some(id),
                target_name: username,
                detail: serde_json::json!({}),
            },
        )
        .await?;
    }
    if disabled {
        sqlx::query(
            "UPDATE operator_sessions SET revoked_at = now()
             WHERE operator_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM email_outbox WHERE operator_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ChangePasswordError {
    #[error("current password is wrong")]
    WrongPassword,
    #[error(transparent)]
    New(#[from] HashPasswordError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Changes an Operator's own password and ends their other sign-in sessions; the caller's
/// (`token_hash`) stays.
pub async fn change_password(
    pool: &PgPool,
    actor: &str,
    id: Uuid,
    current: &str,
    new: &str,
    token_hash: &[u8],
) -> Result<(), ChangePasswordError> {
    let new_hash = hash_new_password(new)?;
    let mut tx = pool.begin().await?;
    let stored: String =
        sqlx::query_scalar("SELECT password_hash FROM operators WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let verified = PasswordHash::new(&stored)
        .map(|h| {
            Argon2::default()
                .verify_password(current.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false);
    if !verified {
        return Err(ChangePasswordError::WrongPassword);
    }
    sqlx::query("UPDATE operators SET password_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(new_hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE operator_sessions SET revoked_at = now()
         WHERE operator_id = $1 AND revoked_at IS NULL AND token_hash <> $2",
    )
    .bind(id)
    .bind(token_hash)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        audit::Entry {
            actor,
            action: audit::CHANGE_PASSWORD,
            environment_id: None,
            target_id: Some(id),
            target_name: actor,
            detail: json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ResetPasswordError {
    #[error("no Operator named {0:?}")]
    NoSuchOperator(String),
    #[error(transparent)]
    New(#[from] HashPasswordError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Sets an Operator's password and ends all of their sign-in sessions.
pub async fn reset_password(
    pool: &PgPool,
    actor: &str,
    username: &str,
    new: &str,
) -> Result<(), ResetPasswordError> {
    let new_hash = hash_new_password(new)?;
    let mut tx = pool.begin().await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE operators SET password_hash = $2 WHERE username = $1 RETURNING id",
    )
    .bind(username)
    .bind(new_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        return Err(ResetPasswordError::NoSuchOperator(username.to_owned()));
    };
    sqlx::query(
        "UPDATE operator_sessions SET revoked_at = now() WHERE operator_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        audit::Entry {
            actor,
            action: audit::RESET_PASSWORD,
            environment_id: None,
            target_id: Some(id),
            target_name: username,
            detail: json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::{phc::PasswordHash, PasswordVerifier};

    const GOOD_PASSWORD: &str = "correct horse battery";

    #[sqlx::test]
    async fn the_policy_username_is_reserved(pool: PgPool) {
        for name in ["policy", "Policy"] {
            let r = add_operator(&pool, name, GOOD_PASSWORD, "p@example.com").await;
            assert!(matches!(r, Err(AddOperatorError::InvalidUsername)));
        }
    }

    #[sqlx::test]
    async fn stores_a_verifiable_argon2_hash(pool: PgPool) {
        let id = add_operator(&pool, "alice", GOOD_PASSWORD, "alice@example.com")
            .await
            .unwrap();

        let stored: String =
            sqlx::query_scalar("SELECT password_hash FROM operators WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(stored.starts_with("$argon2id$"));
        let parsed = PasswordHash::new(&stored).unwrap();
        assert!(Argon2::default()
            .verify_password(GOOD_PASSWORD.as_bytes(), &parsed)
            .is_ok());
        assert_eq!(id.get_version_num(), 7);
    }

    #[sqlx::test]
    async fn rejects_duplicate_username(pool: PgPool) {
        add_operator(&pool, "alice", GOOD_PASSWORD, "alice@example.com")
            .await
            .unwrap();
        let err = add_operator(&pool, "alice", GOOD_PASSWORD, "alice@example.com")
            .await
            .unwrap_err();
        assert!(matches!(err, AddOperatorError::UsernameTaken(_)));
    }

    #[sqlx::test]
    async fn rejects_bad_input(pool: PgPool) {
        assert!(matches!(
            add_operator(&pool, "", GOOD_PASSWORD, "a@b.co").await,
            Err(AddOperatorError::InvalidUsername)
        ));
        assert!(matches!(
            add_operator(&pool, "bob smith", GOOD_PASSWORD, "a@b.co").await,
            Err(AddOperatorError::InvalidUsername)
        ));
        assert!(matches!(
            add_operator(&pool, "bob", "short", "a@b.co").await,
            Err(AddOperatorError::PasswordTooShort)
        ));
    }

    #[sqlx::test]
    async fn rejects_bad_email(pool: PgPool) {
        for email in [
            "",
            "  ",
            "x",
            "a@b",
            "a b@c.d",
            "@c.d",
            "a@@c.d",
            "a@c.d@e.f",
        ] {
            let err = add_operator(&pool, "bob", GOOD_PASSWORD, email)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    AddOperatorError::EmptyEmail | AddOperatorError::InvalidEmail
                ),
                "{email:?}"
            );
        }
    }

    async fn email_of(pool: &PgPool, username: &str) -> Option<String> {
        sqlx::query_scalar("SELECT email FROM operators WHERE username = $1")
            .bind(username)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn email_is_unique_ignoring_case(pool: PgPool) {
        add_operator(&pool, "alice", GOOD_PASSWORD, " Alice@Example.com ")
            .await
            .unwrap();
        assert_eq!(
            email_of(&pool, "alice").await.as_deref(),
            Some("Alice@Example.com")
        );
        let err = add_operator(&pool, "bob", GOOD_PASSWORD, "alice@example.COM")
            .await
            .unwrap_err();
        assert!(matches!(err, AddOperatorError::EmailTaken(_)));
        add_operator(&pool, "bob", GOOD_PASSWORD, "bob@example.com")
            .await
            .unwrap();
        let err = set_email(&pool, "bob", "ALICE@example.com")
            .await
            .unwrap_err();
        assert!(matches!(err, SetEmailError::EmailTaken(_)));
        set_email(&pool, "bob", "bob2@example.com").await.unwrap();
        assert!(matches!(
            set_email(&pool, "nobody", "n@example.com").await,
            Err(SetEmailError::NoSuchOperator(_))
        ));
    }

    async fn is_admin(pool: &PgPool, username: &str) -> bool {
        sqlx::query_scalar("SELECT is_admin FROM operators WHERE username = $1")
            .bind(username)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn only_the_first_operator_is_admin(pool: PgPool) {
        add_operator(&pool, "alice", GOOD_PASSWORD, "alice@example.com")
            .await
            .unwrap();
        add_operator(&pool, "bob", GOOD_PASSWORD, "bob@example.com")
            .await
            .unwrap();
        assert!(is_admin(&pool, "alice").await);
        assert!(!is_admin(&pool, "bob").await);
    }

    #[sqlx::test]
    async fn the_last_admin_cannot_be_removed(pool: PgPool) {
        add_operator(&pool, "alice", GOOD_PASSWORD, "alice@example.com")
            .await
            .unwrap();
        add_operator(&pool, "bob", GOOD_PASSWORD, "bob@example.com")
            .await
            .unwrap();
        assert!(matches!(
            set_admin(&pool, "admin", "alice", false).await,
            Err(SetAdminError::LastAdmin)
        ));
        assert!(is_admin(&pool, "alice").await);

        set_admin(&pool, "admin", "bob", true).await.unwrap();
        set_admin(&pool, "admin", "alice", false).await.unwrap();
        assert!(!is_admin(&pool, "alice").await);
        assert!(matches!(
            set_admin(&pool, "admin", "nobody", true).await,
            Err(SetAdminError::NoSuchOperator(_))
        ));
    }

    #[sqlx::test(migrations = false)]
    async fn migration_0004_keeps_operators_with_null_email(pool: PgPool) {
        for sql in [
            include_str!("../migrations/0001_initial.sql"),
            include_str!("../migrations/0002_command_timed_out.sql"),
            include_str!("../migrations/0003_admin_and_environment_members.sql"),
        ] {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO operators (id, username, password_hash) VALUES
               ('00000000-0000-0000-0000-000000000001', 'a', 'x'),
               ('00000000-0000-0000-0000-000000000002', 'b', 'x');",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0005_operator_email.sql"))
            .execute(&pool)
            .await
            .unwrap();
        let nulls: i64 = sqlx::query_scalar("SELECT count(*) FROM operators WHERE email IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(nulls, 2);
    }

    #[sqlx::test(migrations = false)]
    async fn migration_0003_backfills_admins_and_memberships(pool: PgPool) {
        for sql in [
            include_str!("../migrations/0001_initial.sql"),
            include_str!("../migrations/0002_command_timed_out.sql"),
        ] {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO operators (id, username, password_hash) VALUES
               ('00000000-0000-0000-0000-000000000001', 'a', 'x'),
               ('00000000-0000-0000-0000-000000000002', 'b', 'x');
             INSERT INTO environments (id, name) VALUES
               ('00000000-0000-0000-0000-0000000000e1', 'one'),
               ('00000000-0000-0000-0000-0000000000e2', 'two');",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../migrations/0003_admin_and_environment_members.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();

        let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM operators WHERE is_admin")
            .fetch_one(&pool)
            .await
            .unwrap();
        let members: i64 = sqlx::query_scalar("SELECT count(*) FROM environment_members")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!((admins, members), (2, 4));
    }
}
