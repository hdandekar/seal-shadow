//! Issuing, rotating, revoking and deleting tokens, and the secrets cached for them.

use super::*;

impl Store {
    pub async fn store_header_secrets(&self, pairs: Vec<(String, String)>) -> Result<(), String> {
        {
            let mut cache = self.session_secrets.write().await;
            for (token_id, secret) in &pairs {
                cache.insert(token_id.clone(), Zeroizing::new(secret.clone()));
            }
        }
        if let Some(ref key) = self.cipher_key {
            let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
            for (token_id, secret) in pairs {
                let blob = encrypt_store_blob(key.as_ref(), secret.as_bytes())
                    .map_err(|_| "failed to encrypt secret")?;
                conn.execute(
                    "INSERT INTO encrypted_secrets (token_id, secret_blob) VALUES (?1, ?2)
                     ON CONFLICT(token_id) DO UPDATE SET secret_blob = excluded.secret_blob",
                    params![token_id, blob],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub async fn get_header_secret(&self, token_id: &str) -> Option<Zeroizing<String>> {
        if let Some(val) = self.session_secrets.read().await.get(token_id).cloned() {
            return Some(val);
        }
        let key = self.cipher_key.as_ref()?;
        let blob: Option<Vec<u8>> = {
            let conn = self.db.lock().ok()?;
            conn.query_row(
                "SELECT secret_blob FROM encrypted_secrets WHERE token_id = ?1",
                params![token_id],
                |row| row.get(0),
            )
            .optional()
            .ok()?
        };
        let blob = blob?;
        let plain = decrypt_store_blob(key.as_ref(), &blob).ok()?;
        let s = std::str::from_utf8(&plain).ok()?.to_string();
        Some(Zeroizing::new(s))
    }

    pub async fn store_grant_tokens(
        &self,
        grant_id: &str,
        tokens: &[(String, String)],
    ) -> Result<(), String> {
        let key = format!("grant_tokens:{grant_id}");
        let json = serde_json::to_string(tokens).map_err(|e| e.to_string())?;
        self.store_header_secrets(vec![(key, json)]).await
    }

    pub async fn get_grant_tokens(&self, grant_id: &str) -> Option<Vec<(String, String)>> {
        let key = format!("grant_tokens:{grant_id}");
        let raw = self.get_header_secret(&key).await?;
        serde_json::from_str(&raw).ok()
    }

    pub async fn remove_cached_keys(&self, keys: &[String]) {
        {
            let mut cache = self.session_secrets.write().await;
            for k in keys {
                cache.remove(k);
            }
        }
        if self.cipher_key.is_some()
            && let Ok(conn) = self.db.lock()
        {
            for k in keys {
                let _ = conn.execute(
                    "DELETE FROM encrypted_secrets WHERE token_id = ?1",
                    params![k],
                );
            }
        }
    }

    pub async fn record_issued_token(&self, record: IssuedTokenRecord) -> Result<(), String> {
        let summary = format!(
            "Issued token {} ({}) for {}",
            record.short_id,
            if record.label.is_empty() {
                record.service_name.as_str()
            } else {
                record.label.as_str()
            },
            if record.issued_to.is_empty() {
                "unspecified recipient"
            } else {
                record.issued_to.as_str()
            }
        );
        let route = record.route_alias.as_ref().map(|a| format!("/s/{a}"));
        let upstream_host = host_from_url(&record.upstream_url);
        let short_id = record.short_id.clone();
        {
            let mut guard = self.data.write().await;
            guard.issued_tokens.push(record);
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.issued".to_string(),
            summary,
            route,
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await
    }

    pub async fn record_grant(
        &self,
        grant: TokenGrantRecord,
        secrets: Vec<(String, String)>,
    ) -> Result<(), String> {
        self.store_header_secrets(secrets).await?;
        let issued_to_str = grant.issued_to.join(", ");
        let short_id = grant.short_id.clone();
        let upstream_host = host_from_url(&grant.upstream_url);
        let summary = format!(
            "Issued grant {} ({}, {} header(s)) for {}",
            grant.short_id,
            if grant.label.is_empty() {
                grant.service_name.as_str()
            } else {
                grant.label.as_str()
            },
            grant.headers.len(),
            if issued_to_str.is_empty() {
                "unspecified recipient"
            } else {
                issued_to_str.as_str()
            }
        );
        {
            let mut guard = self.data.write().await;
            for h in &grant.headers {
                guard.issued_tokens.push(IssuedTokenRecord {
                    token_id: h.token_id.clone(),
                    short_id: h.short_id.clone(),
                    label: grant.label.clone(),
                    issued_to: issued_to_str.clone(),
                    service_name: grant.service_name.clone(),
                    upstream_url: grant.upstream_url.clone(),
                    route_alias: None,
                    public_key_fingerprint: grant.public_key_fingerprint.clone(),
                    created_at: grant.created_at,
                    expires_at: None,
                    revoked_at: None,
                    revoke_reason: None,
                    grant_id: Some(grant.grant_id.clone()),
                    header_name: Some(h.name.clone()),
                });
            }
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
            guard.grants.push(grant);
            if guard.grants.len() > MAX_ISSUED_RECORDS {
                let excess = guard.grants.len() - MAX_ISSUED_RECORDS;
                guard.grants.drain(0..excess);
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.issued".to_string(),
            summary,
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await
    }

    pub async fn replace_grant(
        &self,
        grant_id: &str,
        updated: TokenGrantRecord,
        secrets: Vec<(String, String)>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        self.store_header_secrets(secrets).await?;
        let now = now_secs();
        let issued_to_str = updated.issued_to.join(", ");
        let short_id = updated.short_id.clone();
        let upstream_host = host_from_url(&updated.upstream_url);

        let old_token_ids: Vec<String> = {
            let mut guard = self.data.write().await;
            let mut old_ids = Vec::new();
            let mut matched = false;
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    old_ids = grant.headers.iter().map(|h| h.token_id.clone()).collect();
                    *grant = updated.clone();
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(None);
            }
            for rec in &mut guard.issued_tokens {
                if old_ids.contains(&rec.token_id) {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = Some("rotated".to_string());
                }
            }
            for h in &updated.headers {
                guard.issued_tokens.push(IssuedTokenRecord {
                    token_id: h.token_id.clone(),
                    short_id: h.short_id.clone(),
                    label: updated.label.clone(),
                    issued_to: issued_to_str.clone(),
                    service_name: updated.service_name.clone(),
                    upstream_url: updated.upstream_url.clone(),
                    route_alias: None,
                    public_key_fingerprint: updated.public_key_fingerprint.clone(),
                    created_at: now,
                    expires_at: None,
                    revoked_at: None,
                    revoke_reason: None,
                    grant_id: Some(updated.grant_id.clone()),
                    header_name: Some(h.name.clone()),
                });
            }
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
            let mut live = self.live_revoked.write().await;
            for tid in &old_ids {
                guard.revoked_hashes.insert(tid.clone());
                live.insert(tid.clone());
            }
            old_ids
        };

        // Remove cached secrets for old revoked tokens
        {
            let mut cache = self.session_secrets.write().await;
            for tid in &old_token_ids {
                cache.remove(tid);
            }
        }
        if self.cipher_key.is_some()
            && let Ok(conn) = self.db.lock()
        {
            for tid in &old_token_ids {
                let _ = conn.execute(
                    "DELETE FROM encrypted_secrets WHERE token_id = ?1",
                    params![tid],
                );
            }
        }

        self.record_audit_and_persist(AuditEventInput {
            kind: "token.rotated".to_string(),
            summary: format!(
                "Rotated grant {} ({} header(s)); revoked {} previous token(s)",
                short_id,
                updated.headers.len(),
                old_token_ids.len()
            ),
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await?;

        Ok(Some(updated))
    }

    pub async fn get_grant(&self, grant_id: &str) -> Option<TokenGrantRecord> {
        let guard = self.data.read().await;
        guard
            .grants
            .iter()
            .find(|g| g.grant_id == grant_id || g.short_id == grant_id)
            .cloned()
    }

    pub async fn update_grant_metadata(
        &self,
        grant_id: &str,
        label: &str,
        issued_to: Vec<String>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        let clean_label = label.trim().to_string();
        let clean_users: Vec<String> = issued_to
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let issued_to_str = clean_users.join(", ");
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut full_gid = String::new();
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    grant.label = clean_label.clone();
                    grant.issued_to = clean_users.clone();
                    full_gid = grant.grant_id.clone();
                    found = Some(grant.clone());
                    break;
                }
            }
            if found.is_some() {
                for rec in &mut guard.issued_tokens {
                    if rec.grant_id.as_deref() == Some(&full_gid) {
                        rec.label = clean_label.clone();
                        rec.issued_to = issued_to_str.clone();
                    }
                }
            }
            found
        };
        if let Some(ref grant) = updated {
            self.record_audit_and_persist(AuditEventInput {
                kind: "token.updated".to_string(),
                summary: format!("Updated metadata for grant {}", grant.short_id),
                token_short_id: Some(grant.short_id.clone()),
                ..Default::default()
            })
            .await?;
        }
        Ok(updated)
    }

    pub async fn revoke_grant(
        &self,
        grant_id: &str,
        reason: Option<String>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        let reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let now = now_secs();
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut token_ids = Vec::new();
            let mut full_gid = String::new();
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    grant.revoked_at = Some(now);
                    full_gid = grant.grant_id.clone();
                    for h in &grant.headers {
                        token_ids.push(h.token_id.clone());
                    }
                    found = Some(grant.clone());
                    break;
                }
            }
            if found.is_none() {
                return Ok(None);
            }
            for rec in &mut guard.issued_tokens {
                if rec.grant_id.as_deref() == Some(&full_gid) || token_ids.contains(&rec.token_id) {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = reason.clone();
                }
            }
            let mut live = self.live_revoked.write().await;
            for tid in token_ids {
                guard.revoked_hashes.insert(tid.clone());
                live.insert(tid);
            }
            found
        };
        if let Some(ref grant) = updated {
            let remove_keys = vec![format!("grant_tokens:{}", grant.grant_id)];
            self.remove_cached_keys(&remove_keys).await;
            self.record_audit_and_persist(AuditEventInput {
                kind: "token.revoked".to_string(),
                summary: format!("Revoked grant {}", grant.short_id),
                token_short_id: Some(grant.short_id.clone()),
                ..Default::default()
            })
            .await?;
        }
        Ok(updated)
    }

    pub async fn revoke_token(
        &self,
        token_id: &str,
        reason: Option<String>,
    ) -> Result<Option<IssuedTokenRecord>, String> {
        let reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let updated = {
            let mut guard = self.data.write().await;
            let now = now_secs();
            let mut found = None;
            let mut full_hash = token_id.to_string();
            for rec in &mut guard.issued_tokens {
                if rec.token_id == token_id || rec.short_id == token_id {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = reason.clone();
                    full_hash = rec.token_id.clone();
                    found = Some(rec.clone());
                    break;
                }
            }
            if found.is_none() && token_id.len() != 64 {
                return Ok(None);
            }
            guard.revoked_hashes.insert(full_hash.clone());
            self.live_revoked.write().await.insert(full_hash);
            found
        };
        let short = updated
            .as_ref()
            .map(|r| r.short_id.clone())
            .unwrap_or_else(|| token_id.chars().take(12).collect());
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.revoked".to_string(),
            summary: format!("Revoked token {short}"),
            token_short_id: Some(short),
            ..Default::default()
        })
        .await?;
        Ok(updated)
    }

    pub async fn unrevoke_token(
        &self,
        token_id: &str,
    ) -> Result<Option<IssuedTokenRecord>, String> {
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut full_hash = token_id.to_string();
            for rec in &mut guard.issued_tokens {
                if rec.token_id == token_id || rec.short_id == token_id {
                    rec.revoked_at = None;
                    rec.revoke_reason = None;
                    full_hash = rec.token_id.clone();
                    found = Some(rec.clone());
                    break;
                }
            }
            if found.is_none() && !guard.revoked_hashes.contains(token_id) {
                return Ok(None);
            }
            guard.revoked_hashes.remove(&full_hash);
            self.live_revoked.write().await.remove(&full_hash);
            found
        };
        let short = updated
            .as_ref()
            .map(|r| r.short_id.clone())
            .unwrap_or_else(|| token_id.chars().take(12).collect());
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.unrevoked".to_string(),
            summary: format!("Restored token {short}"),
            token_short_id: Some(short),
            ..Default::default()
        })
        .await?;
        Ok(updated)
    }

    pub async fn delete_token_record(&self, token_id: &str) -> Result<bool, String> {
        let removed_hash = {
            let mut guard = self.data.write().await;
            let matched = guard
                .issued_tokens
                .iter()
                .find(|r| r.token_id == token_id || r.short_id == token_id)
                .map(|r| r.token_id.clone());
            let Some(hash) = matched else {
                return Ok(false);
            };
            guard.issued_tokens.retain(|r| r.token_id != hash);
            guard.revoked_hashes.remove(&hash);
            self.live_revoked.write().await.remove(&hash);
            hash
        };
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.record_deleted".to_string(),
            summary: format!(
                "Removed ledger entry {}",
                removed_hash.chars().take(12).collect::<String>()
            ),
            token_short_id: Some(removed_hash.chars().take(12).collect()),
            ..Default::default()
        })
        .await?;
        Ok(true)
    }
}
