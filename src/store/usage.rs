//! Request counts, daily usage stats and the audit log.

use super::*;

impl Store {
    pub async fn record_relay_hit(
        &self,
        token_ids: &[String],
        status: u16,
        is_error: bool,
    ) -> Result<(), String> {
        if token_ids.is_empty() {
            return Ok(());
        }
        let now = now_secs();
        let day = utc_day(now);
        let guard = self.data.read().await;
        // Deduplicate by grant_id if multiple tokens belong to one multi-header grant
        // so one multi-header request counts as 1 request against that grant.
        let mut seen_grants: HashSet<String> = HashSet::new();
        let mut entries: Vec<(String, String)> = Vec::new();
        for tid in token_ids {
            let grant_id = guard
                .issued_tokens
                .iter()
                .find(|r| &r.token_id == tid)
                .and_then(|r| r.grant_id.clone())
                .unwrap_or_else(|| tid.clone());
            if seen_grants.insert(grant_id.clone()) {
                entries.push((grant_id, tid.clone()));
            }
        }
        drop(guard);

        let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        for (grant_id, token_id) in entries {
            conn.execute(
                "INSERT INTO request_events_raw (day, grant_id, token_id, status, is_error, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    day,
                    grant_id,
                    token_id,
                    i64::from(status),
                    if is_error { 1i64 } else { 0i64 },
                    now as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn reconcile_daily_stats(&self, include_today: bool) -> Result<usize, String> {
        let today = utc_day(now_secs());
        let metadata: HashMap<String, (String, String, String)> = {
            if let Ok(guard) = self.data.try_read() {
                let mut m = HashMap::new();
                for g in &guard.grants {
                    let users_json =
                        serde_json::to_string(&g.issued_to).unwrap_or_else(|_| "[]".into());
                    m.insert(
                        g.grant_id.clone(),
                        (g.label.clone(), g.upstream_url.clone(), users_json),
                    );
                }
                for r in &guard.issued_tokens {
                    let gid = r.grant_id.clone().unwrap_or_else(|| r.token_id.clone());
                    m.entry(gid).or_insert_with(|| {
                        let users: Vec<String> = r
                            .issued_to
                            .split(',')
                            .map(|u| u.trim().to_string())
                            .filter(|u| !u.is_empty())
                            .collect();
                        let users_json =
                            serde_json::to_string(&users).unwrap_or_else(|_| "[]".into());
                        (r.label.clone(), r.upstream_url.clone(), users_json)
                    });
                }
                m
            } else {
                HashMap::new()
            }
        };

        let mut conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, String, i64, i64)> = {
            let sql = if include_today {
                "SELECT day, grant_id, MIN(token_id),
                        SUM(CASE WHEN is_error = 0 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN is_error != 0 THEN 1 ELSE 0 END)
                 FROM request_events_raw
                 GROUP BY day, grant_id"
            } else {
                "SELECT day, grant_id, MIN(token_id),
                        SUM(CASE WHEN is_error = 0 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN is_error != 0 THEN 1 ELSE 0 END)
                 FROM request_events_raw
                 WHERE day < ?1
                 GROUP BY day, grant_id"
            };
            let mut stmt = tx.prepare(sql).map_err(|e| e.to_string())?;
            let mapper = |row: &rusqlite::Row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            };
            if include_today {
                stmt.query_map([], mapper)
            } else {
                stmt.query_map(params![today], mapper)
            }
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
        };

        let count = rows.len();
        for (day, grant_id, token_id, reqs, errs) in rows {
            let (label, url, users_json) = metadata
                .get(&grant_id)
                .cloned()
                .unwrap_or_else(|| (String::new(), String::new(), "[]".to_string()));
            tx.execute(
                "INSERT INTO daily_token_stats (day, grant_id, token_id, label, upstream_url, issued_to_json, requests, errors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(day, grant_id) DO UPDATE SET
                   requests = daily_token_stats.requests + excluded.requests,
                   errors = daily_token_stats.errors + excluded.errors,
                   label = CASE WHEN excluded.label != '' THEN excluded.label ELSE daily_token_stats.label END,
                   upstream_url = CASE WHEN excluded.upstream_url != '' THEN excluded.upstream_url ELSE daily_token_stats.upstream_url END,
                   issued_to_json = CASE WHEN excluded.issued_to_json != '[]' THEN excluded.issued_to_json ELSE daily_token_stats.issued_to_json END",
                params![day, grant_id, token_id, label, url, users_json, reqs, errs],
            )
            .map_err(|e| e.to_string())?;
        }
        if include_today {
            tx.execute("DELETE FROM request_events_raw", [])
                .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "DELETE FROM request_events_raw WHERE day < ?1",
                params![today],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(count)
    }

    pub async fn usage_summary(&self) -> UsageSummary {
        let today = utc_day(now_secs());
        let guard = self.data.read().await;
        let mut meta_by_grant: HashMap<String, (String, String, Vec<String>)> = HashMap::new();
        for g in &guard.grants {
            meta_by_grant.insert(
                g.grant_id.clone(),
                (g.label.clone(), g.upstream_url.clone(), g.issued_to.clone()),
            );
        }
        for r in &guard.issued_tokens {
            let gid = r.grant_id.clone().unwrap_or_else(|| r.token_id.clone());
            meta_by_grant.entry(gid).or_insert_with(|| {
                let users: Vec<String> = r
                    .issued_to
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
                (r.label.clone(), r.upstream_url.clone(), users)
            });
        }
        drop(guard);

        let Ok(conn) = self.db.lock() else {
            return UsageSummary {
                today,
                today_requests: 0,
                total_requests: 0,
                today_errors: 0,
                daily_stats: Vec::new(),
            };
        };

        let sql = "
            SELECT day, grant_id, MIN(token_id), MAX(label), MAX(upstream_url), MAX(issued_to_json),
                   SUM(requests) AS reqs, SUM(errors) AS errs
            FROM (
                SELECT day, grant_id, token_id, label, upstream_url, issued_to_json, requests, errors
                FROM daily_token_stats
                UNION ALL
                SELECT day, grant_id, token_id, '' AS label, '' AS upstream_url, '[]' AS issued_to_json,
                       CASE WHEN is_error = 0 THEN 1 ELSE 0 END AS requests,
                       CASE WHEN is_error != 0 THEN 1 ELSE 0 END AS errors
                FROM request_events_raw
            )
            GROUP BY day, grant_id
            ORDER BY day DESC, reqs DESC
            LIMIT 500
        ";

        let mut daily_stats = Vec::new();
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })
        {
            for row in rows.flatten() {
                let (day, grant_id, token_id, db_label, db_url, users_json, reqs, errs) = row;
                let (label, upstream_url, issued_to) = if let Some(m) = meta_by_grant.get(&grant_id)
                {
                    m.clone()
                } else {
                    let parsed_users: Vec<String> =
                        serde_json::from_str(&users_json).unwrap_or_default();
                    (db_label, db_url, parsed_users)
                };
                daily_stats.push(DailyUsageStat {
                    day,
                    grant_id,
                    token_id,
                    label,
                    upstream_url,
                    issued_to,
                    requests: reqs.max(0) as u64,
                    errors: errs.max(0) as u64,
                });
            }
        }

        let today_requests = daily_stats
            .iter()
            .filter(|s| s.day == today)
            .map(|s| s.requests)
            .sum();
        let total_requests = daily_stats.iter().map(|s| s.requests).sum();
        let today_errors = daily_stats
            .iter()
            .filter(|s| s.day == today)
            .map(|s| s.errors)
            .sum();

        UsageSummary {
            today,
            today_requests,
            total_requests,
            today_errors,
            daily_stats,
        }
    }

    pub async fn clear_audit(&self) -> Result<(), String> {
        {
            let mut guard = self.data.write().await;
            guard.audit_log.clear();
        }
        self.persist().await
    }

    pub async fn record_audit_and_persist(&self, input: AuditEventInput) -> Result<(), String> {
        self.push_audit(input).await;
        self.persist().await
    }

    pub async fn push_audit(&self, input: AuditEventInput) {
        let event = AuditEvent {
            id: self.next_event_id.fetch_add(1, Ordering::SeqCst),
            timestamp: now_secs(),
            kind: input.kind,
            summary: input.summary,
            route: input.route,
            upstream_host: input.upstream_host,
            status: input.status,
            error_code: input.error_code,
            latency_ms: input.latency_ms,
            token_short_id: input.token_short_id,
        };
        let mut guard = self.data.write().await;
        guard.audit_log.push_back(event);
        while guard.audit_log.len() > MAX_AUDIT_EVENTS {
            guard.audit_log.pop_front();
        }
    }
}
