// SPDX-License-Identifier: AGPL-3.0-only

//! Event row codecs and bounded SQLite FTS5 retrieval.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{
    ContentHash, Criticality, EventId, EventKind, RuntimeId, SessionEvent, SessionId, TurnId,
};
use rusqlite::{Connection, params};

use super::SqliteStore;

pub(super) fn event_id_to_sql(event_id: EventId) -> Result<i64, CoreError> {
    i64::try_from(event_id.0).map_err(|_| CoreError::Storage("event_id overflow".to_owned()))
}

pub(super) fn event_id_from_sql(raw: i64) -> Result<EventId, CoreError> {
    u64::try_from(raw)
        .map(EventId)
        .map_err(|_| CoreError::Storage("negative event_id in database".to_owned()))
}

pub(super) fn map_event_row(row: &rusqlite::Row<'_>) -> Result<SessionEvent, CoreError> {
    let raw_id: i64 = row
        .get(0)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let event_id = event_id_from_sql(raw_id)?;
    let session_id: String = row
        .get(1)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let turn_id: String = row
        .get(2)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let runtime_id: String = row
        .get(3)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let kind: String = row
        .get(4)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let criticality: String = row
        .get(5)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let content_hash: String = row
        .get(6)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let content: String = row
        .get(7)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let created_at_ms: i64 = row
        .get(8)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let model_id: Option<String> = row
        .get(9)
        .map_err(|err| CoreError::Storage(err.to_string()))?;

    Ok(SessionEvent {
        event_id,
        session_id: SessionId::new(session_id)?,
        turn_id: TurnId::new(turn_id)?,
        runtime_id: RuntimeId::new(runtime_id)?,
        model_id,
        kind: EventKind::parse(&kind)?,
        criticality: Criticality::parse(&criticality)?,
        content_hash: ContentHash::from_hex(content_hash)?,
        content,
        created_at_ms,
    })
}

impl SqliteStore {
    pub(super) fn search_events_fts(
        &self,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.search_events_on(&*self.lock_conn()?, session_id, query, limit, max_event_id)
    }

    /// Keeps the FTS candidate queries on one snapshot on a read-only worker.
    pub(crate) fn search_events_fts_snapshot(
        &self,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let mut conn = self.lock_conn()?;
        let read = conn
            .transaction()
            .map_err(|err| CoreError::storage("failed to begin FTS read snapshot", err))?;
        let matches = self.search_events_on(&read, session_id, query, limit, max_event_id)?;
        read.commit()
            .map_err(|err| CoreError::storage("failed to close FTS read snapshot", err))?;
        Ok(matches)
    }

    fn search_events_on(
        &self,
        conn: &Connection,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let Some((strict_query, broad_query)) = build_fts5_queries(query) else {
            return Ok(Vec::new());
        };
        if limit == 0 {
            return Ok(Vec::new());
        }

        let candidate_cap = i64::try_from(limit.saturating_mul(4).clamp(10, 40))
            .map_err(|_| CoreError::Storage("search limit overflow".to_owned()))?;
        let max_id_bound = match max_event_id {
            Some(id) => Some(
                i64::try_from(id.0)
                    .map_err(|_| CoreError::Storage("max_event_id overflow".to_owned()))?,
            ),
            None => None,
        };

        let max_session_event_id = if self.retrieval_boosts {
            Some(
                conn.query_row(
                    "SELECT COALESCE(MAX(event_id), 1) FROM session_events WHERE session_id = ?1",
                    params![session_id.as_str()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|err| CoreError::Storage(err.to_string()))?
                .max(1) as f64,
            )
        } else {
            None
        };

        let mut candidates: std::collections::HashMap<u64, (SessionEvent, f64)> =
            std::collections::HashMap::new();

        if let Some(strict) = &strict_query {
            collect_fts5_candidates(
                conn,
                &Fts5CandidateQuery {
                    session_id,
                    fts_match: strict,
                    max_id_bound,
                    candidate_cap,
                    max_session_event_id,
                    strict_bonus: 0.60,
                },
                &mut candidates,
            )?;
        }

        collect_fts5_candidates(
            conn,
            &Fts5CandidateQuery {
                session_id,
                fts_match: &broad_query,
                max_id_bound,
                candidate_cap,
                max_session_event_id,
                strict_bonus: 0.0,
            },
            &mut candidates,
        )?;

        let mut ranked: Vec<(SessionEvent, f64)> = candidates.into_values().collect();
        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| b.0.event_id.0.cmp(&a.0.event_id.0))
        });
        ranked.truncate(limit);
        Ok(ranked.into_iter().map(|(ev, _)| ev).collect())
    }
}

struct Fts5CandidateQuery<'a> {
    session_id: &'a SessionId,
    fts_match: &'a str,
    max_id_bound: Option<i64>,
    candidate_cap: i64,
    max_session_event_id: Option<f64>,
    strict_bonus: f64,
}

const FTS5_CANDIDATES_BOUNDED_SQL: &str =
    "SELECT e.event_id, e.session_id, e.turn_id, e.runtime_id, e.kind,
            e.criticality, e.content_hash, e.content, e.created_at_ms, e.model_id,
            bm25(session_events_fts, 1.0, 0.0) AS bm25_score
     FROM session_events_fts f
     INNER JOIN session_events e ON e.event_id = f.rowid
     WHERE e.session_id = ?1
       AND session_events_fts MATCH ?2
       AND e.event_id <= ?3
       AND e.kind NOT IN ('handoff', 'permission_decision')
     ORDER BY bm25_score ASC
     LIMIT ?4";

const FTS5_CANDIDATES_UNBOUNDED_SQL: &str =
    "SELECT e.event_id, e.session_id, e.turn_id, e.runtime_id, e.kind,
            e.criticality, e.content_hash, e.content, e.created_at_ms, e.model_id,
            bm25(session_events_fts, 1.0, 0.0) AS bm25_score
     FROM session_events_fts f
     INNER JOIN session_events e ON e.event_id = f.rowid
     WHERE e.session_id = ?1
       AND session_events_fts MATCH ?2
       AND e.kind NOT IN ('handoff', 'permission_decision')
     ORDER BY bm25_score ASC
     LIMIT ?3";

fn collect_fts5_candidates(
    conn: &Connection,
    query: &Fts5CandidateQuery<'_>,
    out: &mut std::collections::HashMap<u64, (SessionEvent, f64)>,
) -> Result<(), CoreError> {
    let scoped_fts_match = format!(
        "session_id : \"{}\" AND content : ({})",
        query.session_id.as_str().replace('"', "\"\""),
        query.fts_match
    );
    let sql = if query.max_id_bound.is_some() {
        FTS5_CANDIDATES_BOUNDED_SQL
    } else {
        FTS5_CANDIDATES_UNBOUNDED_SQL
    };

    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|err| CoreError::storage("failed to prepare fts5 query", err))?;

    let mut rows = match query.max_id_bound {
        Some(max_id) => stmt.query(params![
            query.session_id.as_str(),
            scoped_fts_match,
            max_id,
            query.candidate_cap
        ]),
        None => stmt.query(params![
            query.session_id.as_str(),
            scoped_fts_match,
            query.candidate_cap
        ]),
    }
    .map_err(|err| CoreError::storage("fts5 query failed", err))?;

    while let Some(row) = rows
        .next()
        .map_err(|err| CoreError::storage("failed to read fts5 row", err))?
    {
        let ev = map_event_row(row)?;
        let raw_bm25: f64 = row
            .get(10)
            .map_err(|err| CoreError::storage("failed to read bm25 score", err))?;
        // SQLite FTS5 bm25() returns negative scores where more negative = stronger relevance.
        let bm25_relevance = (-raw_bm25).max(0.0);
        let score = query
            .max_session_event_id
            .map_or(bm25_relevance, |max_session_event_id| {
                let recency_bonus =
                    ((ev.event_id.0 as f64) / max_session_event_id).clamp(0.0, 1.0) * 0.45;
                let criticality_bonus = match ev.criticality {
                    Criticality::Critical => 0.35,
                    Criticality::Compressible => 0.0,
                };
                let kind_bonus = match ev.kind {
                    EventKind::WorkspaceDiff | EventKind::ToolResult => 0.25,
                    EventKind::UserPrompt => 0.20,
                    EventKind::ToolCall => 0.05,
                    _ => 0.0,
                };
                bm25_relevance + query.strict_bonus + recency_bonus + criticality_bonus + kind_bonus
            });

        out.entry(ev.event_id.0)
            .and_modify(|(_, existing_score)| {
                if score > *existing_score {
                    *existing_score = score;
                }
            })
            .or_insert((ev, score));
    }
    Ok(())
}

/// Extracts high-signal Spanish/English + technical FTS5 queries from raw
/// user prompt text, removing stop-words and prioritizing error codes,
/// file paths, `snake_case`/`CamelCase` symbols, and domain terms over
/// filler words.
///
/// Returns `(strict_and_query, broad_or_query)`.
fn build_fts5_queries(raw: &str) -> Option<(Option<String>, String)> {
    let mut scored: Vec<(u8, usize, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut position = 0usize;

    let mut push_term = |term: &str, tier: u8, pos: usize| {
        let lower = term.to_ascii_lowercase();
        if term.chars().count() < 2 || is_retrieval_stop_word(&lower) {
            return;
        }
        if seen.insert(lower) {
            scored.push((tier, pos, term.to_owned()));
        }
    };

    for raw_word in raw.split_whitespace() {
        let trimmed = raw_word.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '_' && c != '-' && c != '/' && c != '.' && c != ':'
        });
        if trimmed.is_empty() {
            continue;
        }
        let is_high_signal_raw = is_technical_anchor(trimmed);

        // Extract individual alphanumeric/underscore sub-tokens safe for FTS5 matching.
        for sub in trimmed.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if sub.is_empty() {
                continue;
            }
            let tier = if is_high_signal_raw || is_technical_anchor(sub) {
                3
            } else if sub.chars().count() >= 5 {
                2
            } else {
                1
            };
            push_term(sub, tier, position);
            position = position.saturating_add(1);
        }
    }

    if scored.is_empty() {
        return None;
    }

    // Sort highest signal tier first, preserving prompt order within the same tier.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(12);

    let quote = |t: &str| {
        let escaped = t.replace('"', "\"\"");
        format!("\"{escaped}\"")
    };

    let high_signal: Vec<String> = scored
        .iter()
        .filter(|(tier, _, _)| *tier >= 2)
        .take(3)
        .map(|(_, _, term)| quote(term))
        .collect();
    let strict_query = if high_signal.len() >= 2 {
        Some(high_signal.join(" AND "))
    } else {
        None
    };

    let broad_query = scored
        .iter()
        .map(|(_, _, term)| quote(term))
        .collect::<Vec<_>>()
        .join(" OR ");

    Some((strict_query, broad_query))
}

fn is_technical_anchor(token: &str) -> bool {
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_upper_inside = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    let all_upper_acronym =
        token.len() >= 2 && token.chars().all(|c| c.is_ascii_uppercase() || c == '_');
    token.contains('_')
        || token.contains("::")
        || token.contains('/')
        || token.ends_with(".rs")
        || token.ends_with(".toml")
        || token.ends_with(".db")
        || token.ends_with(".md")
        || has_digit
        || has_upper_inside
        || all_upper_acronym
}

fn is_retrieval_stop_word(lower: &str) -> bool {
    matches!(
        lower,
        // Spanish stop-words & conversational filler
        "el" | "la"
            | "los"
            | "las"
            | "un"
            | "una"
            | "unos"
            | "unas"
            | "de"
            | "del"
            | "al"
            | "en"
            | "por"
            | "para"
            | "con"
            | "sin"
            | "que"
            | "qué"
            | "como"
            | "cómo"
            | "pero"
            | "mas"
            | "más"
            | "muy"
            | "este"
            | "esta"
            | "estos"
            | "estas"
            | "ese"
            | "esa"
            | "esos"
            | "esas"
            | "eso"
            | "esto"
            | "su"
            | "sus"
            | "se"
            | "lo"
            | "le"
            | "les"
            | "ya"
            | "si"
            | "sí"
            | "no"
            | "me"
            | "mi"
            | "tu"
            | "nos"
            | "porfa"
            | "favor"
            | "puedes"
            | "puede"
            | "quiero"
            | "necesito"
            | "sobre"
            | "desde"
            | "hacia"
            | "donde"
            | "dónde"
            | "cuando"
            | "cuándo"
            | "tambien"
            | "también"
            | "ademas"
            | "además"
            | "entonces"
            | "hay"
            | "son"
            | "fue"
            | "ser"
            | "esta_es"
            // English stop-words & conversational filler
            | "the"
            | "an"
            | "of"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "with"
            | "by"
            | "from"
            | "as"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "being"
            | "have"
            | "has"
            | "had"
            | "do"
            | "does"
            | "did"
            | "that"
            | "this"
            | "these"
            | "those"
            | "it"
            | "its"
            | "and"
            | "or"
            | "but"
            | "so"
            | "if"
            | "can"
            | "could"
            | "would"
            | "should"
            | "will"
            | "please"
            | "about"
            | "into"
            | "what"
            | "when"
            | "where"
            | "which"
            | "who"
            | "how"
            | "why"
            | "there"
            | "their"
            | "then"
            | "than"
            | "also"
            | "just"
            | "very"
            | "more"
            | "some"
            | "any"
            | "all"
            | "your"
            | "our"
            | "we"
            | "you"
            | "they"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_fts_syntax_is_tokenized_as_search_terms() -> Result<(), Box<dyn std::error::Error>> {
        for input in ["\"", "*", ":", "\"(*):"] {
            assert!(build_fts5_queries(input).is_none(), "{input}");
        }
        for (input, term) in [
            ("\"needle", "needle"),
            ("NEAR(needle haystack, 2)", "NEAR"),
            ("needle*", "needle"),
            ("content:needle", "content"),
            ("needle AND OR NOT haystack", "needle"),
        ] {
            let (strict, broad) = build_fts5_queries(input).ok_or("missing MATCH expression")?;
            assert!(broad.contains(&format!("\"{term}\"")), "{broad}");
            for (expression, separator) in [(Some(broad), " OR "), (strict, " AND ")] {
                for token in expression.iter().flat_map(|query| query.split(separator)) {
                    let term = token
                        .strip_prefix('"')
                        .and_then(|text| text.strip_suffix('"'))
                        .ok_or("unquoted search term")?;
                    assert!(
                        term.chars().all(|c| c.is_alphanumeric() || c == '_'),
                        "{token}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fts5_candidate_queries_use_virtual_index_and_indexed_event_lookup()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        conn.execute_batch(
            "INSERT INTO sessions (session_id, created_at_ms, updated_at_ms)
             VALUES ('sess-1', 1, 1), ('sess-2', 1, 1);
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2048)
             INSERT INTO session_events
                 (session_id, turn_id, runtime_id, kind, criticality, content_hash, content, created_at_ms)
             SELECT CASE WHEN i%2=0 THEN 'sess-1' ELSE 'sess-2' END,
                    'turn-1', 'codex', 'assistant_message', 'compressible',
                    printf('%064x', i),
                    CASE WHEN i=500 THEN 'needle target event' ELSE 'routine log output ' || i END,
                    i
             FROM n;
             ANALYZE;",
        )?;
        let match_expr = "session_id : \"sess-1\" AND content : (\"needle\")";
        for (sql, bindings) in [
            (
                FTS5_CANDIDATES_BOUNDED_SQL,
                params!["sess-1", match_expr, 1000_i64, 20_i64],
            ),
            (
                FTS5_CANDIDATES_UNBOUNDED_SQL,
                params!["sess-1", match_expr, 20_i64],
            ),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                .query_map(bindings, |row| row.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(plan[0].contains("SCAN f VIRTUAL TABLE INDEX"), "{plan:?}");
            assert!(
                plan.iter().any(|step| {
                    step.contains("SEARCH e USING INTEGER PRIMARY KEY")
                        || step.contains("SEARCH e USING INDEX idx_session_events_session_id")
                }),
                "{plan:?}"
            );
            assert!(!plan.iter().any(|step| step.contains("SCAN e")), "{plan:?}");
        }
        Ok(())
    }
}
