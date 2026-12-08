import json
import math
import re
from collections import Counter
from typing import Any

from backend.app.db.database import db_session
from backend.app.services.gemini_client import GeminiService

TOKEN_RE = re.compile(r"[a-z0-9_./-]+")


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class KnowledgeBaseRAG:
    """Hybrid BM25/TF-IDF + optional Gemini vector retrieval over SQLite KB docs."""

    def __init__(self, gemini: GeminiService | None = None) -> None:
        self.gemini = gemini or GeminiService()

    def _normalize_category(self, category: str | None) -> str | None:
        if not category or category == "All":
            return None
        mapping = {
            "Runbooks": "Runbook",
            "Runbook": "Runbook",
            "Historical Tickets": "Historical Ticket",
            "Historical Ticket": "Historical Ticket",
            "System Docs": "System Doc",
            "System Doc": "System Doc",
        }
        return mapping.get(category, category)

    def search(
        self,
        query: str = "",
        category: str | None = None,
        top_k: int = 8,
    ) -> dict[str, Any]:
        norm_cat = self._normalize_category(category)
        with db_session() as conn:
            if norm_cat:
                rows = conn.execute(
                    "SELECT * FROM kb_documents WHERE category = ? ORDER BY used_in_count DESC",
                    (norm_cat,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM kb_documents ORDER BY used_in_count DESC"
                ).fetchall()

        docs = [dict(r) for r in rows]
        query_tokens = _tokenize(query)
        q_embed = self.gemini.embed_text(query) if (query.strip() and self.gemini.is_live) else None

        # Document frequency for IDF weighting
        doc_token_sets: list[Counter[str]] = []
        df: Counter[str] = Counter()
        for doc in docs:
            tags = " ".join(json.loads(doc.get("tags_json") or "[]"))
            steps_text = " ".join(
                f"{s.get('title', '')} {s.get('commands', '')}"
                for s in json.loads(doc.get("steps_json") or "[]")
            )
            corpus = f"{doc['doc_id']} {doc['title']} {doc['summary']} {tags} {steps_text}"
            tokens = Counter(_tokenize(corpus))
            doc_token_sets.append(tokens)
            for tok in tokens:
                df[tok] += 1

        n_docs = max(len(docs), 1)
        scored: list[dict[str, Any]] = []
        for idx, doc in enumerate(docs):
            tokens = doc_token_sets[idx]
            if not query_tokens:
                match_pct = min(98, 78 + doc["used_in_count"])
            else:
                raw_score = 0.0
                for qt in query_tokens:
                    if qt in tokens:
                        idf = math.log((n_docs + 1) / (df[qt] + 0.5)) + 1.0
                        tf = 1.0 + math.log(tokens[qt])
                        raw_score += tf * idf
                    else:
                        # Substring match bonus (e.g. prod-db matching prod-db-02)
                        for tok in tokens:
                            if qt in tok or tok in qt:
                                raw_score += 0.45
                                break

                if q_embed and doc.get("embedding_json"):
                    d_embed = json.loads(doc["embedding_json"])
                    raw_score += max(0.0, _cosine(q_embed, d_embed)) * 4.0

                max_possible = max(len(query_tokens) * 2.2, 1.0)
                ratio = min(1.0, raw_score / max_possible)
                match_pct = int(round(62 + ratio * 36)) if raw_score > 0 else 42

            item = {
                "doc_id": doc["doc_id"],
                "category": doc["category"],
                "title": doc["title"],
                "summary": doc["summary"],
                "owner": doc["owner"],
                "used_in_count": doc["used_in_count"],
                "updated_at": doc["updated_at"],
                "tags": json.loads(doc.get("tags_json") or "[]"),
                "steps": json.loads(doc.get("steps_json") or "[]"),
                "match_pct": match_pct,
                "matched_terms": [qt for qt in query_tokens if len(qt) >= 2],
            }
            if not query_tokens or match_pct >= 64:
                scored.append(item)

        scored.sort(key=lambda d: (d["match_pct"], d["used_in_count"]), reverse=True)
        results = scored[:top_k]
        if not results and docs:
            # Return top fallback docs if query had zero token hits
            results = [
                {
                    "doc_id": d["doc_id"],
                    "category": d["category"],
                    "title": d["title"],
                    "summary": d["summary"],
                    "owner": d["owner"],
                    "used_in_count": d["used_in_count"],
                    "updated_at": d["updated_at"],
                    "tags": json.loads(d.get("tags_json") or "[]"),
                    "steps": json.loads(d.get("steps_json") or "[]"),
                    "match_pct": 65,
                    "matched_terms": [],
                }
                for d in docs[:top_k]
            ]

        top_rel = f"{results[0]['match_pct']}%" if results else "0%"
        avg_match = round(sum(r["match_pct"] for r in results) / max(len(results), 1), 1) if results else 0.0
        return {
            "query": query,
            "category": category or "All",
            "total": len(results),
            "results": results,
            "metrics": {
                "engine": "Gemini + Hybrid BM25" if self.gemini.is_live else "Hybrid BM25",
                "top_k_relevance": top_rel,
                "grounded_rate": f"{avg_match}%",
                "indexed_docs": len(docs),
                "synced_label": "Live SQLite index",
            },
        }

    def create_document(
        self,
        *,
        category: str,
        title: str,
        summary: str,
        owner: str = "sre-core",
        tags: list[str] | None = None,
        steps: list[dict[str, Any]] | None = None,
        doc_id: str | None = None,
    ) -> dict[str, Any]:
        norm_cat = self._normalize_category(category) or "Runbook"
        if norm_cat not in ("Runbook", "Historical Ticket", "System Doc"):
            norm_cat = "Runbook"
        prefix = "RB" if norm_cat == "Runbook" else ("INC" if norm_cat == "Historical Ticket" else "SYS")
        with db_session() as conn:
            if doc_id and doc_id.strip():
                new_id = doc_id.strip()
            else:
                cnt = conn.execute("SELECT COUNT(*) FROM kb_documents").fetchone()[0]
                new_id = f"{prefix}-{200 + int(cnt) + 1}"
            tags_list = tags or [w for w in _tokenize(title)[:5]]
            steps_list = steps or [
                {"order": 1, "title": "1. Verify preconditions & read telemetry", "risk": "Low", "commands": "curl -s localhost:8000/api/telemetry | jq ."},
                {"order": 2, "title": "2. Apply documented remediation", "risk": "Medium", "commands": f"# Follow {new_id}: {title}"},
            ]
            emb = self.gemini.embed_text(f"{title}\n{summary}") if self.gemini.is_live else None
            conn.execute(
                """
                INSERT OR REPLACE INTO kb_documents (
                    doc_id, category, title, summary, owner, used_in_count, updated_at, tags_json, steps_json, embedding_json
                ) VALUES (?, ?, ?, ?, ?, 1, 'just now', ?, ?, ?)
                """,
                (new_id, norm_cat, title, summary, owner, json.dumps(tags_list), json.dumps(steps_list), json.dumps(emb) if emb else None),
            )
        return self.get_document(new_id) or {"doc_id": new_id, "category": norm_cat, "title": title, "summary": summary}

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        with db_session() as conn:
            row = conn.execute(
                "SELECT * FROM kb_documents WHERE doc_id = ?", (doc_id,)
            ).fetchone()
        if not row:
            return None
        doc = dict(row)
        return {
            "doc_id": doc["doc_id"],
            "category": doc["category"],
            "title": doc["title"],
            "summary": doc["summary"],
            "owner": doc["owner"],
            "used_in_count": doc["used_in_count"],
            "updated_at": doc["updated_at"],
            "tags": json.loads(doc.get("tags_json") or "[]"),
            "steps": json.loads(doc.get("steps_json") or "[]"),
        }
