from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Iterable

from .db_repository import TgStateRepository, repository


def _json_default(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "to_dict"):
        try:
            return value.to_dict()
        except Exception:
            pass
    if isinstance(value, Path):
        return str(value)
    try:
        return value.isoformat()
    except Exception:
        return str(value)


def json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=_json_default)


def entity_key(entity: Any) -> str:
    """Return a stable Telegram peer key (`user:`, `group:`, `channel:`)."""
    if entity is None:
        return ""
    cls = entity.__class__.__name__
    peer_id = 0
    for attr in ("id", "user_id", "chat_id", "channel_id"):
        try:
            peer_id = int(getattr(entity, attr, 0) or 0)
        except Exception:
            peer_id = 0
        if peer_id:
            break
    if cls in {"PeerUser", "InputPeerUser", "User"}:
        return f"user:{peer_id}" if peer_id else ""
    if cls in {"PeerChat", "InputPeerChat", "Chat"}:
        return f"group:{peer_id}" if peer_id else ""
    if cls in {"PeerChannel", "InputPeerChannel", "Channel"}:
        kind = "group" if bool(getattr(entity, "megagroup", False) or getattr(entity, "gigagroup", False)) else "channel"
        return f"{kind}:{peer_id}" if peer_id else ""
    if isinstance(entity, str):
        text = entity.strip()
        if ":" in text:
            return text
    return ""


def peer_id_from_key(key: str) -> int | None:
    try:
        return int(str(key).split(":", 1)[1])
    except Exception:
        return None


def kind_from_key(key: str) -> str:
    head = str(key or "").split(":", 1)[0].strip().lower()
    return head if head in {"user", "group", "channel"} else "unknown"


class OsintStore:
    def __init__(self, repo: TgStateRepository | None = None) -> None:
        self.repo = repo or repository()

    def connect(self) -> sqlite3.Connection:
        return self.repo.connect()

    def upsert_entity(
        self,
        *,
        session_name: str,
        key: str,
        peer_id: int | None = None,
        kind: str = "unknown",
        username: str = "",
        title: str = "",
        source_tags: Iterable[str] = (),
        raw: Any = None,
    ) -> dict[str, Any]:
        session_name = str(session_name or "").strip()
        key = str(key or "").strip()
        if not session_name or not key:
            raise ValueError("session_name and entity key are required")
        tags = sorted({str(x).strip() for x in source_tags if str(x).strip()})
        normalized_kind = str(kind or kind_from_key(key) or "unknown").strip().lower()
        if normalized_kind not in {"user", "group", "channel", "unknown"}:
            normalized_kind = "unknown"
        raw_json = json_dumps(raw if raw is not None else {})
        with self.connect() as con:
            old = con.execute(
                "SELECT source_tags FROM tg_osint_entities WHERE session_name=? AND entity_key=?",
                (session_name, key),
            ).fetchone()
            if old is not None:
                try:
                    tags = sorted(set(tags) | set(json.loads(str(old["source_tags"] or "[]"))))
                except Exception:
                    pass
            con.execute(
                """
                INSERT INTO tg_osint_entities(
                    session_name, entity_key, peer_id, kind, username, title, source_tags, raw_json
                ) VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(session_name, entity_key) DO UPDATE SET
                    peer_id=COALESCE(excluded.peer_id, tg_osint_entities.peer_id),
                    kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_osint_entities.kind END,
                    username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_osint_entities.username END,
                    title=CASE WHEN excluded.title!='' THEN excluded.title ELSE tg_osint_entities.title END,
                    source_tags=excluded.source_tags,
                    raw_json=CASE WHEN excluded.raw_json!='{}' THEN excluded.raw_json ELSE tg_osint_entities.raw_json END,
                    last_seen_at=datetime('now')
                """,
                (session_name, key, peer_id, normalized_kind, str(username or ""), str(title or ""), json_dumps(tags), raw_json),
            )
            row = con.execute(
                "SELECT * FROM tg_osint_entities WHERE session_name=? AND entity_key=?",
                (session_name, key),
            ).fetchone()
        return dict(row) if row is not None else {}

    def add_edge(
        self,
        *,
        session_name: str,
        source_key: str,
        target_key: str,
        relation: str,
        evidence_type: str = "",
        evidence_ref: str = "",
        evidence_text: str = "",
        confidence: float = 1.0,
        depth: int = 0,
        scanner_run_id: int | None = None,
    ) -> None:
        session_name = str(session_name or "").strip()
        source_key = str(source_key or "").strip()
        target_key = str(target_key or "").strip()
        relation = str(relation or "").strip()[:80]
        if not session_name or not source_key or not target_key or not relation:
            return
        conf = max(0.0, min(1.0, float(confidence or 0.0)))
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_osint_edges(
                    session_name, source_key, target_key, relation, evidence_type,
                    evidence_ref, evidence_text, confidence, depth, scanner_run_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(session_name, source_key, target_key, relation, evidence_type, evidence_ref)
                DO UPDATE SET
                    evidence_text=CASE WHEN excluded.evidence_text!='' THEN excluded.evidence_text ELSE tg_osint_edges.evidence_text END,
                    confidence=MAX(tg_osint_edges.confidence, excluded.confidence),
                    depth=MIN(tg_osint_edges.depth, excluded.depth),
                    scanner_run_id=COALESCE(excluded.scanner_run_id, tg_osint_edges.scanner_run_id),
                    updated_at=datetime('now')
                """,
                (
                    session_name, source_key, target_key, relation, str(evidence_type or "")[:80],
                    str(evidence_ref or "")[:500], str(evidence_text or "")[:2000], conf,
                    max(0, int(depth or 0)), scanner_run_id,
                ),
            )

    def save_gift_lookup(self, *, session_name: str, peer_key: str, mode: str, result: dict[str, Any]) -> None:
        gifts = list(result.get("gifts") or [])
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_osint_gift_cache(session_name,peer_key,mode,total_count,loaded_count,result_json,updated_at)
                VALUES(?,?,?,?,?,?,datetime('now'))
                ON CONFLICT(session_name,peer_key,mode) DO UPDATE SET
                    total_count=excluded.total_count, loaded_count=excluded.loaded_count,
                    result_json=excluded.result_json, updated_at=datetime('now')
                """,
                (
                    session_name, peer_key, mode,
                    int(result.get("total_count") or 0), int(result.get("loaded_count") or len(gifts)),
                    json_dumps(result),
                ),
            )
            for gift in gifts:
                con.execute(
                    """
                    INSERT INTO tg_osint_gifts(
                        session_name, owner_key, saved_id, gift_id, gift_type, title, received_at,
                        sender_key, sender_hidden, sender_username, sender_name, message,
                        stars, convert_stars, upgrade_stars, transfer_stars, limited, collectible,
                        unique_number, slug, pinned, unsaved, collection_ids, raw_json, fetched_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))
                    ON CONFLICT(session_name, owner_key, saved_id, gift_id, received_at, sender_key)
                    DO UPDATE SET
                        title=excluded.title, sender_hidden=excluded.sender_hidden,
                        sender_username=excluded.sender_username, sender_name=excluded.sender_name,
                        message=excluded.message, stars=excluded.stars, convert_stars=excluded.convert_stars,
                        upgrade_stars=excluded.upgrade_stars, transfer_stars=excluded.transfer_stars,
                        limited=excluded.limited, collectible=excluded.collectible,
                        unique_number=excluded.unique_number, slug=excluded.slug,
                        pinned=excluded.pinned, unsaved=excluded.unsaved,
                        collection_ids=excluded.collection_ids, raw_json=excluded.raw_json,
                        fetched_at=datetime('now')
                    """,
                    (
                        session_name, peer_key, str(gift.get("saved_id") or ""), str(gift.get("gift_id") or ""),
                        str(gift.get("type") or ""), str(gift.get("title") or ""), str(gift.get("received_at") or ""),
                        str(gift.get("sender_key") or ""), 1 if gift.get("sender_hidden") else 0,
                        str(gift.get("sender_username") or ""), str(gift.get("sender_name") or ""),
                        str(gift.get("message") or ""), gift.get("stars"), gift.get("convert_stars"),
                        gift.get("upgrade_stars"), gift.get("transfer_stars"), 1 if gift.get("limited") else 0,
                        1 if gift.get("collectible") else 0, gift.get("unique_number"), str(gift.get("slug") or ""),
                        1 if gift.get("pinned") else 0, 1 if gift.get("unsaved") else 0,
                        json_dumps(gift.get("collection_ids") or []), json_dumps(gift.get("raw") or {}),
                    ),
                )

    def cached_gift_lookup(self, *, session_name: str, peer_key: str, mode: str, ttl_sec: int = 180) -> dict[str, Any] | None:
        with self.connect() as con:
            row = con.execute(
                """
                SELECT result_json,
                       CAST((julianday('now')-julianday(updated_at))*86400 AS INTEGER) AS age_sec
                FROM tg_osint_gift_cache WHERE session_name=? AND peer_key=? AND mode=?
                """,
                (session_name, peer_key, mode),
            ).fetchone()
        if row is None or int(row["age_sec"] or 10**9) > max(0, int(ttl_sec)):
            return None
        try:
            data = json.loads(str(row["result_json"] or "{}"))
            data["cached"] = True
            return data
        except Exception:
            return None

    def index_message(self, *, session_name: str, chat_key: str, message_id: int, author_key: str = "", message_date: str = "", text: str = "", has_media: bool = False, raw: Any = None) -> None:
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_osint_messages(session_name,chat_key,message_id,author_key,message_date,text,has_media,raw_json,indexed_at)
                VALUES(?,?,?,?,?,?,?,?,datetime('now'))
                ON CONFLICT(session_name,chat_key,message_id) DO UPDATE SET
                    author_key=excluded.author_key, message_date=excluded.message_date,
                    text=excluded.text, has_media=excluded.has_media, raw_json=excluded.raw_json,
                    indexed_at=datetime('now')
                """,
                (session_name, chat_key, int(message_id), author_key, message_date, text, 1 if has_media else 0, json_dumps(raw or {})),
            )

    def add_media(self, *, session_name: str, sha256: str, dhash: str = "", source_entity_key: str = "", message_id: int | None = None, file_path: str = "", file_name: str = "", mime: str = "", size_bytes: int = 0) -> None:
        if not sha256:
            return
        with self.connect() as con:
            con.execute(
                """
                INSERT OR IGNORE INTO tg_osint_media(
                    session_name,sha256,dhash,source_entity_key,message_id,file_path,file_name,mime,size_bytes
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (session_name, sha256.lower(), dhash.lower(), source_entity_key, message_id, file_path, file_name, mime, max(0, int(size_bytes or 0))),
            )

    @staticmethod
    def _target_row_key(row: sqlite3.Row | dict[str, Any] | None) -> str:
        """Convert a catalog/scanner target row into the OSINT entity-key format.

        Scanner stores both the raw Telegram entity id (``chat_id``) and a
        Telethon marked reference (``target_ref``).  Older databases may only
        have one of them, so the conversion deliberately accepts both.
        """
        if row is None:
            return ""
        try:
            kind = str(row["kind"] or "unknown").strip().lower()
        except Exception:
            kind = "unknown"
        if kind not in {"user", "group", "channel"}:
            kind = "unknown"

        def raw_id(value: Any, known_kind: str) -> tuple[str, int] | None:
            try:
                num = int(value or 0)
            except Exception:
                return None
            if not num:
                return None
            if known_kind in {"user", "group", "channel"}:
                if num < 0:
                    if num <= -1_000_000_000_000:
                        num = abs(num) - 1_000_000_000_000
                    else:
                        num = abs(num)
                return known_kind, num
            if num <= -1_000_000_000_000:
                return "channel", abs(num) - 1_000_000_000_000
            if num < 0:
                return "group", abs(num)
            return "user", num

        try:
            converted = raw_id(row["chat_id"], kind)
        except Exception:
            converted = None
        if converted is None:
            try:
                converted = raw_id(row["target_ref"], kind)
            except Exception:
                converted = None
        if converted is None:
            return ""
        resolved_kind, peer_id = converted
        return f"{resolved_kind}:{peer_id}" if peer_id > 0 else ""

    def repair_relations(self, *, session_name: str = "") -> dict[str, int]:
        """Backfill semantic edges from data already present in the local DB.

        Earlier v8 builds could contain hundreds of OSINT entities while the
        relation table was still empty (for example after upgrading an existing
        Scanner catalogue).  This routine is idempotent: it only inserts missing
        summary/evidence edges and therefore is safe to run whenever the graph is
        opened.
        """
        session_name = str(session_name or "").strip()
        inserted = 0
        scanner_inserted = 0
        message_inserted = 0
        gift_inserted = 0
        with self.connect() as con:
            session_sql = " AND session_name=?" if session_name else ""
            session_params: tuple[Any, ...] = (session_name,) if session_name else ()

            # Corpus rows already know author -> chat.  Use a pair-level evidence
            # ref for repair so a large corpus does not create thousands of
            # duplicate visual lines for the same semantic relationship.
            before = con.total_changes
            con.execute(
                """
                INSERT OR IGNORE INTO tg_osint_edges(
                    session_name,source_key,target_key,relation,evidence_type,evidence_ref,
                    evidence_text,confidence,depth,scanner_run_id
                )
                SELECT DISTINCT session_name,author_key,chat_key,'authored_in',
                    'telegram_message_index','corpus_backfill','Indexed message author',1.0,0,NULL
                FROM tg_osint_messages
                WHERE author_key!='' AND chat_key!='' AND author_key!=chat_key
                """ + session_sql,
                session_params,
            )
            message_inserted += con.total_changes - before

            # Gift rows are similarly sufficient to reconstruct visible sender ->
            # recipient edges. Hidden senders never have a sender_key here.
            before = con.total_changes
            con.execute(
                """
                INSERT OR IGNORE INTO tg_osint_edges(
                    session_name,source_key,target_key,relation,evidence_type,evidence_ref,
                    evidence_text,confidence,depth,scanner_run_id
                )
                SELECT session_name,sender_key,owner_key,'gift_sent','telegram_gift_index',
                    CASE WHEN saved_id!='' THEN 'gift:'||saved_id ELSE 'gift:'||gift_id END,
                    title,1.0,0,NULL
                FROM tg_osint_gifts
                WHERE sender_hidden=0 AND sender_key!='' AND owner_key!='' AND sender_key!=owner_key
                """ + session_sql,
                session_params,
            )
            gift_inserted += con.total_changes - before

            # Scanner provenance is the richest repair source because it records
            # the parent and the discovery method.  Resolve marked Telegram refs
            # through tg_targets, then recreate exactly the semantic direction
            # used by the current Scanner implementation.
            target_where = " WHERE session_name=?" if session_name else ""
            target_rows = con.execute(
                """SELECT session_name,target_ref,chat_id,chat_title,username,kind,source,
                          discovered_from,discovered_via,discovered_depth,last_scanner_run_id
                   FROM tg_targets""" + target_where,
                ((session_name,) if session_name else ()),
            ).fetchall()
            targets: dict[tuple[str, str], sqlite3.Row] = {
                (str(row["session_name"] or ""), str(row["target_ref"] or "")): row for row in target_rows
            }
            targets_by_username: dict[tuple[str, str], sqlite3.Row] = {}
            for row in target_rows:
                username = str(row["username"] or "").strip().lstrip("@").lower()
                if username:
                    targets_by_username[(str(row["session_name"] or ""), username)] = row
            entity_usernames: dict[tuple[str, str], str] = {}
            entity_where = " WHERE session_name=?" if session_name else ""
            for row in con.execute(
                "SELECT session_name,entity_key,username FROM tg_osint_entities" + entity_where,
                ((session_name,) if session_name else ()),
            ).fetchall():
                username = str(row["username"] or "").strip().lstrip("@").lower()
                if username:
                    entity_usernames[(str(row["session_name"] or ""), username)] = str(row["entity_key"] or "")

            def _username_from_ref(value: str) -> str:
                text = str(value or "").strip()
                if not text:
                    return ""
                text = text.split("?", 1)[0].split("#", 1)[0].rstrip("/")
                if "t.me/" in text.lower():
                    text = text.rsplit("/", 1)[-1]
                return text.lstrip("@").strip().lower() if not text.lstrip("-").isdigit() else ""

            def _row_for_ref(sess: str, ref: str) -> sqlite3.Row | None:
                row = targets.get((sess, str(ref or "").strip()))
                if row is not None:
                    return row
                username = _username_from_ref(ref)
                return targets_by_username.get((sess, username)) if username else None

            def _key_for_ref(sess: str, ref: str, row: sqlite3.Row | None = None, *, kind: str = "unknown", chat_id: Any = None) -> str:
                key = self._target_row_key(row)
                if key:
                    return key
                key = self._target_row_key({"kind": kind, "chat_id": chat_id, "target_ref": ref})
                if key:
                    return key
                username = _username_from_ref(ref)
                return entity_usernames.get((sess, username), "") if username else ""

            findings_where = " WHERE found_ref!='' AND (parent_ref!='' OR depth<=1)" + (" AND session_name=?" if session_name else "")
            try:
                findings = con.execute(
                    """
                    SELECT id,run_id,session_name,source_target,parent_ref,found_ref,chat_id,title,username,kind,
                           depth,discovery_method,evidence_ref,via
                    FROM tg_scan_findings
                    """ + findings_where + " ORDER BY id DESC LIMIT 100000",
                    ((session_name,) if session_name else ()),
                ).fetchall()
            except sqlite3.Error:
                findings = []

            for finding in findings:
                sess = str(finding["session_name"] or "")
                depth = max(0, int(finding["depth"] or 0))
                parent_ref = str(finding["parent_ref"] or "").strip()
                if not parent_ref and depth <= 1:
                    parent_ref = str(finding["source_target"] or "").strip()
                found_ref = str(finding["found_ref"] or "").strip()
                parent_row = _row_for_ref(sess, parent_ref)
                target_row = _row_for_ref(sess, found_ref)
                parent_key = _key_for_ref(sess, parent_ref, parent_row)
                target_key = _key_for_ref(
                    sess, found_ref, target_row,
                    kind=str(finding["kind"] or "unknown"), chat_id=finding["chat_id"],
                )
                if not parent_key or not target_key or parent_key == target_key:
                    continue

                method = str(finding["discovery_method"] or "message").strip().lower()
                if method == "gift":
                    source_key, dest_key, relation, evidence_type = target_key, parent_key, "gift_sent", "telegram_gift"
                elif method == "profile_channel":
                    source_key, dest_key, relation, evidence_type = parent_key, target_key, "profile_channel", "telegram_user_full"
                else:
                    source_key, dest_key, relation, evidence_type = parent_key, target_key, "referenced", "telegram_message"
                evidence_ref = str(finding["evidence_ref"] or "").strip() or f"scanner_finding:{int(finding['id'])}"
                evidence_text = str(finding["via"] or "")[:2000]
                before = con.total_changes
                con.execute(
                    """
                    INSERT OR IGNORE INTO tg_osint_edges(
                        session_name,source_key,target_key,relation,evidence_type,evidence_ref,
                        evidence_text,confidence,depth,scanner_run_id
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        sess, source_key, dest_key, relation, evidence_type, evidence_ref, evidence_text,
                        1.0, depth, finding["run_id"],
                    ),
                )
                scanner_inserted += con.total_changes - before

                # Older scanner catalogues may not yet have a matching OSINT
                # entity row. Seed it from tg_targets so the repaired edge can be
                # rendered immediately without a network rescan.
                for row, key, extra_tag in ((parent_row, parent_key, "scanner_parent"), (target_row, target_key, "scanner")):
                    if row is None or not key:
                        continue
                    try:
                        tags = ["scanner_backfill", extra_tag]
                        con.execute(
                            """
                            INSERT INTO tg_osint_entities(
                                session_name,entity_key,peer_id,kind,username,title,source_tags,raw_json
                            ) VALUES(?,?,?,?,?,?,?, '{}')
                            ON CONFLICT(session_name,entity_key) DO UPDATE SET
                                peer_id=COALESCE(tg_osint_entities.peer_id,excluded.peer_id),
                                kind=CASE WHEN tg_osint_entities.kind='unknown' THEN excluded.kind ELSE tg_osint_entities.kind END,
                                username=CASE WHEN tg_osint_entities.username='' THEN excluded.username ELSE tg_osint_entities.username END,
                                title=CASE WHEN tg_osint_entities.title='' THEN excluded.title ELSE tg_osint_entities.title END
                            """,
                            (
                                sess, key, peer_id_from_key(key), kind_from_key(key),
                                str(row["username"] or ""), str(row["chat_title"] or ""), json_dumps(tags),
                            ),
                        )
                    except Exception:
                        pass

            # Very old scanner records predate parent_ref.  tg_targets still keeps
            # the root discovery source and depth, so depth-1 findings can be
            # restored without guessing any intermediate relationship.
            for row in target_rows:
                try:
                    if int(row["discovered_depth"] or 0) != 1:
                        continue
                except Exception:
                    continue
                sess = str(row["session_name"] or "")
                source_ref = str(row["discovered_from"] or "").strip()
                target_ref = str(row["target_ref"] or "").strip()
                if not source_ref or not target_ref:
                    continue
                source_row = _row_for_ref(sess, source_ref)
                source_key = _key_for_ref(sess, source_ref, source_row)
                target_key = self._target_row_key(row)
                if not source_key or not target_key or source_key == target_key:
                    continue
                via = str(row["discovered_via"] or "").strip()
                method = via.split(":", 1)[0].strip().lower() if ":" in via else "message"
                if method == "gift":
                    edge_source, edge_target, relation, evidence_type = target_key, source_key, "gift_sent", "scanner_catalog"
                elif method == "profile_channel":
                    edge_source, edge_target, relation, evidence_type = source_key, target_key, "profile_channel", "scanner_catalog"
                else:
                    edge_source, edge_target, relation, evidence_type = source_key, target_key, "referenced", "scanner_catalog"
                before = con.total_changes
                con.execute(
                    """
                    INSERT OR IGNORE INTO tg_osint_edges(
                        session_name,source_key,target_key,relation,evidence_type,evidence_ref,
                        evidence_text,confidence,depth,scanner_run_id
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        sess, edge_source, edge_target, relation, evidence_type,
                        f"catalog:{target_ref}", via[:2000], 1.0, 1, row["last_scanner_run_id"],
                    ),
                )
                scanner_inserted += con.total_changes - before

            inserted = message_inserted + gift_inserted + scanner_inserted
        return {
            "inserted": int(inserted),
            "scanner": int(scanner_inserted),
            "messages": int(message_inserted),
            "gifts": int(gift_inserted),
        }

    def graph(self, *, session_name: str = "", limit_nodes: int = 1500, limit_edges: int = 5000, repair: bool = True) -> dict[str, Any]:
        """Return a connectivity-preserving graph.

        The old implementation independently truncated the newest nodes and the
        newest edges.  The frontend then truncated nodes a second time, so it was
        perfectly possible to receive thousands of valid edges but render zero
        of them because one endpoint was outside the visible node slice.  This
        method selects semantic edges first, keeps both endpoints, and only then
        fills the remaining node budget with recent isolated entities.
        """
        session_name = str(session_name or "").strip()
        node_limit = max(1, min(5000, int(limit_nodes or 1500)))
        edge_limit = max(1, min(20000, int(limit_edges or 5000)))
        repaired = {"inserted": 0, "scanner": 0, "messages": 0, "gifts": 0}
        params: tuple[Any, ...] = (session_name,) if session_name else ()
        where = " WHERE session_name=?" if session_name else ""
        if repair:
            # Automatic repair is intentionally conservative.  It is primarily
            # for upgraded databases that have provenance/entities but *zero*
            # relation rows. Existing graphs are left untouched; the normal live
            # Scanner/Indexer continues adding any new relationships itself.
            try:
                with self.connect() as con:
                    existing_edges = int(con.execute("SELECT COUNT(*) FROM tg_osint_edges" + where, params).fetchone()[0])
                if existing_edges == 0:
                    repaired = self.repair_relations(session_name=session_name)
            except Exception:
                repaired = {"inserted": 0, "scanner": 0, "messages": 0, "gifts": 0}

        with self.connect() as con:
            total_nodes = int(con.execute("SELECT COUNT(*) FROM tg_osint_entities" + where, params).fetchone()[0])
            total_evidence_edges = int(con.execute("SELECT COUNT(*) FROM tg_osint_edges" + where, params).fetchone()[0])
            total_semantic_edges = int(con.execute(
                "SELECT COUNT(*) FROM (SELECT 1 FROM tg_osint_edges" + where + " GROUP BY session_name,source_key,target_key,relation)",
                params,
            ).fetchone()[0])

            # One visual edge per semantic source/target/relation. Multiple
            # message/gift proofs are represented by evidence_count.
            grouped_edges = [dict(r) for r in con.execute(
                """
                SELECT MIN(id) AS id, session_name, source_key, target_key, relation,
                       MAX(evidence_type) AS evidence_type, MAX(evidence_ref) AS evidence_ref,
                       MAX(evidence_text) AS evidence_text, MAX(confidence) AS confidence,
                       MIN(depth) AS depth, MAX(scanner_run_id) AS scanner_run_id,
                       COUNT(*) AS evidence_count, MAX(created_at) AS created_at, MAX(updated_at) AS updated_at
                FROM tg_osint_edges
                """ + where + " GROUP BY session_name,source_key,target_key,relation "
                "ORDER BY CASE relation WHEN 'owner_of' THEN 0 WHEN 'profile_channel' THEN 1 "
                "WHEN 'gift_sent' THEN 2 WHEN 'referenced' THEN 3 WHEN 'authored_in' THEN 4 ELSE 5 END, "
                "MAX(updated_at) DESC, MAX(confidence) DESC LIMIT ?",
                (*params, edge_limit),
            ).fetchall()]

            selected_edges: list[dict[str, Any]] = []
            connected_keys: list[str] = []
            connected_set: set[str] = set()
            for edge in grouped_edges:
                source = str(edge.get("source_key") or "")
                target = str(edge.get("target_key") or "")
                if not source or not target or source == target:
                    continue
                needed = int(source not in connected_set) + int(target not in connected_set)
                if len(connected_set) + needed > node_limit:
                    continue
                selected_edges.append(edge)
                for key in (source, target):
                    if key not in connected_set:
                        connected_set.add(key)
                        connected_keys.append(key)
                if len(selected_edges) >= edge_limit:
                    break

            nodes_by_key: dict[str, dict[str, Any]] = {}
            if connected_keys:
                # Keep SQLite host-parameter usage comfortably below its default
                # limit and preserve edge-priority order afterwards.
                for offset in range(0, len(connected_keys), 700):
                    chunk = connected_keys[offset:offset + 700]
                    placeholders = ",".join("?" for _ in chunk)
                    if session_name:
                        sql = f"SELECT * FROM tg_osint_entities WHERE session_name=? AND entity_key IN ({placeholders})"
                        rows = con.execute(sql, (session_name, *chunk)).fetchall()
                    else:
                        sql = f"SELECT * FROM tg_osint_entities WHERE entity_key IN ({placeholders}) ORDER BY last_seen_at DESC,id DESC"
                        rows = con.execute(sql, tuple(chunk)).fetchall()
                    for row in rows:
                        key = str(row["entity_key"] or "")
                        nodes_by_key.setdefault(key, dict(row))

            # Synthesize a minimal node for a valid edge whose entity record was
            # missing in an upgraded DB.  This is preferable to silently dropping
            # the entire relation from the graph.
            for key in connected_keys:
                if key not in nodes_by_key:
                    nodes_by_key[key] = {
                        "id": 0, "session_name": session_name, "entity_key": key,
                        "peer_id": peer_id_from_key(key), "kind": kind_from_key(key),
                        "username": "", "title": key, "source_tags": ["edge_backfill"],
                        "first_seen_at": "", "last_seen_at": "",
                    }

            # Fill remaining capacity with the most recently seen isolated nodes.
            remaining = max(0, node_limit - len(nodes_by_key))
            if remaining:
                recent_rows = con.execute(
                    "SELECT * FROM tg_osint_entities" + where + " ORDER BY last_seen_at DESC,id DESC LIMIT ?",
                    (*params, min(node_limit * 3, 5000)),
                ).fetchall()
                for row in recent_rows:
                    key = str(row["entity_key"] or "")
                    if not key or key in nodes_by_key:
                        continue
                    nodes_by_key[key] = dict(row)
                    remaining -= 1
                    if remaining <= 0:
                        break

        nodes: list[dict[str, Any]] = []
        # Connected nodes first keeps a stable, meaningful order for clients that
        # impose an additional visual cap.
        emitted: set[str] = set()
        for key in connected_keys + list(nodes_by_key):
            if key in emitted or key not in nodes_by_key:
                continue
            emitted.add(key)
            node = nodes_by_key[key]
            if not isinstance(node.get("source_tags"), list):
                try:
                    node["source_tags"] = json.loads(str(node.get("source_tags") or "[]"))
                except Exception:
                    node["source_tags"] = []
            node.pop("raw_json", None)
            nodes.append(node)
            if len(nodes) >= node_limit:
                break

        visible_keys = {str(node.get("entity_key") or "") for node in nodes}
        edges = [
            edge for edge in selected_edges
            if str(edge.get("source_key") or "") in visible_keys and str(edge.get("target_key") or "") in visible_keys
        ]
        return {
            "ok": True,
            "nodes": nodes,
            "edges": edges,
            "meta": {
                "total_nodes": total_nodes,
                "total_evidence_edges": total_evidence_edges,
                "total_semantic_edges": total_semantic_edges,
                "visible_nodes": len(nodes),
                "visible_edges": len(edges),
                "repaired_edges": int(repaired.get("inserted") or 0),
                "repair": repaired,
            },
        }

    def focused_graph(
        self,
        *,
        session_name: str,
        root_key: str,
        max_depth: int = 1,
        limit_nodes: int = 20000,
        limit_edges: int = 100000,
        repair: bool = True,
    ) -> dict[str, Any]:
        """Return the undirected neighborhood of ``root_key`` up to ``max_depth`` hops.

        Unlike :meth:`graph`, this method does not start from a globally truncated
        edge slice.  It expands the frontier directly in SQLite, so a deep focus
        can traverse relations that are not present in the overview graph.  Hard
        node/edge budgets protect the UI from pathological components; the
        response reports ``truncated`` when either budget is reached.
        """
        session_name = str(session_name or "").strip()
        root_key = str(root_key or "").strip()
        depth_limit = max(0, min(1200, int(max_depth or 0)))
        node_limit = max(1, min(20000, int(limit_nodes or 20000)))
        edge_limit = max(1, min(100000, int(limit_edges or 100000)))
        if not root_key:
            return {"ok": True, "nodes": [], "edges": [], "meta": {"focus_root": "", "focus_depth": depth_limit, "truncated": False}}

        repaired = {"inserted": 0, "scanner": 0, "messages": 0, "gifts": 0}
        if repair:
            try:
                with self.connect() as con:
                    params = (session_name,) if session_name else ()
                    where = " WHERE session_name=?" if session_name else ""
                    existing = int(con.execute("SELECT COUNT(*) FROM tg_osint_edges" + where, params).fetchone()[0])
                if existing == 0:
                    repaired = self.repair_relations(session_name=session_name)
            except Exception:
                repaired = {"inserted": 0, "scanner": 0, "messages": 0, "gifts": 0}

        seen: set[str] = {root_key}
        frontier: set[str] = {root_key}
        edge_map: dict[tuple[str, str, str], dict[str, Any]] = {}
        truncated = False
        reached_depth = 0

        with self.connect() as con:
            for depth in range(depth_limit):
                if not frontier or len(seen) >= node_limit or len(edge_map) >= edge_limit:
                    truncated = bool(frontier and (len(seen) >= node_limit or len(edge_map) >= edge_limit))
                    break
                next_frontier: set[str] = set()
                frontier_list = list(frontier)
                for offset in range(0, len(frontier_list), 350):
                    chunk = frontier_list[offset:offset + 350]
                    ph = ",".join("?" for _ in chunk)
                    if session_name:
                        sql = (
                            "SELECT MIN(id) AS id, session_name, source_key, target_key, relation, "
                            "MAX(evidence_type) AS evidence_type, MAX(evidence_ref) AS evidence_ref, "
                            "MAX(evidence_text) AS evidence_text, MAX(confidence) AS confidence, "
                            "MIN(depth) AS depth, MAX(scanner_run_id) AS scanner_run_id, "
                            "COUNT(*) AS evidence_count, MAX(created_at) AS created_at, MAX(updated_at) AS updated_at "
                            "FROM tg_osint_edges WHERE session_name=? AND "
                            f"(source_key IN ({ph}) OR target_key IN ({ph})) "
                            "GROUP BY session_name,source_key,target_key,relation"
                        )
                        rows = con.execute(sql, (session_name, *chunk, *chunk)).fetchall()
                    else:
                        sql = (
                            "SELECT MIN(id) AS id, session_name, source_key, target_key, relation, "
                            "MAX(evidence_type) AS evidence_type, MAX(evidence_ref) AS evidence_ref, "
                            "MAX(evidence_text) AS evidence_text, MAX(confidence) AS confidence, "
                            "MIN(depth) AS depth, MAX(scanner_run_id) AS scanner_run_id, "
                            "COUNT(*) AS evidence_count, MAX(created_at) AS created_at, MAX(updated_at) AS updated_at "
                            "FROM tg_osint_edges WHERE "
                            f"(source_key IN ({ph}) OR target_key IN ({ph})) "
                            "GROUP BY session_name,source_key,target_key,relation"
                        )
                        rows = con.execute(sql, (*chunk, *chunk)).fetchall()
                    for row in rows:
                        edge = dict(row)
                        a = str(edge.get("source_key") or "")
                        b = str(edge.get("target_key") or "")
                        if not a or not b or a == b:
                            continue
                        semantic = (a, b, str(edge.get("relation") or "relation"))
                        edge_map.setdefault(semantic, edge)
                        for key in (a, b):
                            if key not in seen:
                                if len(seen) >= node_limit:
                                    truncated = True
                                    continue
                                seen.add(key)
                                next_frontier.add(key)
                        if len(edge_map) >= edge_limit:
                            truncated = True
                            break
                    if truncated and len(edge_map) >= edge_limit:
                        break
                reached_depth = depth + 1
                frontier = next_frontier
                if truncated and (len(seen) >= node_limit or len(edge_map) >= edge_limit):
                    break

            nodes_by_key: dict[str, dict[str, Any]] = {}
            seen_list = list(seen)
            for offset in range(0, len(seen_list), 700):
                chunk = seen_list[offset:offset + 700]
                ph = ",".join("?" for _ in chunk)
                if session_name:
                    rows = con.execute(
                        f"SELECT * FROM tg_osint_entities WHERE session_name=? AND entity_key IN ({ph})",
                        (session_name, *chunk),
                    ).fetchall()
                else:
                    rows = con.execute(
                        f"SELECT * FROM tg_osint_entities WHERE entity_key IN ({ph})",
                        tuple(chunk),
                    ).fetchall()
                for row in rows:
                    nodes_by_key[str(row["entity_key"] or "")] = dict(row)

        nodes: list[dict[str, Any]] = []
        for key in seen:
            node = nodes_by_key.get(key) or {
                "id": 0, "session_name": session_name, "entity_key": key,
                "peer_id": peer_id_from_key(key), "kind": kind_from_key(key),
                "username": "", "title": key, "source_tags": ["edge_backfill"],
                "first_seen_at": "", "last_seen_at": "",
            }
            if not isinstance(node.get("source_tags"), list):
                try:
                    node["source_tags"] = json.loads(str(node.get("source_tags") or "[]"))
                except Exception:
                    node["source_tags"] = []
            node.pop("raw_json", None)
            nodes.append(node)

        edges = [e for e in edge_map.values() if str(e.get("source_key") or "") in seen and str(e.get("target_key") or "") in seen]
        return {
            "ok": True,
            "nodes": nodes,
            "edges": edges,
            "meta": {
                "focus_root": root_key,
                "focus_depth": depth_limit,
                "reached_depth": reached_depth,
                "visible_nodes": len(nodes),
                "visible_edges": len(edges),
                "truncated": bool(truncated),
                "node_limit": node_limit,
                "edge_limit": edge_limit,
                "repaired_edges": int(repaired.get("inserted") or 0),
                "repair": repaired,
            },
        }

    def search_messages(self, *, session_name: str = "", query: str = "", entity_key_value: str = "", limit: int = 300) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if session_name:
            where.append("session_name=?")
            params.append(session_name)
        if entity_key_value:
            where.append("(chat_key=? OR author_key=?)")
            params.extend([entity_key_value, entity_key_value])
        if query:
            where.append("text LIKE ?")
            params.append("%" + query + "%")
        sql = "SELECT session_name,chat_key,message_id,author_key,message_date,text,has_media,indexed_at FROM tg_osint_messages"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY message_date DESC,message_id DESC LIMIT ?"
        params.append(max(1, min(5000, int(limit or 300))))
        with self.connect() as con:
            return [dict(r) for r in con.execute(sql, params).fetchall()]

    def media_matches(self, *, session_name: str = "", sha256: str = "", dhash: str = "", max_hamming: int = 6, limit: int = 100) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if session_name:
            where.append("m.session_name=?")
            params.append(session_name)
        if sha256:
            where.append("m.sha256=?")
            params.append(sha256.lower())
        sql = """
            SELECT m.*, e.title AS source_title, e.username AS source_username, e.kind AS source_kind
            FROM tg_osint_media m
            LEFT JOIN tg_osint_entities e ON e.session_name=m.session_name AND e.entity_key=m.source_entity_key
        """
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY m.id DESC LIMIT ?"
        params.append(max(1, min(1000, int(limit or 100))))
        with self.connect() as con:
            rows = [dict(r) for r in con.execute(sql, params).fetchall()]
            if not sha256 and dhash:
                base = int(dhash, 16)
                all_rows = [dict(r) for r in con.execute(
                    """
                    SELECT m.*, e.title AS source_title, e.username AS source_username, e.kind AS source_kind
                    FROM tg_osint_media m
                    LEFT JOIN tg_osint_entities e ON e.session_name=m.session_name AND e.entity_key=m.source_entity_key
                    WHERE m.dhash!='' """ + ("AND m.session_name=? " if session_name else "") + "ORDER BY m.id DESC LIMIT 5000",
                    ((session_name,) if session_name else ()),
                ).fetchall()]
                rows = []
                for row in all_rows:
                    try:
                        dist = (base ^ int(str(row.get("dhash") or "0"), 16)).bit_count()
                    except Exception:
                        continue
                    if dist <= max(0, min(64, int(max_hamming))):
                        row["dhash_distance"] = dist
                        rows.append(row)
                rows.sort(key=lambda x: (int(x.get("dhash_distance") or 0), -int(x.get("id") or 0)))
                rows = rows[: max(1, min(1000, int(limit or 100)))]
        # Add immediate graph context so media search answers "with whom is this source connected".
        if rows:
            with self.connect() as con:
                for row in rows:
                    key = str(row.get("source_entity_key") or "")
                    if not key:
                        row["connections"] = []
                        continue
                    conn = con.execute(
                        """
                        SELECT source_key,target_key,relation,evidence_type,evidence_ref,confidence
                        FROM tg_osint_edges
                        WHERE session_name=? AND (source_key=? OR target_key=?)
                        ORDER BY confidence DESC,updated_at DESC LIMIT 30
                        """,
                        (str(row.get("session_name") or ""), key, key),
                    ).fetchall()
                    row["connections"] = [dict(x) for x in conn]
        return rows

    def stats(self, *, session_name: str = "") -> dict[str, Any]:
        tables = {
            "entities": "tg_osint_entities",
            "edges": "tg_osint_edges",
            "gifts": "tg_osint_gifts",
            "messages": "tg_osint_messages",
            "media": "tg_osint_media",
        }
        where = " WHERE session_name=?" if session_name else ""
        params = (session_name,) if session_name else ()
        out: dict[str, Any] = {}
        with self.connect() as con:
            for key, table in tables.items():
                out[key] = int(con.execute(f"SELECT COUNT(*) FROM {table}{where}", params).fetchone()[0])
            rel = con.execute(
                "SELECT relation,COUNT(*) n FROM tg_osint_edges" + where + " GROUP BY relation ORDER BY n DESC LIMIT 20",
                params,
            ).fetchall()
            out["relations"] = {str(r["relation"]): int(r["n"]) for r in rel}
            hidden = con.execute(
                "SELECT COUNT(*) FROM tg_osint_gifts" + (where + (" AND" if where else " WHERE") + " sender_hidden=1"),
                params,
            ).fetchone()[0]
            out["hidden_gift_senders"] = int(hidden)
        return out
