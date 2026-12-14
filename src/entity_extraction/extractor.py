"""Entity and relationship extraction from normalized cybersecurity events."""

from typing import Any, Dict, List, Tuple
import pandas as pd

from src.utils.logger import get_logger

logger = get_logger(__name__)


def extract_entities_and_relationships(
    df: pd.DataFrame,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Extract unique entity nodes and typed relationships from processed events.

    Returns:
        (entities_list, relationships_list)
    """
    entities: Dict[str, Dict[str, Any]] = {}
    relationships: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def _add_entity(etype: str, val: Any, ts: Any) -> str | None:
        if val is None or (isinstance(val, float) and pd.isna(val)):
            return None
        s = str(val).strip()
        if not s or s.lower() in {"nan", "none", "null"}:
            return None
        eid = f"{etype}:{s}"
        if eid not in entities:
            entities[eid] = {
                "entity_id": eid,
                "entity_type": etype,
                "value": s,
                "first_seen": ts,
                "last_seen": ts,
                "occurrence_count": 1,
                "risk_score": 0.0,
            }
        else:
            ent = entities[eid]
            ent["occurrence_count"] += 1
            if ts < ent["first_seen"]:
                ent["first_seen"] = ts
            if ts > ent["last_seen"]:
                ent["last_seen"] = ts
        return eid

    def _add_rel(src: str | None, tgt: str | None, rtype: str, ts: Any, conf: float = 0.9) -> None:
        if not src or not tgt or src == tgt:
            return
        key = (src, tgt, rtype)
        if key not in relationships:
            relationships[key] = {
                "source_entity": src,
                "target_entity": tgt,
                "relationship_type": rtype,
                "timestamp": ts,
                "confidence": conf,
                "evidence_count": 1,
            }
        else:
            rel = relationships[key]
            rel["evidence_count"] += 1
            if ts > rel["timestamp"]:
                rel["timestamp"] = ts

    for _, row in df.iterrows():
        ts = pd.to_datetime(row["timestamp"]).to_pydatetime()
        user_node = _add_entity("User", row.get("user_id"), ts)
        email_node = _add_entity("Email", row.get("email"), ts)
        src_ip_node = _add_entity("IP", row.get("source_ip"), ts)
        dst_ip_node = _add_entity("IP", row.get("destination_ip"), ts)
        dom_node = _add_entity("Domain", row.get("domain"), ts)
        url_node = _add_entity("URL", row.get("url"), ts)
        host_node = _add_entity("Hostname", row.get("hostname"), ts)
        file_node = _add_entity("File", row.get("file_path"), ts)

        # Typed relationships
        _add_rel(user_node, email_node, "ASSOCIATED_WITH", ts)
        _add_rel(user_node, host_node, "AUTHENTICATED_FROM", ts)
        _add_rel(host_node, src_ip_node, "ASSOCIATED_WITH", ts)
        _add_rel(src_ip_node, dst_ip_node, "CONNECTED_TO", ts)
        _add_rel(src_ip_node, dom_node, "CONNECTED_TO", ts)
        _add_rel(dom_node, dst_ip_node, "RESOLVES_TO", ts)
        _add_rel(url_node, dom_node, "CONTAINS", ts)
        _add_rel(user_node, url_node, "ACCESSED", ts)
        _add_rel(user_node, dom_node, "ACCESSED", ts)
        _add_rel(user_node, dst_ip_node, "CONNECTED_TO", ts)
        _add_rel(user_node, file_node, "ACCESSED", ts)
        _add_rel(email_node, dom_node, "CONTAINS", ts)

    logger.info(
        "Extracted %d unique entities and %d unique relationships",
        len(entities),
        len(relationships),
    )
    return list(entities.values()), list(relationships.values())
