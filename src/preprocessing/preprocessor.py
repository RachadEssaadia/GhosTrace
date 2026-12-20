"""Data preprocessing and validation pipeline for GhostTrace."""

import ipaddress
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import pandas as pd

from src.utils.logger import get_logger

logger = get_logger(__name__)

EXPECTED_COLUMNS = [
    "event_id",
    "timestamp",
    "event_type",
    "source_ip",
    "destination_ip",
    "user_id",
    "email",
    "domain",
    "url",
    "hostname",
    "file_path",
    "action",
    "severity",
    "status",
    "description",
    "source_system",
]

EVENT_TYPE_MAP = {
    "auth": "authentication",
    "login": "authentication",
    "authentication": "authentication",
    "mail": "email",
    "email": "email",
    "net": "network_connection",
    "network": "network_connection",
    "network_connection": "network_connection",
    "dns": "dns",
    "http": "http_request",
    "http_request": "http_request",
    "endpoint": "endpoint_activity",
    "endpoint_activity": "endpoint_activity",
    "file": "file_access",
    "file_access": "file_access",
    "alert": "security_alert",
    "security_alert": "security_alert",
}


@dataclass
class PreprocessingReport:
    total_records: int = 0
    valid_records: int = 0
    invalid_records: int = 0
    duplicate_records: int = 0
    malformed_urls: int = 0
    missing_values_by_col: Dict[str, int] = field(default_factory=dict)
    extracted_entities_count: int = 0
    processing_duration_sec: float = 0.0
    invalid_reasons: List[str] = field(default_factory=list)


def _is_valid_ip(val: Any) -> Optional[str]:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return None
    s = str(val).strip()
    if not s or s.lower() in {"nan", "none", "null"}:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _extract_domain_from_url(url: Any) -> Tuple[Optional[str], bool]:
    """Return (domain, is_malformed)."""
    if url is None or (isinstance(url, float) and pd.isna(url)):
        return None, False
    s = str(url).strip()
    if not s or s.lower() in {"nan", "none", "null"}:
        return None, False
    try:
        parsed = urlparse(s)
        if not parsed.scheme or not parsed.netloc:
            return None, True
        host = parsed.netloc.split(":")[0].lower()
        return host, False
    except Exception:
        return None, True


def _extract_domain_from_email(email: Any) -> Optional[str]:
    if email is None or (isinstance(email, float) and pd.isna(email)):
        return None
    s = str(email).strip().lower()
    if "@" in s:
        return s.split("@", 1)[1]
    return None


def preprocess_events(raw_df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame, PreprocessingReport]:
    """
    Validate, clean, normalize, and deduplicate raw cybersecurity events.

    Returns:
        (processed_df, invalid_df, report)
    """
    t0 = time.perf_counter()
    report = PreprocessingReport(total_records=len(raw_df))

    if raw_df.empty:
        report.processing_duration_sec = round(time.perf_counter() - t0, 4)
        return raw_df.copy(), pd.DataFrame(), report

    df = raw_df.copy()

    # Ensure expected columns exist
    for col in EXPECTED_COLUMNS:
        if col not in df.columns:
            df[col] = None

    # Track missing values before cleaning
    report.missing_values_by_col = {
        col: int(df[col].isna().sum()) for col in EXPECTED_COLUMNS if col in df.columns
    }

    # Generate event_id if missing
    missing_id_mask = df["event_id"].isna() | (df["event_id"].astype(str).str.strip() == "")
    if missing_id_mask.any():
        df.loc[missing_id_mask, "event_id"] = [
            f"EVT-{uuid.uuid4().hex[:12].upper()}" for _ in range(missing_id_mask.sum())
        ]

    # Normalize timestamps to UTC
    df["timestamp_parsed"] = pd.to_datetime(df["timestamp"], utc=True, format="mixed", errors="coerce")
    invalid_ts_mask = df["timestamp_parsed"].isna()
    invalid_type_mask = df["event_type"].isna() | (df["event_type"].astype(str).str.strip() == "")
    invalid_mask = invalid_ts_mask | invalid_type_mask

    invalid_df = df[invalid_mask].copy()
    if not invalid_df.empty:
        report.invalid_records = len(invalid_df)
        if invalid_ts_mask.any():
            report.invalid_reasons.append(f"{int(invalid_ts_mask.sum())} records with unparseable timestamp")
        if invalid_type_mask.any():
            report.invalid_reasons.append(f"{int(invalid_type_mask.sum())} records missing event_type")

    valid_df = df[~invalid_mask].copy()
    valid_df["timestamp"] = valid_df["timestamp_parsed"].dt.tz_convert("UTC").dt.tz_localize(None)
    valid_df.drop(columns=["timestamp_parsed"], inplace=True)

    # Deduplicate by event_id
    before_dedup = len(valid_df)
    valid_df = valid_df.drop_duplicates(subset=["event_id"], keep="first").reset_index(drop=True)
    report.duplicate_records = before_dedup - len(valid_df)

    # Standardize event_type
    valid_df["event_type"] = (
        valid_df["event_type"]
        .astype(str)
        .str.strip()
        .str.lower()
        .map(lambda x: EVENT_TYPE_MAP.get(x, x))
    )

    # Normalize IPs
    valid_df["source_ip"] = valid_df["source_ip"].map(_is_valid_ip)
    valid_df["destination_ip"] = valid_df["destination_ip"].map(_is_valid_ip)

    # Extract domains from URLs and emails when domain is missing
    malformed_count = 0
    domains = []
    for _, row in valid_df.iterrows():
        dom = row.get("domain")
        dom_str = str(dom).strip().lower() if pd.notna(dom) and str(dom).strip() else None
        url_dom, is_malformed = _extract_domain_from_url(row.get("url"))
        if is_malformed:
            malformed_count += 1
        if not dom_str and url_dom:
            dom_str = url_dom
        if not dom_str:
            dom_str = _extract_domain_from_email(row.get("email"))
        domains.append(dom_str)

    valid_df["domain"] = domains
    report.malformed_urls = malformed_count
    report.valid_records = len(valid_df)

    # Count unique extracted entities
    entity_cols = ["source_ip", "destination_ip", "user_id", "email", "domain", "hostname"]
    unique_entities = set()
    for col in entity_cols:
        if col in valid_df.columns:
            unique_entities.update(valid_df[col].dropna().astype(str).unique())
    report.extracted_entities_count = len(unique_entities)
    report.processing_duration_sec = round(time.perf_counter() - t0, 4)

    logger.info(
        "Preprocessing complete: total=%d, valid=%d, invalid=%d, dupes=%d, duration=%.3fs",
        report.total_records,
        report.valid_records,
        report.invalid_records,
        report.duplicate_records,
        report.processing_duration_sec,
    )
    return valid_df, invalid_df, report
