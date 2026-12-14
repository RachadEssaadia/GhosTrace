"""Synthetic Cybersecurity Dataset Generator for GhostTrace.

Generates realistic, reproducible cybersecurity events across three scenarios:
1. Normal enterprise activity
2. Coordinated suspicious campaigns (shared infrastructure, temporal bursts)
3. Isolated anomalies (uncorrelated unusual events)
"""

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from faker import Faker

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)

EVENT_TYPES = [
    "email",
    "authentication",
    "network_connection",
    "dns",
    "http_request",
    "endpoint_activity",
    "file_access",
    "security_alert",
]

NORMAL_DOMAINS = [
    "corp.internal",
    "microsoft.com",
    "office365.com",
    "github.com",
    "slack.com",
    "amazonaws.com",
    "cloudflare.com",
    "google.com",
    "okta.com",
    "zoom.us",
]

SUSPICIOUS_DOMAINS_POOL = [
    "login-verify-sec.xyz",
    "update-cdn-node.top",
    "auth-portal-sync.tk",
    "cloud-storage-backup.pw",
    "telemetry-relay-01.cc",
    "corp-sso-check.biz",
]


class SyntheticDatasetGenerator:
    """Generates reproducible synthetic cybersecurity datasets."""

    def __init__(self, seed: int = 42):
        self.seed = seed
        self.rng = random.Random(seed)
        self.np_rng = np.random.default_rng(seed)
        self.fake = Faker()
        self.fake.seed_instance(seed)

    def generate(
        self,
        num_events: int = 10000,
        num_campaigns: int = 2,
        campaign_ratio: float = 0.05,
        isolated_ratio: float = 0.03,
        start_time: Optional[datetime] = None,
    ) -> pd.DataFrame:
        """Generate a synthetic dataset with normal, campaign, and isolated anomaly events."""
        if start_time is None:
            start_time = datetime(2026, 3, 1, 8, 0, 0, tzinfo=timezone.utc)

        n_campaign = max(20, int(num_events * campaign_ratio))
        events_per_campaign = max(10, n_campaign // max(1, num_campaigns))
        actual_campaign = events_per_campaign * max(1, num_campaigns)
        n_isolated = max(10, int(num_events * isolated_ratio))
        n_normal = max(0, num_events - actual_campaign - n_isolated)

        # Build organization entities
        users = [f"user_{i:03d}" for i in range(1, 51)]
        emails = [f"{u}@corp.internal" for u in users]
        internal_ips = [f"10.10.{i // 25}.{ (i % 25) + 10 }" for i in range(1, 60)]
        hostnames = [f"WS-{i:03d}" for i in range(1, 51)] + [f"SRV-{i:02d}" for i in range(1, 11)]
        normal_ext_ips = [f"172.217.{self.rng.randint(1,250)}.{self.rng.randint(1,254)}" for _ in range(30)]

        events: List[Dict[str, Any]] = []

        # 1. Normal activity
        for _ in range(n_normal):
            events.append(
                self._make_normal_event(start_time, users, emails, internal_ips, hostnames, normal_ext_ips)
            )

        # 2. Coordinated suspicious campaigns
        events_per_campaign = max(10, n_campaign // max(1, num_campaigns))
        for c_idx in range(num_campaigns):
            c_name = f"SIM-CAMP-{c_idx + 1:02d}"
            c_start = start_time + timedelta(hours=self.rng.randint(4, 48))
            c_events = self._make_campaign_events(
                c_name, events_per_campaign, c_start, users, emails, internal_ips, hostnames
            )
            events.extend(c_events)

        # 3. Isolated anomalies
        for _ in range(n_isolated):
            events.append(
                self._make_isolated_anomaly(start_time, users, emails, internal_ips, hostnames)
            )

        df = pd.DataFrame(events)
        df = df.sort_values("timestamp").reset_index(drop=True)
        logger.info(
            "Generated %d events (normal=%d, campaign=%d, isolated=%d)",
            len(df),
            n_normal,
            len(df[df["ground_truth_label"] == "coordinated_campaign"]),
            n_isolated,
        )
        return df

    def _make_normal_event(
        self,
        start_time: datetime,
        users: List[str],
        emails: List[str],
        internal_ips: List[str],
        hostnames: List[str],
        normal_ext_ips: List[str],
    ) -> Dict[str, Any]:
        ts = start_time + timedelta(seconds=self.rng.randint(0, 72 * 3600))
        etype = self.rng.choice(EVENT_TYPES)
        idx = self.rng.randint(0, len(users) - 1)
        user = users[idx]
        email = emails[idx]
        src_ip = internal_ips[idx % len(internal_ips)]
        host = hostnames[idx % len(hostnames)]
        domain = self.rng.choice(NORMAL_DOMAINS)
        dst_ip = self.rng.choice(normal_ext_ips)

        return {
            "event_id": f"EVT-{uuid.uuid4().hex[:12].upper()}",
            "timestamp": ts.isoformat(),
            "event_type": etype,
            "source_ip": src_ip,
            "destination_ip": dst_ip if etype in {"network_connection", "http_request", "dns"} else None,
            "user_id": user,
            "email": email if etype in {"email", "authentication"} else None,
            "domain": domain if etype in {"dns", "http_request", "email"} else None,
            "url": f"https://{domain}/api/v1/status" if etype == "http_request" else None,
            "hostname": host,
            "file_path": f"C:/Users/{user}/Documents/report.docx" if etype == "file_access" else None,
            "action": self.rng.choice(["allow", "login_success", "read", "resolve", "deliver"]),
            "severity": self.rng.choice(["low", "low", "low", "info"]),
            "status": "success",
            "description": f"Routine {etype} activity for {user} on {host}",
            "source_system": self.rng.choice(["okta", "edr", "firewall", "proxy", "mail_gateway"]),
            "ground_truth_label": "normal",
            "ground_truth_campaign": None,
        }

    def _make_campaign_events(
        self,
        campaign_name: str,
        count: int,
        c_start: datetime,
        users: List[str],
        emails: List[str],
        internal_ips: List[str],
        hostnames: List[str],
    ) -> List[Dict[str, Any]]:
        """Create a coordinated campaign sharing C2 IPs, suspicious domains, and targeted users."""
        c_users_idx = self.rng.sample(range(len(users)), k=min(4, len(users)))
        c_domain = self.rng.choice(SUSPICIOUS_DOMAINS_POOL)
        c_ext_ip = f"185.220.{self.rng.randint(10, 99)}.{self.rng.randint(10, 200)}"
        c_ext_ip_2 = f"91.214.{self.rng.randint(10, 99)}.{self.rng.randint(10, 200)}"
        c_sender = f"support@{c_domain}"

        events: List[Dict[str, Any]] = []
        for i in range(count):
            # Tight temporal clustering within 90 minutes
            ts = c_start + timedelta(seconds=self.rng.randint(0, 5400))
            u_idx = self.rng.choice(c_users_idx)
            user = users[u_idx]
            email = emails[u_idx]
            src_ip = internal_ips[u_idx % len(internal_ips)]
            host = hostnames[u_idx % len(hostnames)]
            dst_ip = self.rng.choice([c_ext_ip, c_ext_ip_2])

            phase = i % 5
            if phase == 0:
                etype = "email"
                action = "deliver"
                url = f"https://{c_domain}/verify?token={self.rng.randint(1000,9999)}"
                desc = f"Inbound email from {c_sender} to {email} with link"
                sev = "medium"
                status = "delivered"
            elif phase == 1:
                etype = "authentication"
                action = "login_failed"
                url = None
                desc = f"Multiple failed authentication attempts for {user} from {dst_ip}"
                sev = "high"
                status = "failed"
            elif phase == 2:
                etype = "dns"
                action = "resolve"
                url = None
                desc = f"DNS query for suspicious domain {c_domain} from {host}"
                sev = "medium"
                status = "success"
            elif phase == 3:
                etype = "http_request"
                action = "outbound_post"
                url = f"https://{c_domain}/gate/sync"
                desc = f"Outbound HTTP POST to {c_domain} ({dst_ip})"
                sev = "high"
                status = "success"
            else:
                etype = self.rng.choice(["network_connection", "file_access", "security_alert"])
                action = "beacon" if etype == "network_connection" else "sensitive_read"
                url = None
                desc = f"Suspicious {etype} on {host} communicating with {dst_ip}"
                sev = "critical" if etype == "security_alert" else "high"
                status = "flagged"

            events.append(
                {
                    "event_id": f"EVT-{uuid.uuid4().hex[:12].upper()}",
                    "timestamp": ts.isoformat(),
                    "event_type": etype,
                    "source_ip": src_ip if phase != 1 else dst_ip,
                    "destination_ip": dst_ip,
                    "user_id": user,
                    "email": email if etype in {"email", "authentication"} else None,
                    "domain": c_domain,
                    "url": url,
                    "hostname": host,
                    "file_path": f"C:/Windows/Temp/payload_{i}.bin" if etype == "file_access" else None,
                    "action": action,
                    "severity": sev,
                    "status": status,
                    "description": desc,
                    "source_system": self.rng.choice(["edr", "firewall", "mail_gateway", "siem"]),
                    "ground_truth_label": "coordinated_campaign",
                    "ground_truth_campaign": campaign_name,
                }
            )
        return events

    def _make_isolated_anomaly(
        self,
        start_time: datetime,
        users: List[str],
        emails: List[str],
        internal_ips: List[str],
        hostnames: List[str],
    ) -> Dict[str, Any]:
        ts = start_time + timedelta(seconds=self.rng.randint(0, 72 * 3600))
        u_idx = self.rng.randint(0, len(users) - 1)
        user = users[u_idx]
        host = hostnames[u_idx % len(hostnames)]
        src_ip = internal_ips[u_idx % len(internal_ips)]
        unique_ext_ip = f"203.0.{self.rng.randint(1, 250)}.{self.rng.randint(1, 250)}"
        unique_domain = f"unusual-{self.rng.randint(10000, 99999)}.net"
        etype = self.rng.choice(["authentication", "network_connection", "file_access", "security_alert"])

        return {
            "event_id": f"EVT-{uuid.uuid4().hex[:12].upper()}",
            "timestamp": ts.isoformat(),
            "event_type": etype,
            "source_ip": src_ip,
            "destination_ip": unique_ext_ip,
            "user_id": user,
            "email": emails[u_idx] if etype == "authentication" else None,
            "domain": unique_domain if etype == "network_connection" else None,
            "url": None,
            "hostname": host,
            "file_path": "C:/ProgramData/unusual_script.ps1" if etype == "file_access" else None,
            "action": "unusual_activity",
            "severity": self.rng.choice(["medium", "high"]),
            "status": "flagged",
            "description": f"Isolated unusual {etype} on {host} by {user}",
            "source_system": "edr",
            "ground_truth_label": "isolated_anomaly",
            "ground_truth_campaign": None,
        }

    def export_dataset(
        self, df: pd.DataFrame, name: str = "ghosttrace_demo"
    ) -> Tuple[Path, Path]:
        """Export generated dataset to CSV and JSON in data/generated/."""
        settings.ensure_directories()
        csv_path = settings.generated_dir / f"{name}.csv"
        json_path = settings.generated_dir / f"{name}.json"
        df.to_csv(csv_path, index=False)
        df.to_json(json_path, orient="records", indent=2)
        logger.info("Exported dataset to %s and %s", csv_path, json_path)
        return csv_path, json_path
