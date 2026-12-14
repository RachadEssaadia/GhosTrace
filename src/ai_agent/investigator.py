"""Evidence-driven AI Investigation Agent with deterministic fallback."""

import json
import uuid
from typing import Any, Dict, List, Optional
import pandas as pd

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)


class InvestigationAgent:
    """
    Generates grounded, evidence-based investigation reports for correlated campaigns.
    Never fabricates IPs, domains, events, or attacker attribution.
    """

    def __init__(self) -> None:
        self.has_llm = bool(settings.openai_api_key)

    def investigate_campaign(
        self,
        campaign: Dict[str, Any],
        campaign_events: pd.DataFrame,
        related_alerts: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Produce a structured investigation report for a campaign."""
        evidence = json.loads(campaign.get("evidence_json") or "{}")
        deterministic_md = self._build_deterministic_report(campaign, campaign_events, related_alerts, evidence)

        mode = "deterministic"
        final_md = deterministic_md

        if self.has_llm:
            try:
                final_md = self._refine_with_llm(deterministic_md)
                mode = "llm"
            except Exception as exc:
                logger.warning("LLM refinement failed, falling back to deterministic report: %s", exc)
                mode = "deterministic"

        return {
            "investigation_id": f"INV-{uuid.uuid4().hex[:10].upper()}",
            "campaign_id": campaign["campaign_id"],
            "mode": mode,
            "report_markdown": final_md,
        }

    def answer_question(
        self,
        question: str,
        campaign: Dict[str, Any],
        campaign_events: pd.DataFrame,
        related_alerts: List[Dict[str, Any]],
    ) -> str:
        """Answer an analyst question using only verified campaign data."""
        q = question.lower()
        evidence = json.loads(campaign.get("evidence_json") or "{}")
        shared_infra = evidence.get("shared_infrastructure", [])
        alert_entities = evidence.get("matched_alert_entities", [])

        if "why" in q and ("detected" in q or "risk" in q or "high" in q):
            return (
                f"**Detection & Risk Explanation for {campaign['campaign_id']}**\n\n"
                f"- **Overall Risk Score:** {campaign['risk_score']}/100 ({campaign['risk_level']})\n"
                f"- **Graph Evidence ({campaign['graph_evidence_score']}/100):** "
                f"{campaign['entity_count']} connected entities; shared infrastructure: {', '.join(shared_infra) or 'None'}.\n"
                f"- **Anomaly Evidence ({campaign['anomaly_evidence_score']}/100):** "
                f"{evidence.get('anomalous_event_count', 0)} events flagged by Isolation Forest.\n"
                f"- **Temporal Evidence ({campaign['temporal_evidence_score']}/100):** "
                f"Activity clustered between {campaign['first_seen']} and {campaign['last_seen']}."
            )

        if "entit" in q or "connect" in q:
            return (
                f"**Key Connecting Entities for {campaign['campaign_id']}**\n\n"
                f"- **Shared Infrastructure:** {', '.join(shared_infra) or 'None observed'}\n"
                f"- **Rule-Alerted Entities:** {', '.join(alert_entities) or 'None'}\n"
                f"- **Unique Users Involved:** {campaign_events['user_id'].dropna().nunique() if not campaign_events.empty else 0}"
            )

        if "timeline" in q or "when" in q or "first" in q:
            if campaign_events.empty:
                return "No events available in the database for this campaign."
            top_events = campaign_events.sort_values("timestamp").head(5)
            lines = [f"- `{r['timestamp']}` | **{r['event_type']}** | user=`{r.get('user_id')}` | dst=`{r.get('destination_ip') or r.get('domain')}`" for _, r in top_events.iterrows()]
            return f"**Earliest Observed Events ({campaign['campaign_id']})**\n\n" + "\n".join(lines)

        if "evidence" in q or "strongest" in q:
            return (
                f"**Strongest Verified Evidence ({campaign['campaign_id']})**\n\n"
                f"- **Rule Alerts Triggered:** {len(related_alerts)}\n"
                f"- **Shared Infrastructure:** {', '.join(shared_infra) or 'None'}\n"
                f"- **ML Anomalies:** {evidence.get('anomalous_event_count', 0)} / {campaign['event_count']} events."
            )

        # Default grounded summary
        return self._build_deterministic_report(campaign, campaign_events, related_alerts, evidence)

    def _build_deterministic_report(
        self,
        campaign: Dict[str, Any],
        events: pd.DataFrame,
        alerts: List[Dict[str, Any]],
        evidence: Dict[str, Any],
    ) -> str:
        shared_infra = evidence.get("shared_infrastructure", [])
        alert_entities = evidence.get("matched_alert_entities", [])
        users = sorted(events["user_id"].dropna().unique().tolist()) if not events.empty else []
        domains = sorted(events["domain"].dropna().unique().tolist()) if not events.empty else []
        ips = sorted(events["destination_ip"].dropna().unique().tolist()) if not events.empty else []

        alert_lines = "\n".join(
            [f"- **[{a['severity'].upper()}]** {a['title']}: {a['description']}" for a in alerts[:10]]
        ) or "- No rule-based alerts directly linked."

        return f"""# Investigation Report: {campaign['campaign_id']}

## 1. Executive Summary
- **Campaign Name:** {campaign['name']}
- **Risk Score:** {campaign['risk_score']} / 100 (**{campaign['risk_level']}**)
- **Confidence Level:** {campaign['confidence_level']}
- **Status:** {campaign['investigation_status']}
- **Scope:** {campaign['event_count']} correlated events across {campaign['entity_count']} entities.

## 2. Suspicious Entities
- **Users:** {', '.join(users[:10]) or 'None'}
- **Domains:** {', '.join(domains[:10]) or 'None'}
- **Destination IPs:** {', '.join(ips[:10]) or 'None'}
- **Shared Infrastructure:** {', '.join(shared_infra) or 'None'}
- **Rule-Alerted Entities:** {', '.join(alert_entities) or 'None'}

## 3. Timeline
- **First Observed Event:** {campaign['first_seen']}
- **Last Observed Event:** {campaign['last_seen']}

## 4. Supporting Evidence
{alert_lines}

## 5. Correlation Explanation
This cluster was surfaced by combining **{campaign['detection_methods']}**.
- **Graph Evidence Score:** {campaign['graph_evidence_score']} / 100
- **Anomaly Evidence Score:** {campaign['anomaly_evidence_score']} / 100
- **Temporal Evidence Score:** {campaign['temporal_evidence_score']} / 100

## 6. Risk Assessment, Alternative Benign Explanations & Uncertainties
- **Confirmed Facts vs. Hypotheses:** Observed events, entity counts, and rule/ML triggers are confirmed telemetry facts; whether they represent coordinated malicious intent is a **hypothesis** requiring analyst verification.
- **Alternative Benign Explanations:** Shared external infrastructure or off-hours access could result from legitimate CDN/cloud updates, automated backup scripts, or authorized administrative maintenance.
- **Uncertainties:** Synthetic/telemetry data may lack full endpoint process trees or packet payloads required for definitive confirmation.

## 7. Recommended Defensive Actions
1. **Isolate & Verify:** Review authentication logs for affected users ({', '.join(users[:3]) or 'N/A'}) and validate whether sessions were legitimate.
2. **Block/Monitor Infrastructure:** Inspect firewall and DNS logs for connections to {', '.join(shared_infra[:3]) or 'flagged external IPs/domains'}.
3. **Endpoint Triage:** Acquire forensic artifacts from associated hostnames if unauthorized activity is confirmed.
"""

    def _refine_with_llm(self, deterministic_md: str) -> str:
        from openai import OpenAI

        client_kwargs: Dict[str, Any] = {"api_key": settings.openai_api_key}
        if settings.openai_base_url:
            client_kwargs["base_url"] = settings.openai_base_url
        client = OpenAI(**client_kwargs)

        resp = client.chat.completions.create(
            model=settings.openai_model,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a senior cybersecurity analyst. Rewrite the provided verified investigation "
                        "report to be clear and executive-ready. STRICT RULE: Do NOT invent any new IPs, "
                        "domains, events, or attacker attribution. Only use facts present in the input."
                    ),
                },
                {"role": "user", "content": deterministic_md},
            ],
            temperature=0.2,
        )
        return resp.choices[0].message.content or deterministic_md
