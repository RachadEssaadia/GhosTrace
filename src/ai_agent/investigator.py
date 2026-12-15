"""Evidence-driven investigation agent (deterministic engine with an optional, verified LLM rewrite).

Honest description of what this is:
  * The default engine is **rule-based and deterministic**. It composes reports and answers from the
    structured evidence produced by ``src.evidence.explainer``. It is NOT a large language model.
  * If ``OPENAI_API_KEY`` is configured, the report may optionally be *rewritten* by an OpenAI-compatible model.
    The rewrite is rejected (and the deterministic report kept) if it introduces any IP address or domain
    that is not present in the evidence.
  * The application works fully without any API key.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, Dict, List, Optional, Set

import pandas as pd

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:com|net|org|io|xyz|top|tk|ru|pw|cc|biz|internal|info|co)\b", re.I)

SUPPORTED_QUESTIONS = [
    "Summarize this campaign",
    "Why were these events correlated?",
    "Which entities are most important?",
    "Which relationships are suspicious?",
    "What are the alternative benign explanations?",
    "What is confirmed and what is hypothesis?",
    "What should I investigate next?",
    "Show the timeline",
]


class InvestigationAgent:
    """Generates grounded investigation reports and answers for candidate campaigns. Never fabricates indicators."""

    def __init__(self) -> None:
        self.has_llm = bool(settings.openai_api_key)

    @property
    def mode_label(self) -> str:
        if self.has_llm:
            return "Deterministic evidence engine + optional LLM rewrite (verified: no new indicators allowed)"
        return "Deterministic, rule-based evidence engine (no LLM, no API key required)"

    # ------------------------------------------------------------------ public API
    def investigate_campaign(
        self,
        campaign: Dict[str, Any],
        campaign_events: pd.DataFrame,
        related_alerts: List[Dict[str, Any]],
        structured_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Produce a structured investigation report for a campaign."""
        evidence = json.loads(campaign.get("evidence_json") or "{}")
        if structured_evidence:
            deterministic_md = self._build_evidence_report(campaign, structured_evidence)
        else:
            deterministic_md = self._build_deterministic_report(campaign, campaign_events, related_alerts, evidence)

        mode = "deterministic"
        final_md = deterministic_md
        if self.has_llm:
            try:
                candidate = self._refine_with_llm(deterministic_md)
                extra = self._new_indicators(deterministic_md, candidate)
                if extra:
                    logger.warning("LLM rewrite rejected: introduced indicators %s", sorted(extra)[:5])
                else:
                    final_md, mode = candidate, "llm"
            except Exception as exc:  # network / auth / quota
                logger.warning("LLM refinement failed, using deterministic report: %s", exc)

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
        structured_evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Answer an analyst question using only verified campaign data."""
        q = question.lower().strip()
        ev = structured_evidence
        cid = campaign["campaign_id"]
        if ev is None:
            return self._answer_legacy(q, campaign, campaign_events, related_alerts)

        if any(k in q for k in ("benign", "innocent", "false positive", "legitimate", "alternative")):
            return self._fmt_benign(cid, ev)
        if any(k in q for k in ("confirm", "fact", "hypothes")):
            return self._fmt_facts_hyp(cid, ev)
        if any(k in q for k in ("next", "recommend", "should i", "action", "investigate")):
            return self._fmt_recommendations(cid, campaign, ev)
        if any(k in q for k in ("relationship", "suspicious link", "edge")):
            return self._fmt_relationships(cid, ev)
        if any(k in q for k in ("entit", "important", "key", "who")):
            return self._fmt_entities(cid, ev)
        if any(k in q for k in ("timeline", "when", "first", "time")):
            return self._fmt_timeline(cid, ev, campaign_events)
        if any(k in q for k in ("why", "correlat", "grouped", "score", "risk", "detected")):
            return self._fmt_why(cid, campaign, ev)
        if any(k in q for k in ("summar", "overview", "about this campaign", "what is this")):
            return self._fmt_summary(cid, campaign, ev)
        return (
            "I can only answer from this campaign's stored evidence. Try one of:\n\n"
            + "\n".join(f"- {s}" for s in SUPPORTED_QUESTIONS)
        )

    # ------------------------------------------------------------------ evidence-driven formatting
    def _fmt_summary(self, cid: str, c: Dict[str, Any], ev: Dict[str, Any]) -> str:
        sb, t = ev["score_breakdown"], ev["temporal"]
        n_ben = sum(1 for b in ev["benign_checks"] if b["supports_benign"])
        return (
            f"**{cid} - {ev['classification']}**\n\n"
            f"- Risk score **{c['risk_score']}/100 ({c['risk_level']})**, confidence **{c['confidence_level']}**.\n"
            f"- {ev['event_count']} events, {len(ev['entities'])} entities, spanning {t.get('span_hours', 0)} h.\n"
            f"- {ev['rule_alerts']['total']} rule alerts and {ev['anomalies']['count']} ML anomalies are linked to it.\n"
            f"- {len(ev['shared_entities'])} external entities are shared between users; "
            f"{n_ben} of {len(ev['benign_checks'])} benign-explanation checks point to a harmless cause.\n"
            f"- Top hypothesis ({ev['hypotheses'][0]['confidence']} confidence): {ev['hypotheses'][0]['hypothesis']}\n\n"
            f"_This is a candidate produced by correlation. It is not a confirmed attack until an analyst verifies it._"
        )

    def _fmt_why(self, cid: str, c: Dict[str, Any], ev: Dict[str, Any]) -> str:
        sb = ev["score_breakdown"]
        lines = [f"**Why {cid} was surfaced**\n", "| Signal | Score | Weight | Contribution |", "|---|---:|---:|---:|"]
        for comp in sb["components"]:
            lines.append(f"| {comp['label']} | {comp['score']} | {comp['weight']} | {comp['contribution']} |")
        lines.append(f"| **Risk score** | | | **{sb['reconstructed_risk']}** |")
        lines.append(f"\n_{sb['formula']}_\n")
        sh = [e for e in ev["shared_entities"] if not e["is_common_infrastructure"]][:5]
        if sh:
            lines.append("**Rare shared infrastructure linking the events:**")
            for e in sh:
                lines.append(
                    f"- `{e['entity_id']}`: {e['distinct_users_in_campaign']} users, {e['global_events']} events globally "
                    f"({e['global_share_pct']}% of all events), contacted by {e['org_user_share_pct']}% of all users."
                )
        else:
            lines.append("**No rare shared infrastructure was found** - the graph link is made by common entities, which weakens the correlation.")
        d = ev["temporal"].get("densest_1h_window", {})
        if d:
            lines.append(f"\n**Temporal proximity:** {100 * d['share']:.0f}% of events fall inside the densest 1-hour window.")
        return "\n".join(lines)

    def _fmt_entities(self, cid: str, ev: Dict[str, Any]) -> str:
        rows = ["| Entity | Type | Events here | Global share | Users | Rarity | Rule alert |", "|---|---|---:|---:|---:|---:|:--:|"]
        ents = sorted(
            [e for e in ev["entities"] if e["entity_type"] in ("IP", "Domain", "User")],
            key=lambda e: (-e["rule_alerted"], e["is_common_infrastructure"], -e["rarity"], -e["campaign_events"]),
        )[:12]
        for e in ents:
            rows.append(
                f"| `{e['value']}` | {e['entity_type']} | {e['campaign_events']} | {e['global_share_pct']}% | "
                f"{e['distinct_users_in_campaign']} | {e['rarity']} | {'yes' if e['rule_alerted'] else '-'} |"
            )
        return f"**Most important entities in {cid}** (rule-alerted first, then rare)\n\n" + "\n".join(rows)

    def _fmt_relationships(self, cid: str, ev: Dict[str, Any]) -> str:
        rels = ev.get("relationships", [])[:8]
        if not rels:
            return "No graph relationships were available for this campaign's key entities."
        lines = [f"**Strongest relationships around {cid}'s key entities**\n"]
        for r in rels:
            lines.append(f"- `{r['source']}` -- {r['relationship_type']} -- `{r['target']}`: strength {r['strength']} ({r['evidence_count']} events)")
        lines.append("\n_Strength = relationship-type weight × evidence volume. A strong link between two common entities is still weak evidence of malice._")
        return "\n".join(lines)

    def _fmt_benign(self, cid: str, ev: Dict[str, Any]) -> str:
        lines = [f"**Alternative benign explanations for {cid}, tested against the telemetry**\n"]
        for b in ev["benign_checks"]:
            mark = "SUPPORTED by data" if b["supports_benign"] else "not supported"
            lines.append(f"- **{b['explanation']}** - {mark}. {b['observation']}")
        n = sum(1 for b in ev["benign_checks"] if b["supports_benign"])
        lines.append(f"\n**{n} of {len(ev['benign_checks'])}** benign explanations are supported by the data.")
        return "\n".join(lines)

    def _fmt_facts_hyp(self, cid: str, ev: Dict[str, Any]) -> str:
        lines = [f"**Confirmed facts for {cid}** (directly observable in telemetry)\n"]
        for f in ev["confirmed_facts"]:
            ref = f" _(e.g. {', '.join(f['evidence'][:2])})_" if f["evidence"] else ""
            lines.append(f"- {f['statement']}{ref}")
        lines.append("\n**Hypotheses** (interpretations that still need verification)\n")
        for h in ev["hypotheses"]:
            lines.append(f"- **{h['confidence']}** - {h['hypothesis']} Signals: {'; '.join(h['supporting_signals'])}. To verify: {h['to_verify']}")
        return "\n".join(lines)

    def _fmt_timeline(self, cid: str, ev: Dict[str, Any], events: pd.DataFrame) -> str:
        t = ev["temporal"]
        lines = [f"**Timeline of {cid}**\n", f"- First event: `{t.get('first_seen')}`", f"- Last event: `{t.get('last_seen')}` ({t.get('span_hours')} h)"]
        if t.get("median_gap_minutes") is not None:
            lines.append(f"- Median gap between events: {t['median_gap_minutes']} min; {t.get('events_per_hour')} events/hour")
        dw = t.get("densest_1h_window")
        if dw:
            lines.append(f"- Densest 1-hour window starts `{dw['start']}` with {dw['count']} events ({100 * dw['share']:.0f}%)")
        if not events.empty:
            lines.append("\n**Earliest events**")
            for _, r in events.sort_values("timestamp").head(5).iterrows():
                lines.append(f"- `{r['timestamp']}` {r['event_type']} user=`{r.get('user_id')}` -> `{r.get('destination_ip') or r.get('domain')}`")
        return "\n".join(lines)

    def _fmt_recommendations(self, cid: str, c: Dict[str, Any], ev: Dict[str, Any]) -> str:
        return f"**Recommended next steps for {cid}**\n\n" + "\n".join(f"{i}. {r}" for i, r in enumerate(self._recommendations(c, ev), 1))

    def _recommendations(self, c: Dict[str, Any], ev: Dict[str, Any]) -> List[str]:
        recs: List[str] = []
        n_ben = sum(1 for b in ev["benign_checks"] if b["supports_benign"])
        rare = [e for e in ev["shared_entities"] if not e["is_common_infrastructure"]]
        if n_ben >= 4 and not rare:
            recs.append(
                f"**Triage as probable false positive.** {n_ben} of {len(ev['benign_checks'])} benign checks are supported and no rare shared "
                "infrastructure exists. Verify the shared services are legitimate, then consider tuning/whitelisting."
            )
        if rare:
            vals = ", ".join(f"`{e['value']}`" for e in rare[:3])
            recs.append(f"**Investigate rare shared infrastructure** {vals}: check ownership, registration age and passive DNS; review proxy/DNS logs for the same period.")
            recs.append("**Review the involved user accounts** for unusual sign-ins and confirm whether the activity was expected.")
        if ev["rule_alerts"]["total"]:
            recs.append(f"**Review the {ev['rule_alerts']['total']} linked rule alert(s)** to see which detection rules corroborate the cluster.")
        if any("Credential" in h["hypothesis"] for h in ev["hypotheses"]):
            recs.append("**Check identity logs** for successful logins following the failed authentications.")
        recs.append("**Record an analyst disposition** (confirmed / false positive) so the decision is traceable. No automatic blocking is recommended from a candidate alone.")
        return recs

    # ------------------------------------------------------------------ report builders
    def _build_evidence_report(self, c: Dict[str, Any], ev: Dict[str, Any]) -> str:
        t = ev["temporal"]
        n_ben = sum(1 for b in ev["benign_checks"] if b["supports_benign"])
        ent_rows = "\n".join(
            f"| `{e['value']}` | {e['entity_type']} | {e['campaign_events']} | {e['global_events']} | {e['org_user_share_pct']}% | {e['rarity']} | {'common' if e['is_common_infrastructure'] else 'rare'} |"
            for e in ev["shared_entities"][:12]
        ) or "| - | - | - | - | - | - | - |"
        facts = "\n".join(f"- {f['statement']}" + (f" _(evidence: {', '.join(f['evidence'][:2])})_" if f["evidence"] else "") for f in ev["confirmed_facts"])
        hyps = "\n".join(
            f"- **{h['confidence']} confidence** - {h['hypothesis']}\n  - Signals: {'; '.join(h['supporting_signals'])}\n  - To verify: {h['to_verify']}"
            for h in ev["hypotheses"]
        )
        benign = "\n".join(
            f"- **{b['explanation']}** - {'SUPPORTED' if b['supports_benign'] else 'not supported'}: {b['observation']}" for b in ev["benign_checks"]
        )
        comp = "\n".join(f"| {x['label']} | {x['score']} | {x['weight']} | {x['contribution']} |" for x in ev["score_breakdown"]["components"])
        recs = "\n".join(f"{i}. {r}" for i, r in enumerate(self._recommendations(c, ev), 1))
        return f"""# Investigation Report: {c['campaign_id']}

> **Classification:** {ev['classification']}. All findings are derived from stored telemetry. Data in this build is synthetic.

## 1. Executive Summary
- **Risk score:** {c['risk_score']} / 100 (**{c['risk_level']}**), correlator confidence **{c['confidence_level']}**
- **Scope:** {ev['event_count']} events, {len(ev['entities'])} entities, {t.get('span_hours', 0)} h
- **Corroboration:** {ev['rule_alerts']['total']} rule alerts, {ev['anomalies']['count']} ML anomalies
- **Benign explanations supported by data:** {n_ben} of {len(ev['benign_checks'])}
- **Analyst status:** {c.get('investigation_status', 'New')}

## 2. Why These Events Were Correlated
| Signal | Score | Weight | Contribution |
|---|---:|---:|---:|
{comp}
| **Risk score** | | | **{ev['score_breakdown']['reconstructed_risk']}** |

Shared external entities (contacted by two or more users inside the cluster):

| Entity | Type | Events here | Events overall | Share of all users | Rarity | Class |
|---|---|---:|---:|---:|---:|---|
{ent_rows}

## 3. Timeline
- First event: {t.get('first_seen')}
- Last event: {t.get('last_seen')}
- Span: {t.get('span_hours')} h; median gap {t.get('median_gap_minutes')} min
- Densest 1-hour window: {100 * t.get('densest_1h_window', {}).get('share', 0):.0f}% of events

## 4. Confirmed Facts
{facts}

## 5. Hypotheses (require analyst verification)
{hyps}

## 6. Alternative Benign Explanations (tested against the telemetry)
{benign}

## 7. Recommended Next Steps
{recs}

## 8. Limitations
- The dataset is **synthetic**; results do not demonstrate production detection accuracy.
- Risk weights are heuristic and not calibrated. A high score is a prioritisation aid, not proof of malicious activity.
"""

    def _build_deterministic_report(self, campaign, events, alerts, evidence) -> str:
        """Legacy report used when structured evidence is not supplied (kept for backward compatibility)."""
        shared_infra = evidence.get("shared_infrastructure", [])
        alert_entities = evidence.get("matched_alert_entities", [])
        users = sorted(events["user_id"].dropna().unique().tolist()) if not events.empty else []
        domains = sorted(events["domain"].dropna().unique().tolist()) if not events.empty else []
        ips = sorted(events["destination_ip"].dropna().unique().tolist()) if not events.empty else []
        alert_lines = "\n".join(f"- **[{a['severity'].upper()}]** {a['title']}: {a['description']}" for a in alerts[:10]) or "- No rule-based alerts directly linked."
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

    def _answer_legacy(self, q: str, campaign, events, alerts) -> str:
        evidence = json.loads(campaign.get("evidence_json") or "{}")
        shared = evidence.get("shared_infrastructure", [])
        if "why" in q:
            return (
                f"**Detection & Risk Explanation for {campaign['campaign_id']}**\n\n"
                f"- Overall risk {campaign['risk_score']}/100 ({campaign['risk_level']})\n"
                f"- Shared infrastructure: {', '.join(shared) or 'None'}"
            )
        return self._build_deterministic_report(campaign, events, alerts, evidence)

    # ------------------------------------------------------------------ optional LLM (verified)
    @staticmethod
    def _indicators(text: str) -> Set[str]:
        return {m.lower() for m in IPV4_RE.findall(text)} | {m.lower() for m in DOMAIN_RE.findall(text)}

    def _new_indicators(self, original: str, rewritten: str) -> Set[str]:
        """Indicators (IPs/domains) present in the rewrite but absent from the verified report."""
        return self._indicators(rewritten) - self._indicators(original)

    def _refine_with_llm(self, deterministic_md: str) -> str:
        from openai import OpenAI

        kwargs: Dict[str, Any] = {"api_key": settings.openai_api_key}
        if settings.openai_base_url:
            kwargs["base_url"] = settings.openai_base_url
        client = OpenAI(**kwargs)
        resp = client.chat.completions.create(
            model=settings.openai_model,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a senior cybersecurity analyst. Rewrite the verified investigation report to be clear and "
                        "executive-ready. STRICT RULES: do not add any IP address, domain, event, number or attribution that is not "
                        "in the input; keep the confirmed-facts / hypotheses separation; keep every uncertainty."
                    ),
                },
                {"role": "user", "content": deterministic_md},
            ],
            temperature=0.2,
        )
        return resp.choices[0].message.content or deterministic_md
