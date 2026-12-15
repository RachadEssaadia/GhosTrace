# Investigation Report: CAMP-011

> **Classification:** Candidate campaign (system-generated, unconfirmed). All findings are derived from stored telemetry. Data in this build is synthetic.

## 1. Executive Summary
- **Risk score:** 42.26 / 100 (**Medium**), correlator confidence **High**
- **Scope:** 263 events, 82 entities, 65.03 h
- **Corroboration:** 8 rule alerts, 78 ML anomalies
- **Benign explanations supported by data:** 0 of 7
- **Analyst status:** New

## 2. Why These Events Were Correlated
| Signal | Score | Weight | Contribution |
|---|---:|---:|---:|
| Graph evidence | 55.76 | 0.4 | 22.3 |
| Anomaly evidence (Isolation Forest) | 51.0 | 0.35 | 17.85 |
| Temporal evidence | 8.45 | 0.25 | 2.11 |
| **Risk score** | | | **42.26** |

Shared external entities (contacted by two or more users inside the cluster):

| Entity | Type | Events here | Events overall | Share of all users | Rarity | Class |
|---|---|---:|---:|---:|---:|---|
| `185.220.65.129` | IP | 149 | 149 | 8.0% | 0.1664 | rare |
| `91.214.80.78` | IP | 151 | 151 | 8.0% | 0.166 | rare |
| `update-cdn-node.top` | Domain | 250 | 250 | 8.0% | 0.1532 | rare |
| `corp.internal` | Domain | 7 | 1525 | 100.0% | 0.12 | common |

## 3. Timeline
- First event: 2026-03-01T13:52:41
- Last event: 2026-03-04T06:54:33
- Span: 65.03 h; median gap 0.27 min
- Densest 1-hour window: 69% of events

## 4. Confirmed Facts
- The cluster contains 263 events involving 82 external/user entities. _(evidence: EVT-DA807D412D6A, EVT-B29E6B9F204C)_
- Activity ran from 2026-03-01T13:52:41 to 2026-03-04T06:54:33 (65.03 h). _(evidence: EVT-DA807D412D6A, EVT-B29E6B9F204C)_
- 4 distinct user account(s) appear in these events.
- IP:185.220.65.129 is contacted by 4 distinct users (149 events here, 149 globally; 1.49% of all events). _(evidence: EVT-0711B2552DA1, EVT-7AE708541342)_
- IP:91.214.80.78 is contacted by 4 distinct users (151 events here, 151 globally; 1.51% of all events). _(evidence: EVT-907EDE36781A, EVT-860C325DC1C1)_
- Domain:update-cdn-node.top is contacted by 4 distinct users (250 events here, 250 globally; 2.5% of all events). _(evidence: EVT-907EDE36781A, EVT-860C325DC1C1)_
- Domain:corp.internal is contacted by 3 distinct users (7 events here, 1525 globally; 15.25% of all events). _(evidence: EVT-B29E6B9F204C, EVT-4E701B2C1232)_
- 8 rule alert(s) are attached to events in this cluster. _(evidence: ALT-116640BEB6, ALT-46E6E22BE3)_
- Isolation Forest flagged 78 of 263 events as anomalous.

## 5. Hypotheses (require analyst verification)
- **High confidence** - Several users interacted with the same rare infrastructure in a coordinated way.
  - Signals: 3 rare shared external entit(ies); 8 corroborating rule alert(s); 78 ML anomalies; events concentrated in one hour
  - To verify: Check whether the shared IP/domain belongs to a known business service; review proxy/DNS logs for the same time window.
- **Low confidence** - Some domains may be used for phishing or command-and-control (suspicious TLD).
  - Signals: TLD pattern matches detection rule list: update-cdn-node.top
  - To verify: Check domain registration age, passive DNS and whether users reached it via email or web.
- **Medium confidence** - Credential guessing or account takeover attempts may be involved.
  - Signals: 50 failed authentication events across 4 account(s)
  - To verify: Correlate with identity-provider logs and check for subsequent successful logins.

## 6. Alternative Benign Explanations (tested against the telemetry)
- **Traffic to popular / shared services (CDN, SaaS, cloud)** - not supported: 1% of infrastructure references point at entities that are common (contacted by ≥50% of all users in the dataset).
- **Statistically ordinary activity (no behavioural anomaly)** - not supported: 78 of 263 events (30%) were flagged by Isolation Forest.
- **Normal business-hours work pattern / scheduled maintenance** - not supported: 96% of events fall in off-hours (22:00-05:59 UTC).
- **Unrelated events that merely overlap in a long time span** - not supported: Activity spans 65.0 h; densest 1-hour window holds 69% of events.
- **No independent corroboration from detection rules** - not supported: 8 rule alert(s) are linked to events in this cluster.
- **Shared infrastructure is generic rather than rare** - not supported: 3 of 4 shared external entities are rare (used by < 50% of all users).
- **Infrastructure is used across the whole organisation (typical of popular services)** - not supported: 1 of 4 shared entities are contacted by ≥50% of all users; 3 are used by a small group only.

## 7. Recommended Next Steps
1. **Investigate rare shared infrastructure** `185.220.65.129`, `91.214.80.78`, `update-cdn-node.top`: check ownership, registration age and passive DNS; review proxy/DNS logs for the same period.
2. **Review the involved user accounts** for unusual sign-ins and confirm whether the activity was expected.
3. **Review the 8 linked rule alert(s)** to see which detection rules corroborate the cluster.
4. **Check identity logs** for successful logins following the failed authentications.
5. **Record an analyst disposition** (confirmed / false positive) so the decision is traceable. No automatic blocking is recommended from a candidate alone.

## 8. Limitations
- The dataset is **synthetic**; results do not demonstrate production detection accuracy.
- Risk weights are heuristic and not calibrated. A high score is a prioritisation aid, not proof of malicious activity.
