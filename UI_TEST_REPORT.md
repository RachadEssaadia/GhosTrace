# UI test report

Everything below was **actually executed** on 2026-12-15 (Python 3.12, Streamlit 1.68, headless Chromium).

## 1. Automated tests: 44 passed, 0 failed
`pytest` (isolated temp database, `OPENAI_API_KEY` blank):
- 7 original tests (unchanged, still pass).
- 8 evidence / graph / investigator tests (unit-regression for the epoch bug, grounded answers, LLM indicator guard).
- 13 safety tests (upload rejection, path traversal, CSV injection, PDF, snapshots, status whitelist).
- 3 pipeline tests (run history, failed run leaves data untouched, exact reproduction of the 8 recorded experiment rows).
- 13 UI tests (Streamlit AppTest): all 9 pages render; evidence and assistant interaction; **generate → attack inspection → detection click-through with the overwrite guard and snapshot**; empty-database onboarding.

## 2. Real-browser run (Chromium, 1600 px)
| Check | Result |
|---|---|
| 9 pages load, Streamlit exception elements | **0** on every page |
| Sidebar navigation | 9 links, 3 sections |
| Graph renders real data | 110 nodes / 901 edges (subgraph of 805 / 6,361) |
| Search `185.220` | 2 matches |
| Click node (highest risk) | neighbourhood highlighted (7 neighbours kept, 1,004 elements faded) **and** Python inspector populated |
| Legend chip "IP" | visible nodes 110 → 36 |
| PDF report | rendered to image and read: headings, tables, 2 pages |
Screenshots: `docs/screenshots/`.

## 3. Bugs found by this testing (all fixed)
1. CSV formula injection not neutralised for pandas `str` dtype (security).
2. `showSidebarNavigation=false` hid the whole menu.
3. Tab CSS used a selector that does not exist in Streamlit 1.68.
4. Epoch-unit bug made a 70 h spread look like 100% in one hour.
5. "Common infrastructure" by event share mislabelled attacker infrastructure as popular; now based on user breadth.
6. Stepper showed Data=TODO while Detection=DONE; High/Medium colours indistinguishable; plotly toolbar covered legends.
7. Existing integration test overwrote the real database; now isolated.
8. PDF wrapping split words mid-word.
9. `requirements.txt` allowed Streamlit versions too old for the new code.

## 4. NOT tested (be aware)
- Firefox/Safari, phones/tablets, viewports below ~1200 px.
- Browser-side file upload widget (upload parsing is unit-tested, the widget itself is not).
- Datasets above 15,000 events through the UI; 50,000 is allowed but unmeasured.
- The optional LLM path (no API key available); only its indicator-guard is unit-tested.
- Google Fonts could not load in the sandbox (no internet); system fonts were used in screenshots.
