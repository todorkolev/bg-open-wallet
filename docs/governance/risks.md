# Рискове и съзнателни компромиси

[← Operations](../delivery/operations.md) · [Governance index](README.md) · [Wiki начало](../README.md) · [Решения →](decision-register.md)

Това е каноничният project risk register. Риск се затваря само когато
accountable owner приеме посоченото exit evidence. `UNASSIGNED` е blocker, не
owner. Решение по `Q-##` не се счита за взето, докато няма съответен `DEC-###`
запис. Допустими status стойности са `OPEN`, `MITIGATING`, `ACCEPTED` и
`CLOSED`; `CLOSED` изисква evidence link при следваща implementation фаза.

| ID | Риск | Влияние | Мярка | Accountable owner | Status / review | Exit evidence / governing decision |
|---|---|---|---|---|---|---|
| <a id="r-01"></a>R-01 | Националният закон/роли не са финализирани | блокира legal authority и production operator | role-neutral architecture; no compliance overclaim | `UNASSIGNED` — Legal/Institutional lead | `OPEN` · M0 | приет role/RACI instrument и [Q-01](decision-register.md#q-01) → `DEC-001` |
| <a id="r-02"></a>R-02 | Националната certification scheme закъснява | evidence може да не съвпадне с финалната схема | ранна CAB консултация; modular evidence | `UNASSIGNED` — Certification lead | `OPEN` · M0 | scheme/CAB scope mapping и [Q-12](decision-register.md#q-12) → `DEC-012` |
| <a id="r-03"></a>R-03 | EUDI RI е demo/reference quality | security/reliability gaps | production hardening; independent review; no demo defaults | `UNASSIGNED` — Engineering lead | `OPEN` · M1 | component gap review, threat model и verified hardening backlog |
| <a id="r-04"></a>R-04 | Пинованият protocol profile се променя | rework/interoperability risk | change watch; compatibility gates; controlled freeze | `UNASSIGNED` — Conformance lead | `OPEN` · each baseline review | approved pins, impact record и [Q-02](decision-register.md#q-02) → `DEC-002` |
| <a id="r-05"></a>R-05 | Достъпът до authoritative sources се забавя | PID issuance остава synthetic | synthetic adapter + contract tests; early institutional owner | `UNASSIGNED` — Integration lead | `OPEN` · M1 | authorised source contract, fixtures и [Q-05](decision-register.md#q-05) → `DEC-005` |
| <a id="r-06"></a>R-06 | QTSP не поддържа силния AER/SAM profile | QES assurance отслабва | hard contract gate; simulator; reject bearer-only flow | `UNASSIGNED` — QES lead | `OPEN` · M2 | testable QTSP annex and evidence under [Q-18](decision-register.md#q-18) |
| <a id="r-07"></a>R-07 | Production free-QES няма funding/entitlement policy | production obligation не може да се изпълни | no production claim; fund and approve entitlement model | `UNASSIGNED` — Product/Institutional owner | `OPEN` · M2 | approved [Q-11](decision-register.md#q-11)/[Q-13](decision-register.md#q-13) decisions and budget |
| <a id="r-08"></a>R-08 | TEE hardware/attestation не е наличен | high-assurance backend profile се отлага | HSM/hardened fallback only via explicit deviation | `UNASSIGNED` — Security platform lead | `OPEN` · M2 | measured profile, negative tests and [Q-09](decision-register.md#q-09) decision/deviation |
| <a id="r-09"></a>R-09 | CPU/TEE vendor е доверителен корен | sovereignty и side-channel risk | defense in depth; multi-platform evaluation; limited scope | `UNASSIGNED` — Security architect | `OPEN` · M2 | trust/dependency assessment and Q-09/Q-25 decisions |
| <a id="r-10"></a>R-10 | iOS binary reproducibility е ограничена | weaker public verification | source/dependency/provenance transparency; independent build review | `UNASSIGNED` — Release lead | `OPEN` · M3 | documented reproducibility boundary and [Q-23](decision-register.md#q-23) evidence |
| <a id="r-11"></a>R-11 | Transparency entries станат linkable | необратим privacy риск | no identity hashes; separated objectives; DPIA gate | `UNASSIGNED` — Privacy lead | `OPEN` · before real data | approved DPIA/tests and [Q-08](decision-register.md#q-08)/[Q-14](decision-register.md#q-14) decisions |
| <a id="r-12"></a>R-12 | Witness collusion или outage | split view може да остане незабелязан | diverse witnesses, gossip, archives, governed quorum | `UNASSIGNED` — Transparency operator | `OPEN` · M3 | equivocation/outage drill and [Q-17](decision-register.md#q-17) decision |
| <a id="r-13"></a>R-13 | rQES зависи от network/QTSP | няма offline signing | clear UX; retry; provider portability; no false offline promise | `UNASSIGNED` — QES product owner | `OPEN` · M3 | outage/portability tests and approved [Q-11](decision-register.md#q-11) profile |
| <a id="r-14"></a>R-14 | WYSIWYS на compromised device | user може да бъде подведен | device hardening, canonical rendering, optional independent channel | `UNASSIGNED` — Mobile security lead | `OPEN` · M3 | abuse-case tests, residual-risk acceptance and independent review |
| <a id="r-15"></a>R-15 | Multiple wallets усложняват entitlement/fraud | QES cost и revocation confusion | per-unit lifecycle; decoupled QES entitlement | `UNASSIGNED` — Product owner | `OPEN` · M2 | lifecycle/fraud tests and [Q-13](decision-register.md#q-13) decision |
| <a id="r-16"></a>R-16 | Operational model остане неуточнен | „пилот без собственик“ | runbooks and handoff criteria remain gated | `UNASSIGNED` — Programme owner | `OPEN` · before M4 | named operator, SLO/budget/authority and [Q-16](decision-register.md#q-16) decision |
| <a id="r-17"></a>R-17 | Scope creep преди target delivery | пропуснат core/evidence | MVP guardrails; change control; optional work after core gates | `UNASSIGNED` — Programme/Product owner | `OPEN` · each milestone | approved Pilot Charter under [Q-03](decision-register.md#q-03) and change log |
| <a id="r-18"></a>R-18 | Logs/TEE създават false sense of security | governance bypass остава | precise guarantees, red-team abuse cases, independent review | `UNASSIGNED` — Security governance lead | `OPEN` · M4 | security-exit assessment with no unresolved Critical/High |
| <a id="r-19"></a>R-19 | Offline status е stale | revoked credential може да бъде приет | risk-class freshness and visible evidence | `UNASSIGNED` — Trust/Status owner | `OPEN` · M3 | stale/unknown matrix and [Q-15](decision-register.md#q-15) decision |
| <a id="r-20"></a>R-20 | Cross-border matching не е проверено | пилотът остава national-only | independent issuer/verifier target and 2025/846 tests | `UNASSIGNED` — Interoperability lead | `OPEN` · M4 | cross-border test report against pinned baseline |
