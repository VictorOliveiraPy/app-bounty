# Target Triage Report - Critical Bug Hunting

Date: 2026-05-15

This is a passive triage only. No active exploitation, fuzzing, auth bypass,
race testing, RCE probing, or high-volume scanning was performed against third
party targets. Active testing should start only after confirming the official
program scope and rules for the exact host/app/account.

## Executive Ranking

| Rank | Target group | Promise | Recommended focus | Scope confidence |
|---:|---|---|---|---|
| 1 | Arc testnet RPC endpoints | High | JSON-RPC correctness, auth/rate-limit assumptions, malformed read-only calls, node/provider diffing | Medium-high |
| 2 | Banco Plata | High if scope is verified | auth, IDOR, account recovery, mobile/API business logic | Low-medium |
| 3 | PayPal brands | High reward, high difficulty | subsidiary/API/business-logic edges, auth bypass, IDOR, reset flows | Medium |
| 4 | OPPO Security/OSRC | Medium | report portal auth, IDOR, uploads, account/session boundaries | High for disclosure, variable for bounty |

## 1. Arc Testnet RPC

Targets:

- `https://rpc.drpc.testnet.arc.network`
- `https://rpc.quicknode.testnet.arc.network`
- `https://rpc.blockdaemon.testnet.arc.network`
- `https://rpc.testnet.arc.network`

Current safe probe result:

- A dedicated `apisec rpc arc-testnet` module was added and executed with
  read-only JSON-RPC calls, including extended fixed-block comparison.
- `rpc.quicknode.testnet.arc.network` and `rpc.testnet.arc.network` report
  `admin` and `debug` via `rpc_modules`.
- Both endpoints accept `debug_getBadBlocks`.
- Both endpoints route `debug_traceTransaction` far enough to return
  `transaction not found` for a fake transaction hash, instead of rejecting the
  method as unsupported.
- `admin_nodeInfo`, `admin_peers`, and `txpool_status` were blocked.
- No real transaction trace, block trace, transaction submission, or load test
  was performed.
- Fixed-block hashes and simple state reads matched across providers in the
  latest extended run.
- Latest block height drift was observed and should be monitored over time.

Why it is promising:

- Official Arc docs list these as public testnet HTTP/WebSocket RPC endpoints.
- Arc announced a HackerOne bug bounty campaign for the testnet before mainnet.
- The stated target area is network safety, liveness, correctness, and
  reliability, which maps well to RPC consistency bugs.
- Testnet infrastructure is usually safer to validate than production banking
  or payment flows, as long as the bounty scope permits it.

Best scanner mode:

- Build an `rpc-focus` module rather than generic web scanning.
- Start with safe read-only JSON-RPC calls:
  `web3_clientVersion`, `eth_chainId`, `eth_blockNumber`,
  `eth_getBlockByNumber`, `eth_getLogs` with tiny ranges.
- Compare responses across providers for correctness drift.
- Add malformed but non-state-changing JSON-RPC envelope tests.
- Do not call transaction submission, debug, trace, admin, personal, or engine
  methods unless explicitly permitted.

Priority bug classes:

- Provider inconsistency causing wrong balances, blocks, logs, chain ID, or
  receipt status.
- Unintended debug/admin/trace method exposure.
- Request-size or range handling that causes resource exhaustion signals.
- Cache poisoning or stale RPC data.
- Incorrect error handling that leaks internal provider details.

## 2. Banco Plata

Target:

- `https://bancoplata.mx/es`

Why it is promising:

- Banking/fintech target with naturally high-impact flows: login, onboarding,
  payments, cards, account recovery, documents, KYC, statements, support.
- A third-party bug bounty mirror lists `*.bancoplata.mx` as bounty-eligible,
  but I did not verify an official policy from Banco Plata in this pass.

Best scanner mode:

- Do not actively scan until official scope is confirmed.
- Once confirmed, focus on authenticated API/mobile flows:
  auth/session, reset password, IDOR, document upload, statements, card/payment
  business logic, privilege/tenant boundaries.
- Use two test accounts you control.

Priority bug classes:

- Account takeover via reset/recovery/session handling.
- IDOR on statements, KYC documents, cards, support tickets.
- Business logic flaws in transfers, card controls, fees, cashback, limits.
- Upload/file retrieval ownership failures.

## 3. PayPal Brands

Targets/brands supplied:

- PayPal
- Venmo
- Xoom
- Braintree Payments
- Swift Financial / Loanbuilder
- Hyperwallet
- `http://paypal.com/`

Why it is promising:

- PayPal has a mature HackerOne program and historically high bounty activity.
- HackerOne program listing confirms PayPal has an active managed bounty page.
- Public HackerOne blog coverage notes PayPal has complex scope and live-hacking
  payouts up to 30k in past events.
- The downside: heavily tested, mature, and likely strict about automation.

Best scanner mode:

- Avoid broad scanning of `paypal.com`.
- Use exact in-scope assets from the official HackerOne page after login.
- Prefer less-saturated subsidiary surfaces such as Hyperwallet, Loanbuilder,
  Braintree developer/API portals, Xoom flows, Venmo web/API edges.
- Focus on business logic and authorization, not header findings.

Priority bug classes:

- Payment/business-logic abuse with sandbox accounts only.
- OAuth/JWT/session confusion between products.
- IDOR in merchant/customer resources.
- Reset/recovery abuse and account linking issues.
- Upload/document handling in merchant onboarding.

## 4. OPPO / OSRC

Target:

- `https://security.oppo.com/en/`

Why it is promising:

- OPPO Security Center explicitly accepts vulnerability reports and points to a
  HackerOne Bug Bounty Program.
- OPPO says email reports are not eligible for reward, so HackerOne submission
  matters if bounty is the goal.
- The supplied asset is mostly the security/reporting portal, so the web surface
  may be narrower than OPPO's full product ecosystem.

Best scanner mode:

- Portal-focused low-noise audit.
- Report submission upload handling.
- Account/session/IDOR checks if researcher accounts exist.
- Do not spam report forms.

Priority bug classes:

- Report attachment upload issues.
- IDOR in report status or attachments.
- Researcher account/session auth bypass.
- OAuth/SAML/login integration bugs if present.

## Recommended Definitive Focus

Pick **Arc testnet RPC** first if the goal is to tune the tool quickly toward
critical/high-signal findings. It has a narrow surface, active testnet context,
clear public endpoints, and strong fit for a custom scanner module.

Second choice: **Banco Plata**, but only after official scope confirmation.
If valid, it has the highest business-impact potential for account recovery,
IDOR, upload, and logic flaws.

Third choice: **PayPal subsidiaries**, not the main homepage. The reward
potential is high, but the mature surface means the scanner must be precise:
authenticated API workflows, two-account authorization checks, sandbox payment
logic, and product-specific edge cases.

## Scanner Work Needed Next

1. Add an `rpc-focus` module for Ethereum JSON-RPC testnet targets.
2. Add exact scope import: paste HackerOne/Bugcrowd scope into a local YAML and
   let the tool refuse anything outside it.
3. Add authenticated two-account workflow inputs for IDOR/auth/business-logic
   testing.
4. Add report scoring that ranks candidates by payout likelihood, not just
   technical severity.
5. Keep RCE/DAST/executor tests as manual plans unless the program explicitly
   allows safe sandbox execution.

## Source Notes

- Arc docs list the four testnet RPC endpoints.
- Arc's official community post says the Arc bug bounty is live on HackerOne
  from April 9, 2026 through June 1, 2026 and targets network safety, liveness,
  correctness, or reliability.
- OPPO Security Center says researchers can submit via HackerOne or email, and
  that email reports are not eligible for reward.
- HackerOne's public program directory lists PayPal as a managed bounty program.
- A HackerOne PayPal blog post describes prior high-value PayPal live hacking
  activity and payouts.
- Banco Plata scope evidence in this pass came from a third-party mirror, so it
  needs official confirmation before active testing.
