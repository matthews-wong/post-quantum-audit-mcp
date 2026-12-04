---
name: post-quantum-audit
description: Audit a codebase or deployment for post-quantum cryptography readiness, TLS and SSH negotiation, certificate chains, token signing, hashes, key management and crypto inventory gaps.
---

Use `pqc_audit` on the target workspace when inventory or telemetry is available. Use `pqc_scan` for static discovery and read the audit and primitives guides with `pqc_read_guide`. If MCP is unavailable, run the helper by absolute path with `scan --workspace <target>` and `guide audit`.

1. Use `pqc_review_cbom` for a supplied CycloneDX JSON inventory. Follow `page.nextCursor` until null or the review budget is reached. If interrupted, report reviewed and remaining counts. Include its coverage counts and confirm declared algorithms using runtime evidence. Review scope and coverage before reporting findings. Inspect flagged locations for actual usage, including protocol allow/deny semantics, secrets, comments, tests and dependency defaults. Include effective runtime libraries or providers, proxies and managed settings.
2. Trace each traffic leg from clients through the edge, origin, services and egress. For Cloudflare, read the cloudflare guide. Use `pqc_cloudflare_traffic_file` for a supplied workspace Logpush file. Report missing group counts alongside observed groups. Use owner-approved endpoint observations or provider telemetry. The optional `pqc_tls_observe` tool measures one handshake.
3. Supply an inventory to `pqc_audit` or call `pqc_assess` with one observation per cryptographic role and leg. Include confidentiality or trust lifetime, criticality and evidence type. Review session key establishment, credential signatures and certificate-chain trust independently. Check public P-256 CA chains against the browser policy in the briefing.
4. Deliver location or deployment evidence, actionable priority, owner or component, recommended migration and verification steps. State coverage gaps and label algorithm mentions as leads until confirmed. Shorten excerpts and omit secrets.
