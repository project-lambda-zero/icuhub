# ADR-0023 -- AILA-rendered local account and consent flow

- Status: Accepted
- Date: 2026-12-15
- Closes: D22

## Context

The consumer authorization flow originally redirected an unauthenticated browser to ICUHUB-hosted account and consent HTML. AILA needs to render the manual account and consent experience itself without proxying passwords, duplicating ICUHUB authentication, or requiring operators to navigate raw ICUHUB API pages. The existing hosted HTML flow must remain available for same-origin browsers.

The considered options were redirect-only hosted HTML, proxying credentials through AILA, and exact-origin content negotiation on the existing ICUHUB routes. Redirect-only HTML does not meet the consumer rendering requirement. Credential proxying would disclose passwords to an additional system and create a second authentication path.

## Decision

Use `Accept: application/json` and credentialed browser fetch on the existing local-account and OAuth authorize routes. Account and consent POSTs use bounded JSON objects with declared string fields; consent `connection_id` is a string array. Hosted HTML retains URL-encoded forms. ICUHUB retains all credential verification, account state, session, CSRF, consent, and authorization-code behavior. AILA renders forms and performs only the final navigation to the registered callback URL returned by ICUHUB.

JSON responses expose the opaque authorization request ID, expiry, account capabilities, form CSRF, session-bound consent state, selected connection metadata, and final callback as appropriate. Errors contain stable safe codes and existing fixed user messages, never credentials or protocol secrets.

JSON state-changing account and consent requests require `Origin` exactly equal to `ICUHUB_AILA_ORIGIN`. Hosted HTML requests continue to require the ICUHUB public origin. CORS allows credentials only for the exact configured AILA origin. Cross-site HTTPS AILA JSON responses use `SameSite=None; Secure` for browser session, CSRF, and form cookies. Same-host HTTPS uses `SameSite=Lax; Secure` across ports. Explicit same-host loopback HTTP uses Lax without `Secure`, with cookie names that omit the Secure-only `__Host-` prefix; exact-origin CORS and Origin/CSRF checks still apply. Hosted HTML responses always retain `SameSite=Lax`. Cross-site HTTP is rejected with an actionable requirement to use HTTPS or a same-origin/same-site reverse proxy rather than emitting cookies browsers reject.

When an AILA origin is configured, verification and recovery email links target the AILA settings page and carry the one-time capability in the URL fragment. Without an AILA origin, the existing hosted fragment links remain unchanged.

## Consequences

- AILA can complete local login, signup, verification, recovery, and consent without a redirect to hosted ICUHUB HTML.
- ICUHUB remains the only system that verifies passwords and issues browser sessions and OAuth codes.
- Existing hosted HTML routes and parsers are preserved through content negotiation rather than duplicated endpoints.
- Deployments using the AILA browser flow must configure an exact HTTPS AILA origin, except for explicit loopback HTTP testbeds. Loopback HTTP account cookies require the same hostname on AILA and ICUHUB; different ports are supported. Private-CA HTTPS requires explicit OS/browser and Python client trust configuration, never disabled verification.
- No new runtime dependency or parallel authentication service is introduced.

## Requirements affected

- D22 consumer-rendered account and consent behavior.
- Existing personal local authentication, consumer OAuth, browser CSRF, and exact-origin CORS requirements.
