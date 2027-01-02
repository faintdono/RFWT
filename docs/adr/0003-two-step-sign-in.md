# ADR-0003: Two-step sign-in with time-based codes

**Status:** Proposed
**Date:** 2026-12-08
**Deciders:** RFWT maintainer

## Context

RFWT holds client evidence and was protected by passwords alone. It often runs
on isolated networks, so a second factor cannot depend on an outside service.

## Decision

Users can turn on RFC 6238 codes (HMAC-SHA1, six digits, 30 seconds) from any
authenticator app, with ten single-use recovery codes.

- Signing in takes password and code in one step. A wrong code reads the same as
  a wrong password and counts toward the same lockout.
- One step of clock drift is allowed each way. A code works once.
- Turning it on signs out the account's other sessions.
- An administrator can reset it for someone else.
- API tokens are unaffected: they are separate credentials with their own scope
  and expiry.

## Consequences

- The shared secret must be readable to check codes, so it is stored unencrypted
  until encryption at rest exists. Anyone who can read the database can generate
  codes. Recovery codes are stored as SHA-256 hashes.
  Since ADR-0005 the secret can be sealed with a key the operator supplies,
  and recovery codes are 80 random bits (they were 40, which could be found
  from a copy of the database). Only the hash of a code is stored, so its
  length cannot be read back: codes are marked when they are made
  (`recovery_codes.strong`), and a person whose codes lack the mark is told
  to set two-step sign-in up again.
- Codes depend on the server clock; an isolated server needs a time source.
- It is optional per user. Requiring it for everyone is not decided.
- An administrator who loses both device and recovery codes, with no second
  administrator, has no way back in from the interface.
- WebAuthn security keys were not chosen: they need a stable HTTPS origin, which
  local workspaces and some internal deployments do not have.
- OIDC and LDAP remain separate roadmap items.
