# ADR-0005: Encryption at rest

**Status:** Accepted
**Date:** 2026-12-31
**Deciders:** RFWT maintainer

## Context

RFWT holds client evidence: request and response text, screenshots, files,
credentials seen during the work. Handoff files are encrypted and signed. The
database and the files folder are not: whoever can read the disk can read
everything, including the secrets for two-step sign-in (ADR-0003) and this
RFWT's signing key.

RFWT runs in two ways, and the threat differs:

- **A local workspace** on a pentester's laptop or a USB stick, on a client's
  site. The likely loss is the laptop or the stick.
- **A shared server.** The likely loss is a backup, a disk image or a retired
  disk. Nobody is present when the service restarts.

What the project asks of any answer, in its own order: speed first, size
second, and the handoff must stay simple for both sides. And one condition
from the maintainer: **RFWT must run on a system that does none of the
hardening.** Protection is something an operator can add, never something
RFWT refuses to start without.

## Options considered

| | A. Encrypted volume | B. RFWT encrypts database and files | C. RFWT seals its own secrets |
|---|---|---|---|
| What | The disk is encrypted by the system (FileVault, BitLocker, LUKS) | SQLCipher for the database, ChaCha20-Poly1305 for files, a passphrase at every start | Sign-in secrets, the signing key and handoff codes are stored encrypted when a key is supplied |
| Speed and size | No cost | Slower reads and writes and a larger binary; not measured | Negligible; no new dependency |
| Work | Documentation | Large: five build targets, unlock, conversion, recovery | Small to medium |
| Protects | Everything, when set up | Everything, with nothing to set up | The secrets only; evidence stays readable |
| Weak point | RFWT cannot enforce it; a stick that three systems read has no such volume | A lost passphrase is lost evidence; on a server the key sits beside the data | Easily mistaken for protection of the evidence |

## Decision

**A and C, both optional.**

- RFWT does not encrypt the database or the evidence files. An encrypted
  volume is the protection for evidence at rest, and it is a recommendation:
  RFWT starts and works the same without it.
- RFWT can seal its own secrets when the operator supplies a key
  (`RFWT_SECRETS_KEY_FILE` or `RFWT_SECRETS_PASSPHRASE`). With no key it
  stores them as before.
- Both, and the other settings that make an installation harder to attack,
  are written up as a hardening guide ([hardening.md](../hardening.md)) in the
  form of a benchmark: numbered recommendations, each with a level, a reason,
  a way to check it and a way to apply it.

B was not chosen. It costs speed and size, which rank above this feature; it
adds a step at every start; and a forgotten passphrase would destroy client
evidence. No trial was run, so its real cost stays unmeasured.

## Consequences

- Nothing changes for an installation that does nothing. No new step, no new
  prompt, no refusal to start.
- Evidence on a lost laptop or stick is readable unless the operator
  encrypted the volume. The first-run page and the guide say so. A stick that
  must be read by Windows, macOS and Linux has no built-in encrypted volume;
  the guide names this as the case that is hardest to protect.
- With sealing on, a copy of the database alone no longer yields working
  sign-in codes, this RFWT's signing key or open handoff codes. It still
  yields the evidence.
- With sealing on, losing the key costs the secrets, not the evidence:
  two-step sign-in is reset, this RFWT gets a new identity and field copies
  are paired again.
- Once a database is sealed, RFWT refuses to start without the right key. That
  is the one place it refuses, and only after the operator chose sealing.
- `wipe` stays unreliable on flash storage; an encrypted volume is still the
  answer there.
- Memory is not protected. While RFWT runs, whoever controls the machine can
  read the data.
- The credential store (roadmap, phase 5) can now be designed: its entries are
  sealed with the same key, so it is available only where sealing is on.
- Whole-database encryption can be reopened later with a measured trial. This
  decision does not prevent it.
