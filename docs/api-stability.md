# API stability commitments

This document records the stability commitments made ahead of the 1.0
freeze (decisions recorded 2026-11-28). It states what callers and
integrators may rely on today, in plain terms. The full freeze — the
tier list and the change rules that bind 1.x — will be published with
the 1.0 release; nothing here will be weakened by it.

## Guard string coercion is contractual

`Guard.detect`, `Guard.evaluate` and `Guard.sanitize` accept plain
strings for the recipient and the purpose, and the mapping is part of
the public API, not an implementation accident:

- A recipient string is matched case-insensitively against the trust
  level values (`LOCAL`, `INTERNAL_TRUSTED`, `EXTERNAL_APPROVED`,
  `EXTERNAL_UNKNOWN`, `EXTERNAL_BLOCKED`), with `-` accepted in place
  of `_`. A string that matches nothing is treated as
  `EXTERNAL_UNKNOWN` — an unrecognised recipient never gains trust by
  being unrecognised.
- A purpose string is matched case-insensitively against the `Purpose`
  values (for example `external_ai_assistance`). A string that matches
  nothing maps to `Purpose.UNKNOWN`, which policy treats as
  undeclared.

These mappings will not change silently: renaming a trust level or a
purpose value, or changing what an unrecognised string maps to, is a
breaking change under the freeze rules.

## The gateway refusal body is a wire contract

When the HTTP gateway withholds a request, the response body has a
fixed shape that client code may parse and rely on:

- HTTP 403 with `code` `BLOCK` and `type` `privacy_guard_block` when
  the verdict is BLOCK;
- HTTP 403 with `code` `ASK` and `type` `privacy_guard_ask` when a
  human grant is required;
- HTTP 422 with `code` `SANITIZE_FAILED` and `type`
  `privacy_guard_verification_failed` when a rewritten payload fails
  re-verification.

```json
{
  "error": {
    "message": "Request withheld by medical privacy guard (BLOCK)",
    "type": "privacy_guard_block",
    "code": "BLOCK",
    "reason_codes": ["GOVERNMENT_ID_PRESENT"],
    "risk_level": "CRITICAL",
    "risk_score": 95,
    "policy_version": "external-ai-strict/1"
  }
}
```

The fields shown are the contract: `message`, `type`, `code`,
`reason_codes`, `risk_level`, `risk_score` and `policy_version` will
not be renamed or removed in 1.x. The body never echoes payload text —
it carries reason codes and risk metadata only. `reason_codes` follows
the consumer tolerance rule in
[decision-protocol.md](decision-protocol.md): new codes may appear,
and clients must surface unknown codes verbatim rather than fail.

## Audit log reading is forward-tolerant

Audit readers ignore fields they do not know, so a log written by a
newer release stays readable by older tooling; the field set is
append-only and is not a closed schema. Verification is stricter than
reading: a chained record that carries fields outside its hashed
payload fails verification, because the chain cannot vouch for
contents it cannot see (see [scope.md](scope.md)).
