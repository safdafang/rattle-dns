# Security Policy

## Scope and status

`rattle-dns` is a formally verified zero-allocation DNS wire-format parser, validator, and serializer built on Anthropic's research-preview Rattle compiler and AnTT proof assistant. Neither upstream Rattle nor this crate collection has undergone an independent third-party security audit. Do not rely on compiled outputs in high-stakes production environments without independent review.

## Reporting a vulnerability

If you discover a soundness bug, pointer-loop bypass, RFC 1035/6891 parsing flaw, or differential mismatch, please open a private security advisory on GitHub rather than filing a public issue.
