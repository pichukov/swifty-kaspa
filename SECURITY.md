# Security Policy

SwiftyKaspa handles private keys, seeds, and real funds. Security reports are
taken seriously.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report privately through one of:

- GitHub's [private vulnerability reporting](https://github.com/pichukov/swifty-kaspa/security/advisories/new) (Security ▸ Report a vulnerability), or
- email the maintainer at the address on the GitHub profile.

Include, where possible:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- affected version/commit,
- any suggested remediation.

You can expect an initial acknowledgement within a few days. We'll work with
you on a fix and coordinated disclosure, and credit you in the release notes
unless you prefer to remain anonymous.

## Scope

In scope:

- Key/seed handling, signing, sighash, and address derivation.
- Transaction and script construction/serialization correctness that could
  cause loss of funds.
- The script engine's consensus parity.
- At-rest key storage (`KaspaStore`) and its Keychain/Secure Enclave usage.
- Network parsing (wRPC/REST) crashes or memory-safety issues on untrusted input.

Known limitations (documented, not vulnerabilities):

- Private keys and derived seeds are held in `SecureBytes` — page-locked
  (`mlock`) buffers that are zeroed (`memset_s`) on release. Residual exposure
  remains for the BIP-39 mnemonic **phrase** (a Swift `String`, which cannot be
  reliably wiped) and for any `Data` copied out via `rawBytes` / `seed()`;
  prefer the `withSecretBytes` / `secureSeed()` accessors and keep such copies
  short-lived.
- The software fallback in `KaspaStore` (no Secure Enclave present) offers
  Keychain-ACL protection only.
- The spending-limit vault caps a single transaction, not a rate over time.

## Supported versions

This project is pre-1.0; security fixes are applied to the latest release.
Pin to a released tag and upgrade promptly when advisories are published.

## Handling of secrets

- Randomness comes only from `SecRandomCopyBytes` / CryptoKit.
- No credentials, keys, or seeds are committed to this repository.
- Default network endpoints are public Kaspa infrastructure used as opt-in
  fallbacks; you supply your own node URL for the primary wRPC client.
