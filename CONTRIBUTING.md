# Contributing to SwiftyKaspa

Thanks for your interest in improving SwiftyKaspa! This is a cryptography and
consensus-sensitive project, so contributions are held to a high correctness
bar. The guidelines below keep that manageable.

## Getting started

```bash
git clone https://github.com/pichukov/swifty-kaspa.git
cd swifty-kaspa
swift build
swift test
```

Requires Swift 6.1+ (Xcode 16+). The package builds in the Swift 6 language
mode with strict concurrency; new code must be `Sendable`-clean.

## Ground rules for correctness

SwiftyKaspa mirrors [rusty-kaspa](https://github.com/kaspanet/rusty-kaspa)
byte-for-byte. When you touch anything consensus-relevant — hashing, sighash,
serialization, mass, addresses, the script engine — you must:

1. **Match the reference.** Cross-check behavior against rusty-kaspa v2.0.1
   (or the version noted in the code) and cite the source file in your PR.
2. **Add or extend golden-vector tests.** Prefer vectors extracted from
   rusty-kaspa's own suites. A change without a test that would have caught a
   regression will not be merged.
3. **Keep `swift test` green**, including the script corpus tests. If your
   change is network-facing, also run `KASPA_LIVE_TESTS=1 swift test` and note
   the result.

## Code style

- Match the surrounding code: naming, formatting, and comment density.
- Public API gets DocC (`///`) with a one-line summary and, where relevant,
  `- Parameters:` / `- Returns:` / `- Throws:`.
- Keep comments meaningful — algorithm/byte-layout notes and spec references
  are welcome; restating the code is not.
- Don't broaden access levels beyond what the API needs.

## Pull requests

- Keep PRs focused; one logical change per PR.
- Describe **what** changed, **why**, and **how it was verified** (which
  vectors/tests).
- Update `README.md` / examples if you change public behavior.
- By contributing, you agree your work is licensed under the project's
  [MIT License](LICENSE).

## Security issues

Do not file public issues for vulnerabilities. Follow [`SECURITY.md`](SECURITY.md).
