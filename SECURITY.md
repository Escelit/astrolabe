# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` (`main`) | Yes |
| `< 1.0.0` | No |

---

## Reporting a Vulnerability

Astrolabe implements cryptographic encoding, validation, and on-chain Groth16 verification for Stellar Soroban smart contracts.

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report them privately via **GitHub Private Vulnerability Reporting** (under the repository's **Security** tab -> **Advisories** -> **Report a vulnerability**).

When reporting, please include:
- A clear description of the vulnerability and affected crate/package (`astrolabe-core`, `astrolabe-verifier`, `astrolabe-cli`, or `astrolabe-ts`).
- Reproduction steps, a minimal proof-of-concept, or a failing test vector.
- Potential impact (e.g., proof forgery, public-input aliasing, host panic/DoS, or spec divergence).

We aim to acknowledge reports within 72 hours and provide an assessment or remediation timeline as quickly as possible.

---

## Cryptographic Scope & Assumptions

For a detailed breakdown of Astrolabe's security invariants and verified Stellar Soroban host behaviors, see:
- [`docs/security-review.md`](docs/security-review.md)
- [`docs/phase1-findings.md`](docs/phase1-findings.md)

Please note that application-level protections (binding nullifiers, recipient addresses, contract IDs, or network passphrases into circuit public inputs to prevent Groth16 malleability and replay attacks, as well as trusted-setup ceremony security) are the responsibility of integrating contracts, though Astrolabe provides hardened templates (`PrivateVoteContract`, `NullifierClaimContract`, `MerkleMembershipContract`) to help enforce them.
