# Security Policy

The IBM Verify SDK for Android is used by applications to handle authentication, multi-factor authentication, FIDO2 credentials and device assessment. We take reports of security vulnerabilities seriously.

## Reporting a vulnerability

**Do not report security vulnerabilities through public GitHub issues, pull requests or discussions.**

Report them through the IBM Product Security Incident Response Team (PSIRT), which handles vulnerabilities in all IBM products and open source projects:

- **Email:** [psirt@us.ibm.com](mailto:psirt@us.ibm.com). Encrypt the message with the [IBM PGP public key](https://www.ibm.com/support/pages/ibm-security-vulnerability-management) if the report contains sensitive details.
- **HackerOne:** <https://hackerone.com/ibm>
- **IBM support or anonymous form:** see [IBM security vulnerability management](https://www.ibm.com/support/pages/ibm-security-vulnerability-management).

Reports are protected by the IBM Safe Harbor Policy described on that page.

If your finding is in a third-party dependency and not in SDK code, you can still report it. Please include the dependency, the affected version and how the SDK uses it.

### What to include

- The affected module (`core`, `authentication`, `mfa`, `fido2` or `adaptive`) and SDK version.
- A description of the issue and its impact.
- Steps to reproduce, or a proof of concept.
- Your Android version and device, if relevant.
- Whether the issue is already public.

Do not include real credentials, tokens, keys or personal data in a report. Redact them.

## What to expect

IBM PSIRT follows a risk-based process: discovery, triage, remediation and disclosure. IBM does not disclose or confirm vulnerabilities until the analysis is complete and a fix or mitigation is available. Fixes are published as a new SDK release and, where appropriate, an IBM security bulletin. See [IBM security vulnerability management](https://www.ibm.com/support/pages/ibm-security-vulnerability-management) for details.

## Supported versions

Security fixes are made in the latest release of the SDK. Upgrade to the [latest release](https://github.com/ibm-verify/verify-sdk-android/releases/latest) to receive them. Release notes are in [`docs/releases/`](docs/releases).

## Scope

In scope:

- Code in the `sdk/` modules that is published as part of the SDK.
- The build and release workflows in `.github/workflows/` and the Gradle build in `build-logic/`, where an issue could affect the integrity of published artifacts.

Out of scope:

- The sample apps under `examples/`, except where they show an insecure pattern that applications are likely to copy.
- Findings that need a rooted or already compromised device and no SDK weakness.
- Behaviour that an application enables on purpose, such as the documented, opt-in on-premise certificate bypass (see [`docs/SSL_CERTIFICATE_BYPASS.md`](docs/SSL_CERTIFICATE_BYPASS.md)). Reports that the bypass can be triggered without both the QR code flag and `NetworkHelper.allowInsecureSSL = true` are in scope.

## Security practices in this repository

- **Logging:** the SDK does not log tokens, key material, DPoP proofs or response bodies. See the 3.2.15 release notes.
- **Network:** TLS certificate validation is on by default. Skipping it needs two opt-ins (see [`docs/SSL_CERTIFICATE_BYPASS.md`](docs/SSL_CERTIFICATE_BYPASS.md)). Applications can enable Certificate Transparency through `NetworkHelper.certificateTransparencyInterceptor`.
- **Dependencies:** versions are managed in `gradle/libs.versions.toml`, and Gradle verifies downloaded artifacts against SHA-256 checksums in `gradle/verification-metadata.xml`. Changes to that file need review.
- **CI and releases:** workflows use pinned actions, read-only default permissions and no persisted checkout credentials. Publishing is a separate job with its own permissions, and the AARs have a build provenance attestation.
- **Secret scanning:** `detect-secrets` runs as a pre-commit hook. Never commit credentials, keystores or API keys.
- **Ownership:** build scripts, workflows and security configuration are protected by [`CODEOWNERS`](.github/CODEOWNERS).

## Hardening your application

- Store tokens and key material in encrypted storage backed by the Android Keystore. The SDK does not store them for you.
- Strip `Log.v/d/i` in release builds with R8, and do not set `NetworkHelper.logLevel` to `BODY` or `ALL` in release builds. See the core module README.
- Keep the SDK and its transitive dependencies up to date.
