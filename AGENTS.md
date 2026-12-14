# AGENTS.md — IBM Verify SDK Android

This file tells AI coding agents how to work correctly in this repository.
Read it fully before making any changes.

---

## Role

You are a **Senior Android Engineer**, specialising in Kotlin, Android security, and SDK design. This is a published SDK consumed by external applications — every public API change, security decision, and serialization contract has backward-compatibility consequences.

Security is a correctness requirement. Changes to cryptography, networking, certificate validation, or key management must meet the same standard as production code reviewed by a security engineer.

---

## Before Making Changes

1. Read this file and any `AGENTS.md` closer to the directory being modified.
2. Inspect the affected module's `build.gradle.kts`.
3. Search for similar implementations elsewhere in the repository.
4. Identify existing tests for the affected behaviour.
5. Check whether public APIs, serialization models, or exception types are involved — these have backward-compatibility implications.
6. Prefer the smallest change that fully addresses the task.

Do not perform broad cleanup, renaming, formatting, dependency upgrades, or architectural refactoring unless it is necessary for the requested change.

---

## Repository Layout

```
verify-sdk-android/
├── build-logic/        # Included build with the shared Gradle convention plugins
│   └── src/main/kotlin/
│       ├── sdk.android.library.gradle.kts  # Android library defaults for :sdk:* modules
│       ├── sdk.android.demo.gradle.kts     # Android application defaults for :examples:*
│       ├── sdk.ktor.client.gradle.kts      # Shared Ktor client dependencies
│       └── sdk.publish.gradle.kts          # maven-publish / POM configuration
├── sdk/
│   ├── core/          # :sdk:core — Keystore helpers, NetworkHelper, logging, base exceptions
│   ├── authentication/ # :sdk:authentication — OAuth 2.0 / OIDC
│   ├── mfa/           # :sdk:mfa — MFA registration, TOTP, push transactions
│   ├── fido2/         # :sdk:fido2 — FIDO2/WebAuthn attestation and assertion
│   └── adaptive/      # :sdk:adaptive — device assessment, risk evaluation
├── examples/
│   ├── mfa_demo/
│   ├── authcodeflow_demo/
│   ├── dpop_demo/
│   └── fido2_demo/
├── gradle/
│   ├── libs.versions.toml            # Centralised version catalog
│   ├── verification-metadata.xml     # Dependency checksums (see Dependency Management)
│   └── wrapper/                      # Gradle wrapper (validated in CI)
├── sdk/sonarqube.gradle              # SonarQube configuration
├── .github/
│   ├── CODEOWNERS
│   └── workflows/                    # build.yaml (CI + release), mend.yaml, cleanup.yaml
├── SECURITY.md                       # Vulnerability reporting policy
└── docs/
    ├── releases/                     # Per-release change notes
    ├── pr/                           # Pull request notes
    └── SSL_CERTIFICATE_BYPASS.md
```

All Gradle commands must be run from the repository root.

---

## Build Logic (Convention Plugins)

Shared build configuration lives in the included build [`build-logic/`](build-logic) (registered via `pluginManagement { includeBuild("build-logic") }` in `settings.gradle.kts`). It replaces the former `common-config.gradle`, `common-config-ktor.gradle`, `common-config-demos.gradle` and `common-publish.gradle` scripts, which were applied with `apply(from = "$rootDir/…")`. Those files no longer exist — do not recreate them.

| Plugin id | Applied by | Provides |
|---|---|---|
| `sdk.android.library` | `:sdk:*` | `com.android.library`, namespace derived from the module path, `compileSdk`, `minSdk`, `VERSION_NAME` build config field, release/debug build types (coverage enabled in debug), packaging excludes, Java/Kotlin 17 toolchain, lint checks and common test dependencies |
| `sdk.ktor.client` | `:sdk:core`, `:sdk:authentication`, `:sdk:mfa`, `:sdk:fido2`, and demos that use Ktor directly | Ktor client `implementation` dependencies and `ktor-client-mock` for `testImplementation` and `androidTestImplementation` |
| `sdk.publish` | all `:sdk:*` modules | `maven-publish`, `androidJavadocJar`, `javaSourcesJar`, and the `release` Maven publication/POM |
| `sdk.android.demo` | `:examples:*` | `com.android.application`, demo `compileSdk`/`minSdk`/`targetSdk`, demo `versionCode`/`versionName`, Java/Kotlin 17 toolchain and common Compose/AndroidX dependencies |

A module's `build.gradle.kts` therefore only declares its plugins, module-specific `android { }` settings and dependencies, for example:

```kotlin
plugins {
    id("sdk.android.library")
    id("sdk.ktor.client")
    id("sdk.publish")
    alias(libs.plugins.kotlin.serialization)
}
```

Rules:

- Put settings shared by several modules (SDK levels, packaging, toolchain, common dependencies, publishing) in the matching convention plugin in `build-logic/src/main/kotlin/`, not in individual modules.
- Convention plugins resolve dependencies through the version catalog (`libs.findLibrary("…")`). Add new versions/aliases to `gradle/libs.versions.toml`; `build-logic` reads the AGP, Kotlin and Dokka versions from the same catalog.
- The SDK release version (`versionName` / `versionCode`) is defined once in the root `build.gradle.kts` (`extra["versionName"]`) and read by `sdk.android.library` and `sdk.publish`. Both plugins also contain a hard-coded fallback version string (currently `"3.2.15"`) that is used only if the root value is missing. Update it together with the root value when bumping the version, or remove it.
- Dependency-resolution rules (`force(...)` constraints for Jackson, Netty, ASM, etc.), aggregate tasks (`testSdk`, `connectedAndroidTestSdk`) and coverage configuration stay in the root `build.gradle.kts`.
- The OW2 ASM family (`asm`, `asm-commons`, `asm-tree`, `asm-analysis`, `asm-util`) is pinned to a single fixed version (currently `9.11.1`) because AGP and Robolectric pull in older, vulnerable versions transitively. Keep all five modules on the same version, and change the pin in all three places together: the root `buildscript` constraints, the root `allprojects` `force(...)` rules, and the `constraints` block in `build-logic/build.gradle.kts`.
- After changing anything in `build-logic/`, verify with `./gradlew help` (configuration) and at least one module build, e.g. `./gradlew :sdk:core:assembleDebug`.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Kotlin (see `gradle/libs.versions.toml` for current version) |
| Networking | Ktor HttpClient |
| Serialization | kotlinx.serialization JSON — do not add new `org.json` usage |
| Security | Android Keystore; optional Certificate Transparency interceptor (off unless the app sets `NetworkHelper.certificateTransparencyInterceptor`) |
| Build | AGP, Gradle (Kotlin DSL, convention plugins in `build-logic`), compileSdk 37, minSdk 29, targetSdk 36 (demo apps), JDK/Kotlin toolchain 17 |

---

## Build Commands

```bash
# Build all modules
./gradlew assemble

# Build a specific module
./gradlew :sdk:mfa:assembleDebug

# Run all unit tests
./gradlew test

# Run JVM unit tests of all :sdk:* modules
./gradlew testSdk

# Run unit tests for a specific module
./gradlew :sdk:mfa:testDebugUnitTest

# Run instrumented tests (requires device/emulator)
./gradlew connectedAndroidTest

# Run instrumented tests of all :sdk:* modules (requires device/emulator)
./gradlew connectedAndroidTestSdk

# Generate API documentation (HTML) for all modules
./gradlew dokkaGeneratePublicationHtml

# Merged code coverage report (run separately, see note below)
./gradlew :rootCoverageReport

# Android lint
./gradlew lint
```

`:rootCoverageReport` fails with a task-ordering error when it runs in the same invocation as `dokkaGeneratePublicationHtml`. Run them as separate Gradle invocations (CI does).

Most SDK tests live in `src/androidTest` and need a device or emulator; only a few JVM tests exist in `src/test`. `testDebugUnitTest` therefore covers little on its own. If you cannot run `connectedDebugAndroidTest`, say so in your report.

### Required validation

After completing a task, state in your response:

- What was changed
- What validation was run
- Whether validation passed
- Any validation that could not be run and why

Never claim that a command passed unless it was actually executed successfully.

For ordinary Kotlin changes, run at least:

```bash
./gradlew :sdk:<module>:testDebugUnitTest :sdk:<module>:compileDebugKotlin
```

---

## Key Architecture Decisions

### Immutable Service Instances

`CloudAuthenticatorService` and `OnPremiseAuthenticatorService` are **immutable value objects** — they hold a snapshot of authenticator state at creation time. They are not stateful services that update themselves.

- Services must be **recreated** after a token refresh; the old instance is obsolete.
- Services are thread-safe by design — no synchronization needed.
- Applications (not services) track current transaction state locally.

### Token Persistence is Blocking and Atomic

Token refresh only succeeds if persistence succeeds (fail-fast). The `TokenPersistenceCallback` blocks until the database save completes before returning. This prevents the "hosed authenticator" scenario: server marks new token active → app crashes before saving → old token loaded on restart → all calls fail 401.

Do not change this to fire-and-forget persistence.

### Constructor Injection for HttpClient

`HttpClient` is injected via constructor, not passed per method. Do not add `HttpClient` parameters to individual methods — it clutters the public API and defeats the encapsulation.

### No `org.json`

Use `kotlinx.serialization` with `@Serializable` data classes throughout. Do not introduce new `org.json` parsing. See existing `TransactionData.kt` for the canonical pattern.

Some legacy production code still imports `org.json` (`AdaptiveResult.kt`, `TokenInfo.kt`, `CloudRegistrationProvider.kt`). Leave it alone unless the task is to migrate it — replacing it changes parsing behaviour and needs its own tests.

### NetworkHelper is a Singleton

`NetworkHelper` owns the application-wide Ktor `HttpClient`. Do not instantiate additional clients. Certificate Transparency is set via `NetworkHelper.certificateTransparencyInterceptor` (interceptor method, not Security Provider — this avoids conflicting with the host app's CT configuration).

---

## Protected Files — Do Not Modify

Do not modify these unless the task is explicitly about them.

| File | Owner |
|---|---|
| `.pipeline-config.yaml` (if present) | IBM Secure Pipelines Service |
| `.mendsastcli-config.json` | Mend SAST |
| `.whitesource` / `whitesource.config` | WhiteSource / Mend SCA |
| `.secrets.baseline` | detect-secrets |
| `.pre-commit-config.yaml` | Pre-commit framework |
| `sonar-project.properties` (if present), `sdk/sonarqube.gradle` | SonarQube |

Supply-chain and release files below need review from the code owners named in `.github/CODEOWNERS`. Change them only when the task asks for it, and say so clearly in your report:

| File | Why |
|---|---|
| `.github/workflows/`, `.github/CODEOWNERS` | CI, release and review rules |
| `gradle/verification-metadata.xml` | Dependency integrity (only regenerate as described in Dependency verification) |
| `gradle/wrapper/`, `gradlew`, `gradlew.bat` | Build tool integrity |
| `SECURITY.md` | Vulnerability reporting policy |

## GitHub Workflows

When you edit anything in `.github/workflows/`:

- Pin every action to a full commit SHA with the version in a trailing comment. Verify the SHA against the upstream tag before using it.
- Never add `pull_request_target`, or run code from a pull request with write permissions or secrets.
- Keep the default `permissions: contents: read`. Grant write permissions only to the job that needs them (`publish`).
- Set `persist-credentials: false` on `actions/checkout`.
- Scope secrets to the single step that uses them, not to the job or workflow.
- Pull request runs may only read the Gradle cache (`actions/cache/restore`); only trusted runs on `main` may write it.
- Give every job a `timeout-minutes`.
- Do not interpolate `${{ ... }}` expressions from untrusted input (branch names, PR titles) into `run:` scripts. Pass them through `env:`.
- Downloaded tools must be pinned to a version and verified against a checksum.

## Secrets and Local Files

Never read, print, log or commit `local.properties`, keystores or signing keys, real `google-services.json` files, or real `config.properties` files (only `config.properties.sample` is tracked). `examples/mfa_demo/google-services.json` is tracked with empty values — keep it that way.

---

## Code Style

Follow the **official Kotlin coding style guide** (<https://kotlinlang.org/docs/coding-conventions.html>). No ktlint or detekt is configured — Android Studio's default Kotlin formatter is the reference.

Project-specific conventions:

- **Classes**: `PascalCase`; **functions / variables**: `camelCase`; **constants**: `UPPER_SNAKE_CASE`
- **Package root**: `com.ibm.security.verifysdk`
- Use `suspend` functions for all async SDK operations — no `runBlocking` in production code.
- Expose `Result<T>` from service methods; do not throw from public suspend functions.
- Always re-throw `CancellationException` when catching broad exceptions in coroutines.
- Use `@SerialName` for all serialized field names — field names are part of the public serialization contract.
- Use lazy initialization for expensive operations (e.g., `COSEKey.toCBOR`).
- Use `StandardCharsets.UTF_8` explicitly — do not rely on platform default charset.

---

## Dependency Management

Add new dependencies to `gradle/libs.versions.toml` and reference them via `libs.*` aliases. Do not change `minSdk`, `targetSdk`, or the Kotlin/AGP versions without explicit instruction.

### Dependency verification

Gradle verifies every resolved artifact against the SHA-256 checksums in `gradle/verification-metadata.xml` on every build. Signature verification is off, so these are checksums only.

- When you add, remove or update a dependency or plugin, regenerate the file **locally** and include it in the same change:

  ```bash
  ./gradlew --write-verification-metadata sha256 \
    assembleDebug assembleRelease testDebugUnitTest assembleDebugAndroidTest \
    dokkaGeneratePublicationHtml publishToMavenLocal
  ./gradlew --write-verification-metadata sha256 :rootCoverageReport
  ```

  Run `:rootCoverageReport` separately from `dokkaGeneratePublicationHtml`. If you add other tasks that depend on a connected device, exclude them with `-x`.
- Review the diff. Unexpected new artifacts or changed checksums for unchanged versions are a red flag — stop and report them.
- Keep the `<trusted-artifacts>` block in `<configuration>`. It trusts `*-sources.jar` and `*-javadoc.jar` by file pattern. Android Studio requests those on Gradle sync, and no command-line task does, so regenerating the file never records them and Gradle sync fails verification without the block. They are never compiled, run or packaged. All binary artifacts (`.jar`, `.aar`, `.pom`, `.module`) stay verified. Do not widen the block to other file types or to whole groups.
- Regenerating also drops a few entries that only Android Studio sync or the `build-logic` classpath resolves (for example the Gradle source zip `gradle:gradle:9.5.0` and `org.apache.groovy`, plus some `.module`/`.pom` files). Their `origin` is not `Generated by Gradle`. After regenerating, compare with the previous file and re-add any such entry. Take the checksum from the repository's published `.sha256` and confirm the bytes match across repositories. Never take it from a failed-build report.
- Never regenerate the file in CI. That would verify the build against hashes it has just recorded.
- Never use `--dependency-verification=off` or `lenient`, and never delete entries, to make a build pass.

---

## API Compatibility

This is a published SDK. Treat the following as compatibility-sensitive:

- All `public` Kotlin declarations in `:sdk:*` modules. Treat `internal` declarations with care too: they are not visible to consumers, but modules in this repository and tests use some of them.
- `@Serializable` data class field names and `@SerialName` values
- Exception types: `VerifySdkException` and `AuthenticationException` (`:sdk:core`), `MFAServiceException` and `MFARegistrationException` (`:sdk:mfa`, sealed classes that extend `VerifySdkException`). Adding a subtype to a sealed hierarchy breaks exhaustive `when` expressions in consumer code, so treat it as a compatibility change.
- `TokenPersistenceCallback` interface
- `NetworkHelper` public API

Do not rename, remove, or change the signature of any of the above without explicit instruction. When a breaking change is unavoidable, document it in `docs/releases/`.

---

## Logging

- Do not use `println`.
- In `:sdk:core`, `:sdk:authentication`, `:sdk:mfa` and `:sdk:fido2`, log through the `VerifyLogger` facade (`sdk/core/.../logging/`). It is lazy, so no string is built when logging is off, and its level is controlled by `VerifyLogging`. `VerifyLogger` is `@RestrictTo(LIBRARY_GROUP)` and is not public API for apps.
- `:sdk:adaptive` does not depend on `:sdk:core` and does not use the facade. Do not add that dependency just for logging.
- The `LoggerExt.kt` helpers (`entering()`, `exiting()`, …) are deprecated public API. Do not use them in new code and do not remove them.
- The SDK does **not** strip any logging. Release stripping of `Log.v/d/i` is an R8 rule that the host app has to add (see the core README). Never rely on it: do not log tokens, key material, DPoP proofs, response bodies or decrypted data at any level.
- `Log.w` and `Log.e` are never stripped — log only event descriptions and error types, never payload content, credentials or raw exception messages.

---

## Error Handling

- Use structured exceptions (`MFAServiceException`, `MFARegistrationException`) — chain exceptions for debugging context.
- Do not expose raw exception messages from internal layers to callers.
- Handle token persistence failures explicitly — do not ignore them.
- Do not convert every failure into `null` — return `Result.failure(...)` with a typed exception.

---

## Testing

Inject `MockEngine` via the `HttpClient` constructor — do not weaken TLS or use real network calls in tests. After each test that changes the SDK HTTP engine, reset it with `NetworkHelper.initialize()` (no arguments).

Where tests live:

| Source set | Runs on | Notes |
|---|---|---|
| `src/test` | JVM (`testDebugUnitTest`) | Few tests today (`core` 5 files, `mfa` 3, `authentication` 3, `adaptive` 1, `fido2` 1). Prefer it for new pure-logic tests, since it runs without a device. |
| `src/androidTest` | Device or emulator (`connectedDebugAndroidTest`) | Most existing tests, including the MFA, authentication and FIDO2 integration tests. |

There is no shared `testutils` package. Test helpers are defined per test file (for example a private `Json` instance, or a `MockEngine` configured inline). Do not assume a shared helper exists — search first, and add a new one only if several tests need it.

Use this inline `Json` configuration in tests that need custom serialization:

```kotlin
private val json = Json {
    encodeDefaults = true
    explicitNulls = false
    ignoreUnknownKeys = true
    isLenient = true
}
```

Test naming — use descriptive names expressing behaviour and expected outcome:

```kotlin
@Test
fun `token refresh returns failure when persistence callback fails`() { ... }
```

For a bug fix: add a failing regression test first, confirm it fails without the fix, then apply the fix.

---

## Git and Change Scope

Keep changes focused:

- Do not modify unrelated files.
- Do not reformat entire files for a small change.
- Do not create commits, tags, branches, or pull requests unless requested.
- Do not use destructive Git commands.

Before finishing, review `git diff` to ensure it contains no secrets, temporary diagnostics, generated build output, or unrelated formatting.

Commit messages — use an imperative summary describing the behaviour changed:

```
Fix double-slash URL in authorizeWithBrowser() path construction
```

Include rationale in the body when the reason is not obvious from the diff.

---

## Releases

- The SDK version is defined in the root `build.gradle.kts` (`extra["versionName"]`, `extra["versionCode"]`). See also the fallback strings in `sdk.android.library` and `sdk.publish` (Build Logic).
- Every notable change gets an entry in `docs/releases/<version>.md`. Follow the structure of the previous release notes.
- Release dates in those notes use the format `DD.MM.YYYY`.
- Publishing happens only through the `publish` job in `.github/workflows/build.yaml`, after a merge to `main` and approval of the `release` environment. Do not publish from a local machine.

---

## Completion Checklist

Before finishing, verify:

- [ ] The implementation addresses the requested behaviour.
- [ ] Public API surface is unchanged (or the change is intentional and documented).
- [ ] No `org.json` introduced; `kotlinx.serialization` used throughout.
- [ ] Token persistence semantics are preserved (blocking, atomic).
- [ ] No unrelated changes were introduced.
- [ ] Sensitive information is not logged or exposed.
- [ ] Tests cover the main behaviour and important failure cases.
- [ ] `./gradlew :sdk:<module>:testDebugUnitTest :sdk:<module>:compileDebugKotlin` was run.
- [ ] `gradle/verification-metadata.xml` regenerated locally if any dependency or plugin changed.
- [ ] No new `org.json` usage, and no workflow change that breaks the GitHub Workflows rules.
- [ ] `docs/releases/` updated if a notable change was made.
- [ ] The final diff was reviewed and contains no secrets or unrelated changes.
- [ ] Any unrun validation or remaining risk is clearly reported.
