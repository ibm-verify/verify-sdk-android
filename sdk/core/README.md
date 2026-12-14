# IBM Verify Core SDK for Android

![SDK Version](https://img.shields.io/github/v/release/ibm-verify/verify-sdk-android?label=IBM%20Security%20Verify%20Core%20SDK)
![Android Version](https://img.shields.io/badge/Android-10+-green.svg)
![Android Version](https://img.shields.io/badge/Android%20API-29+-green.svg)

**Package:** `com.ibm.security.verifysdk.core`

The IBM Verify Core SDK for Android provides common functionality and utilities used across the authentication, MFA and FIDO2 modules. It includes networking helpers, keystore management, logging extensions, and base exception classes.

## Key Components

### NetworkHelper
Singleton providing HTTP client configuration with optional Certificate Transparency verification and SSL bypass support for on-premise deployments.

```kotlin
// Basic usage
val client = NetworkHelper.getInstance

// With Certificate Transparency (recommended for production)
NetworkHelper.certificateTransparencyInterceptor = certificateTransparencyInterceptor {
    // Configure CT verification
}

// Enable SSL bypass for on-premise servers with self-signed certificates
// WARNING: Only enable if you trust the servers
NetworkHelper.allowInsecureSSL = true
val insecureClient = NetworkHelper.createInsecureClient()
```

### KeystoreHelper
Secure key management using the Android Keystore system.

```kotlin
// Generate a key pair in the Android Keystore and get the public key
val publicKey = KeystoreHelper.createKeyPair(
    keyName = "my-key",
    algorithm = "SHA256withRSA",
    purpose = KeyProperties.PURPOSE_SIGN,
    authenticationRequired = false
)

// Sign data (returns the Base64-encoded signature for String input)
val signature = KeystoreHelper.signData(
    keyName = "my-key",
    algorithm = "SHA256withRSA",
    dataToSign = "data to sign"
)
```

### Exception Classes
- `VerifySdkException`: Base exception for all SDK errors
- `AuthenticationException`: Authentication-specific errors with detailed error codes

## Logging

The SDK provides a single, unified logging control surface through `VerifyLogging` in `com.ibm.security.verifysdk.core.logging`.

### Configuration

```kotlin
import android.util.Log
import com.ibm.security.verifysdk.core.logging.VerifyLogLevel
import com.ibm.security.verifysdk.core.logging.VerifyLogging
import com.ibm.security.verifysdk.core.logging.VerifyLogSink

// Set global log level (VERBOSE, DEBUG, INFO, WARN, ERROR, NONE)
// null = defer to backend (SLF4J provider if bound, otherwise logcat isLoggable)
VerifyLogging.level = if (BuildConfig.DEBUG) VerifyLogLevel.DEBUG else VerifyLogLevel.INFO

// Route SDK logs to host application logging tools (e.g. Timber, Crashlytics)
VerifyLogging.sink = VerifyLogSink { level, tag, message, throwable ->
    val priority = when (level) {
        VerifyLogLevel.VERBOSE -> Log.VERBOSE
        VerifyLogLevel.DEBUG -> Log.DEBUG
        VerifyLogLevel.INFO -> Log.INFO
        VerifyLogLevel.WARN -> Log.WARN
        VerifyLogLevel.ERROR -> Log.ERROR
        VerifyLogLevel.NONE -> return@VerifyLogSink
    }
    Timber.tag(tag).log(priority, throwable, message)
}
```

### Runtime Level Control

`VerifyLogging.level` and `VerifyLogging.sink` are thread-safe and `@Volatile`. Changing them takes effect immediately for all subsequent log events across all SDK modules.

- `VerifyLogging.level = null` (default): Defers filtering to the active backend. If an SLF4J provider is present (e.g. `logback-android`), per-class logger levels defined in your provider configuration apply. If no provider is bound, Android logcat filtering (`Log.isLoggable(tag, level)`) applies.
- `VerifyLogging.level = VerifyLogLevel.NONE`: Mutes all SDK logging output immediately, including Ktor HTTP traffic logging.

### HTTP Logging (`NetworkHelper`) & Precedence

HTTP wire traffic logging is captured by Ktor's `Logging` plugin and configured via `NetworkHelper.logLevel` and `NetworkHelper.logger`:

```kotlin
import io.ktor.client.plugins.logging.LogLevel
import com.ibm.security.verifysdk.core.helper.NetworkHelper

// Configure HTTP traffic capture level (NONE, INFO, HEADERS, BODY, ALL)
NetworkHelper.logLevel = LogLevel.HEADERS

// Optionally redirect HTTP traffic destination (defaults to Logger.ANDROID)
NetworkHelper.logger = object : Logger {
    override fun log(message: String) {
        CustomHttpLogger.log(message)
    }
}
```

#### Precedence & Interaction Rules:

- **Master Mute (`VerifyLogging.level = VerifyLogLevel.NONE`):** Acts as a master kill switch that **takes absolute precedence** over `NetworkHelper.logLevel`. When set to `NONE`, all HTTP wire traffic logging is immediately suppressed without needing to rebuild or recreate the Ktor client.
- **Independent Wire Traffic Control:** When `VerifyLogging.level` is active (e.g. `WARN`, `INFO`, `DEBUG`, or `null`), `NetworkHelper.logLevel` independently controls how much HTTP metadata is captured on the wire. For instance, setting `VerifyLogging.level = VerifyLogLevel.WARN` and `NetworkHelper.logLevel = LogLevel.NONE` silences all HTTP wire logs while keeping SDK component error and warning logs enabled.
- **Internal NetworkHelper Warnings:** Diagnostic warnings generated by `NetworkHelper` itself (such as insecure logging warnings) route through `VerifyLogger` and strictly obey `VerifyLogging.level` and `VerifyLogging.sink`.

| Configuration Scenario | SDK Component Logs | Internal NetworkHelper Warnings | HTTP Wire Traffic Logs |
|---|---|---|---|
| `VerifyLogging.level = NONE`<br>`NetworkHelper.logLevel = ALL` | ❌ Muted | ❌ Muted | ❌ **Muted (VerifyLogging overrides)** |
| `VerifyLogging.level = WARN`<br>`NetworkHelper.logLevel = NONE` | ✅ `WARN` & `ERROR` only | ✅ `WARN` & `ERROR` only | ❌ Muted |
| `VerifyLogging.level = WARN`<br>`NetworkHelper.logLevel = INFO` | ✅ `WARN` & `ERROR` only | ✅ `WARN` & `ERROR` only | ✅ HTTP URLs/methods emitted |
| `VerifyLogging.level = DEBUG`<br>`NetworkHelper.logLevel = HEADERS` | ✅ `DEBUG`, `INFO`, `WARN`, `ERROR` | ✅ `DEBUG`, `INFO`, `WARN`, `ERROR` | ✅ HTTP URLs + headers (sanitized) |

> **Security Note:** Sensitive headers (`Authorization`, `DPoP`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`) are automatically redacted in HTTP logs. Full payload logging (`LogLevel.ALL` and `LogLevel.BODY`) should not be used in release builds.

### Logging Policy

| Level | Allowed | Never Logged |
|---|---|---|
| `ERROR` | Event and error type, authenticator ID, transaction ID, HTTP status code | Response/request bodies, server error JSON, raw exception messages |
| `WARN` | Recoverable conditions, fallback actions taken | Same as ERROR |
| `INFO` | High-level lifecycle milestones without sensitive parameters | Account names, URLs with query parameters |
| `DEBUG` / `VERBOSE` | Flow tracing, data lengths, counts, host names, key names | Bearer tokens, refresh tokens, OTP secrets/seeds, DPoP proofs, cookies |

### Release ProGuard / R8 Rules

For release builds, configure R8 in your host application (`proguard-rules.pro`) to strip diagnostic logcat calls:

```proguard
# Strip verbose, debug, and info logs in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
```

## Recent Improvements (v3.2.15)

- **Unified Logging Control (`VerifyLogging`)**: Introduced `VerifyLogging`, `VerifyLogLevel`, and `VerifyLogSink` in `:sdk:core` to provide a single control surface for SDK log levels and custom host sinks.
- **Sensitive Data Redaction**: Automatic redaction of sensitive HTTP headers in `NetworkHelper` and lazy log message evaluation with sensitive credentials (tokens, proofs, bodies) removed across all SDK modules.
- **Dynamic Muting**: `VerifyLogging.level = VerifyLogLevel.NONE` mutes all SDK logs and Ktor network logging at runtime without recreating the HTTP client. See [`docs/releases/3.2.15.md`](../../docs/releases/3.2.15.md).

### (v3.2.14)

- **No Core SDK production code changed in this release.** Version 3.2.14 updates security-patched versions of build-tooling dependencies (Bouncy Castle, Jackson, Netty, FreeMarker, jsoup, Guava) in the root `build.gradle.kts`; none of them is a dependency of this module. See [`docs/releases/3.2.14.md`](../../docs/releases/3.2.14.md).

### (v3.2.13)

- **Base32 secret normalization**: `String.decodeBase32()` now strips whitespace, hyphens/dashes (`-`, `–`, `—`) and `=` padding before decoding and remains case-insensitive, so secrets formatted as `ABCD-EFGH-…` or in lowercase no longer throw `IllegalArgumentException`. Invalid characters still throw. See [`docs/releases/3.2.13.md`](../../docs/releases/3.2.13.md).
- **Build logic**: Module build configuration moved to the `sdk.android.library`, `sdk.ktor.client` and `sdk.publish` convention plugins in [`build-logic`](../../build-logic). No change to the published artifact.
- **ASM Security Update**: The OW2 ASM family is pinned to `9.11.1` on build and test classpaths (build tooling only, not part of the published artifact). See [`docs/releases/3.2.13.md`](../../docs/releases/3.2.13.md#security-ow2-asm-9111).

### (v3.2.12)

- **Dependency updates**: Jackson 2.22.3. No Core SDK production code changed in this release.

### (v3.2.11)

- **Netty Security Update**: `io.netty:netty-codec-http2`, `netty-codec-compression`, and `netty-handler-proxy` force-pinned to `4.2.17.Final` (from `4.2.15.Final`).

### (v3.2.10)

- **`KeystoreHelper.createKeyPair` extended**: Three new optional parameters — `userAuthenticationTimeout: Int` (seconds key remains authorised after auth; `0` = per-use), `userAuthenticationTypes: Int` (authenticator bitmask; default `AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL`), and `unlockedDeviceRequired: Boolean` (`setUnlockedDeviceRequired`; API 28+). All three are backward-compatible.
- **Jackson `force()` scope fix**: Jackson version constraints are now enforced across every Gradle configuration (not just Dokka), ensuring `jackson-databind:2.22.1` is never resolved transitively.
- **New `KeystoreHelper` tests**: 7 new tests covering all combinations of the new `createKeyPair` parameters across RSA and EC key types.
- **SSL Certificate Bypass Support**: Two-level security model for on-premise authenticators with self-signed certificates.
- **Certificate Transparency Support**: Optional CT verification via interceptor method (SDK best practice).

## Certificate Transparency

The Core SDK supports optional Certificate Transparency verification using the interceptor method (recommended for SDK implementations):

```kotlin
import com.appmattus.certificatetransparency.certificateTransparencyInterceptor

// Configure CT verification
NetworkHelper.certificateTransparencyInterceptor = certificateTransparencyInterceptor {
    // Fail on CT errors (recommended for production)
    failOnError = true
    
    // Optional: Add trusted CT logs
    // +LogListDataSourceFactory.logListService
}

// Use NetworkHelper as normal
val client = NetworkHelper.getInstance
```

**Benefits:**
- Scoped to SDK only (won't conflict with client app's CT configuration)
- No Security Provider conflicts
- Easy to configure and test
- Optional (disabled by default for backward compatibility)

## SSL Certificate Bypass (On-Premise Only)

For on-premise deployments with self-signed certificates, the Core SDK provides a controlled SSL bypass mechanism:

```kotlin
// Enable SSL bypass capability (app-level permission)
NetworkHelper.allowInsecureSSL = true

// Create insecure client for specific authenticators
val insecureClient = NetworkHelper.createInsecureClient()
```

**Two-Level Security Model:**
1. **App-Level Permission**: `NetworkHelper.allowInsecureSSL` must be explicitly enabled
2. **Authenticator-Level Need**: QR code must include `"options":"ignoreSslCerts=true"`

**Security Warning:** ⚠️ Only enable SSL bypass for trusted on-premise servers. This exposes your application to man-in-the-middle attacks.

**Default Behavior:**
- SSL bypass is disabled by default (`allowInsecureSSL = false`)
- Attempting to create insecure client when disabled throws `IllegalStateException`
- All authenticators use standard SSL certificate validation by default

See [`docs/SSL_CERTIFICATE_BYPASS.md`](../../docs/SSL_CERTIFICATE_BYPASS.md) for the full security model, and [`docs/releases/3.2.8.md`](../../docs/releases/3.2.8.md) for the release that introduced it.

## Dependencies

The Core SDK is a dependency of these SDK modules:
- `:sdk:authentication`
- `:sdk:mfa`
- `:sdk:fido2`

`:sdk:adaptive` does not depend on the Core SDK.

## Requirements

- **Minimum SDK**: API 29 (Android 10.0)
- **Compile SDK**: API 37
- **Kotlin**: 2.3+
- **JDK / Kotlin toolchain**: 17 (when building from source)
- **Ktor**: 3.4+

## License

This package contains code licensed under the MIT License (the "License"). You may view the License in the [LICENSE](../../LICENSE) file within this package.