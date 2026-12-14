# IBM Verify SDK - MFA Module

![SDK Version](https://img.shields.io/github/v/release/ibm-verify/verify-sdk-android?label=IBM%20Security%20Verify%20MFA%20SDK)
![Android Version](https://img.shields.io/badge/Android-10+-green.svg)
![Android Version](https://img.shields.io/badge/Android%20API-29+-green.svg)

**Package:** `com.ibm.security.verifysdk.mfa`

## Overview

The MFA (Multi-Factor Authentication) module provides comprehensive support for cloud-based and on-premise multi-factor authentication, including:

- **Token Management** - OAuth 2.0 token refresh with automatic persistence
- **Transaction Handling** - Push-based transaction verification
- **TOTP/HOTP** - Time-based and counter-based one-time passwords
- **Biometric Authentication** - Unified biometric factor (fingerprint/face recognition)
- **User Presence** - Device-based authentication factors

## Recent Improvements (v3.2.15)

- **VerifyLogging Migration**: All internal logging in the MFA module is migrated to lazy `VerifyLogger` calls, removing credentials, tokens, full server response bodies, and raw exception messages. Log filtering is controlled globally via `VerifyLogging.level`. See [`docs/releases/3.2.15.md`](../../docs/releases/3.2.15.md).

### (v3.2.14)

- **Jackson 2.22.4**: the `jackson-core` and `jackson-dataformat-cbor` dependencies of this module are raised from 2.22.3 to 2.22.4 (patch release; includes the `jackson-core` fix for CVE-2026-89425). No MFA SDK production code changed. See [`docs/releases/3.2.14.md`](../../docs/releases/3.2.14.md).

### (v3.2.13)

- **Recoverable OTP generation errors**: `OTPDescriptor.generatePasscode` validates that the decoded secret is non-empty and converts decoding/cryptography failures into `MFAServiceException.General` instead of crashing with `IllegalArgumentException: Empty key`. HOTP counters are not incremented on failure.
- **Enrollment validation**: `OTPAuthenticator.fromQRScan` returns `null` for empty or blank `secret=` parameters.
- **Base32 secrets with formatting** (dashes, spaces, lowercase, padding) are accepted via the Core SDK's `String.decodeBase32()`.
- **Build logic**: the module now applies the `sdk.android.library`, `sdk.ktor.client` and `sdk.publish` convention plugins (see [Build Configuration](#build-configuration)). See [`docs/releases/3.2.13.md`](../../docs/releases/3.2.13.md).

### (v3.2.12)

- **No MFA SDK production code changed in this release.** Version 3.2.12 hardens the browser-based Authorization Code Flow in the Authentication SDK, which the MFA module depends on, and updates Firebase to BoM 35.0.0 for the push notification dependency shown below.

### (v3.2.11)

- **Dependency updates only.** No MFA SDK production code changed. See [`docs/releases/3.2.11.md`](../../docs/releases/3.2.11.md).

### (v3.2.10)

- **`CancellationException` propagation hardened**: `nextTransaction`, `completeTransaction`, and `refreshToken` in `OnPremiseAuthenticatorService` (plus `nextTransaction` and `completeTransaction` in `CloudAuthenticatorService`) now re-throw `CancellationException` before any broad `catch (e: Throwable)` handler, preserving Kotlin structured concurrency.
- **Test hygiene**: All `@SuppressLint("DenyListedBlockingApi")` / `runBlocking` patterns in `CloudAuthenticatorServiceTest`, `OnPremiseAuthenticatorServiceTest`, `RemoveUsesCreateUpdateUrlTest`, and `RefreshTokenSerializationTest` replaced with `runTest`. Duplicate `androidTestImplementation(libs.kotlinx.coroutines.test)` removed from `sdk/mfa/build.gradle.kts`.
- **New cancellation tests**: `CloudAuthenticatorServiceCancellationTest` (6 tests) and `OnPremiseAuthenticatorServiceCancellationTest` (8 tests) added covering all affected methods.

### (v3.2.9)

- **`createPostBackUrl()` double-slash fix**: When IBM Verify Access returns a `location` with a leading `/` (e.g. `/mga/sps/apiauthsvc?StateId=…`), `Uri.Builder.appendEncodedPath()` was adding another `/`, producing `https://host//mga/…` — which servers reject. Fixed with `.trimStart('/')`, consistent with the existing guard in `createUpdateUrl()` and `OAuthProvider.buildAuthorizeUri()`.
- **New URL-building test classes**: `CreatePostBackUrlTest` (17 tests), `CreateUpdateUrlTest` (10 tests), and `RemoveUsesCreateUpdateUrlTest` (5 tests) extracted into standalone files — each directly runnable from Android Studio and Gradle. These replaced a previously non-functional JUnit 4 `@Suite` declaration.

### (v3.2.8)

- **SSL Certificate Bypass**: Support for on-premise authenticators with self-signed certificates.
- **Authenticator ID Fix** (v3.2.4): Corrected on-premise authenticator ID handling (`tenant_id` vs `authenticator_id`).
- **JSON Standardization**: Type-safe parsing with `kotlinx.serialization`.

## Key Components

### Services

#### CloudAuthenticatorService
Immutable service for cloud-based MFA operations (IBM Verify SaaS).

```kotlin
val service = CloudAuthenticatorService(
    _accessToken = authenticator.token.accessToken,
    _refreshUri = authenticator.refreshUri,
    _transactionUri = authenticator.transactionUri,
    _authenticatorId = authenticator.id,
    httpClient = NetworkHelper.getInstance,
    persistenceCallback = repository
)
```

**Key Features:**
- Immutable value object design (thread-safe)
- Automatic token persistence via callback
- Push transaction support
- Token refresh with blocking persistence

#### OnPremiseAuthenticatorService
Service for on-premise MFA operations (IBM Verify Access).

```kotlin
val service = OnPremiseAuthenticatorService(
    _accessToken = authenticator.token.accessToken,
    _refreshUri = authenticator.refreshUri,
    _transactionUri = authenticator.transactionUri,
    _authenticatorId = authenticator.id,
    _clientId = authenticator.clientId,
    _serverAuthenticatorId = authenticator.token.additionalData["authenticator_id"] as? String,
    _ignoreSslCertificate = authenticator.ignoreSSLCertificate,
    httpClient = NetworkHelper.getInstance,
    persistenceCallback = repository
)
```

**SSL Certificate Bypass:**
For on-premise servers with self-signed certificates, enable SSL bypass:

```kotlin
// In Application.onCreate()
NetworkHelper.allowInsecureSSL = true

// Service will automatically use insecure client when needed
val service = OnPremiseAuthenticatorService(
    _accessToken = authenticator.token.accessToken,
    _refreshUri = authenticator.refreshUri,
    _transactionUri = authenticator.transactionUri,
    _authenticatorId = authenticator.id,
    _clientId = authenticator.clientId,
    _serverAuthenticatorId = authenticator.token.additionalData["authenticator_id"] as? String,
    _ignoreSslCertificate = true,  // From QR code options
    httpClient = NetworkHelper.getInstance,
    persistenceCallback = repository
)
```

### Controllers

#### MFARegistrationController
Handles authenticator registration via QR code scanning.

```kotlin
val controller = MFARegistrationController(qrCodeData)
val result = controller.initiate(
    accountName = "user@example.com",
    pushToken = fcmToken,
    skipTotpEnrollment = false
    // additionalHeaders: HashMap<String, String>? = null (optional)
)
```

`initiate` returns `Result<MFARegistrationDescriptor<MFAAuthenticatorDescriptor>>`. Biometric, user presence and TOTP enrollment are performed on the returned descriptor.

#### MFAServiceController
Factory for creating service instances from authenticator descriptors.

```kotlin
val controller = MFAServiceController(authenticator)
val service = controller.initiate(
    httpClient = NetworkHelper.getInstance,   // default
    persistenceCallback = repository          // recommended
)
```

### Interfaces

#### TokenPersistenceCallback
**CRITICAL:** Implement this interface to enable automatic token persistence.

```kotlin
class Repository : TokenPersistenceCallback {
    override suspend fun onTokenRefreshed(
        authenticatorId: String,
        newToken: TokenInfo
    ): Result<Unit> {
        return try {
            database.updateToken(authenticatorId, newToken)
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
}
```

**Why This Matters:**
- Tokens MUST be persisted BEFORE any API call uses them
- Prevents "hosed authenticator" scenario (permanent corruption)
- Blocking persistence ensures atomicity

## Architecture Patterns

### Immutable Service Design

Services are **immutable value objects** that represent a point-in-time snapshot:

```kotlin
// 1. Create service with current token
val service = CloudAuthenticatorService(...)

// 2. Use for operations
service.nextTransaction()
service.completeTransaction(...)

// 3. After token refresh, create NEW service
service.refreshToken(...).onSuccess { newToken ->
    val newService = CloudAuthenticatorService(
        _accessToken = newToken.accessToken,  // New token
        ...
    )
    // Use newService for subsequent operations
}
```

**Benefits:**
- Thread-safe by design (no synchronization needed)
- Clear lifecycle and ownership
- No hidden state mutations
- Lightweight to create (~1ms)

### Token Management Pattern

```kotlin
suspend fun <T> executeWithTokenManagement(
    authenticator: MFAAuthenticatorDescriptor,
    operation: suspend (MFAServiceDescriptor) -> Result<T>
): Result<T> {
    // 1. Proactive refresh if token near expiry
    if (authenticator.token.shouldRefresh()) {
        refreshAndSaveToken(authenticator)
    }
    
    // 2. Create service and execute
    val service = createService(authenticator)
    val result = operation(service)
    
    // 3. Reactive refresh on 401
    if (result.isFailure && is401Error(result)) {
        refreshAndSaveToken(authenticator)
        val newService = createService(authenticator)
        return operation(newService)
    }
    
    return result
}
```

### Transaction State Management

Applications track transactions locally, not in the service:

```kotlin
// ✅ Correct: App tracks transaction
var currentTransaction: PendingTransactionInfo? = null

service.nextTransaction().onSuccess { (transactions, count) ->
    currentTransaction = transactions.firstOrNull()
}

// Later, pass transaction explicitly
service.completeTransaction(
    transaction = currentTransaction!!,
    userAction = UserAction.VERIFY,
    signedData = signature
)
```

## Critical Concepts

### Token Persistence

**THE MOST IMPORTANT RULE:**
> Tokens MUST be persisted to database BEFORE any API call that uses them.

**Why:**
1. Server receives API call with new token → marks it as active
2. Server invalidates old token
3. If app crashes before saving new token → authenticator is permanently broken
4. On restart, old token is loaded → all API calls fail with 401

**Solution:**
- Implement `TokenPersistenceCallback`
- SDK blocks until persistence completes
- Refresh only succeeds if persistence succeeds

### Thread Safety

- **Services:** Thread-safe (immutable state)
- **Token Refresh:** Use `Mutex` to prevent concurrent refreshes
- **Transactions:** Application manages state (not service)

### Error Handling

```kotlin
service.refreshToken(...).fold(
    onSuccess = { newToken ->
        // Token refreshed and persisted successfully
    },
    onFailure = { error ->
        when {
            error.message?.contains("401") == true -> {
                // Refresh token expired - need re-registration
            }
            error.message?.contains("persistence failed") == true -> {
                // Database error - old token still valid, can retry
            }
            else -> {
                // Network or server error - can retry later
            }
        }
    }
)
```

## Build Configuration

### Shared build logic (`build-logic`)

The module no longer applies the former `common-config*.gradle` / `common-publish.gradle` scripts. Shared Android, Ktor and publishing configuration is provided by the convention plugins in the repository's [`build-logic`](../../build-logic) included build. [`sdk/mfa/build.gradle.kts`](build.gradle.kts) applies them by id:

```kotlin
plugins {
    id("sdk.android.library")   // Android library defaults (namespace, SDK levels, toolchain, lint, test deps)
    id("sdk.ktor.client")       // Ktor client dependencies
    id("sdk.publish")           // Maven publication and POM
    alias(libs.plugins.kotlin.serialization)
}
```

Only MFA-specific settings (manifest placeholders, module dependencies) remain in the module build file.

### AGP 9.0+ Compatibility

The MFA module is compatible with Android Gradle Plugin 9.0+:

- ✅ Kotlin support is built into AGP 9.0+ (no separate plugin needed)
- ✅ Uses `kotlin.jvmToolchain(17)` instead of deprecated `kotlinOptions`
- ✅ Compile SDK: 37
- ✅ Minimum SDK: 29 (Android 10.0)

### Dependencies

```kotlin
dependencies {
    implementation(project(":sdk:mfa"))
    
    // Required for push notifications
    implementation(platform("com.google.firebase:firebase-bom:35.0.2"))
    implementation("com.google.firebase:firebase-messaging")
}
```

## Usage Examples

### Complete Registration Flow

```kotlin
// 1. Scan QR code
val qrData = scanQRCode()

// 2. Initialize registration
val controller = MFARegistrationController(qrData)

// 3. Register authenticator
val result = controller.initiate(
    accountName = "user@example.com",
    pushToken = getFCMToken(),
    skipTotpEnrollment = false
)

result.onSuccess { registration ->
    // 4. Enroll biometric (optional) - shows a BiometricPrompt when required
    registration.enrollBiometric(
        activity = this,   // FragmentActivity
        promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enroll biometric")
            .setNegativeButtonText("Cancel")
            .build()
    )

    // 5. Complete registration and save the authenticator
    registration.finalize().onSuccess { authenticator ->
        database.saveAuthenticator(authenticator)
    }
}
```

### Complete Transaction Flow

```kotlin
// 1. Create service with token management
val service = createServiceWithTokenManagement(authenticator)

// 2. Fetch pending transaction
service.nextTransaction().onSuccess { (transactions, count) ->
    val transaction = transactions.firstOrNull()
    
    if (transaction != null) {
        // 3. Show transaction to user
        showTransactionDialog(transaction)
        
        // 4. Complete transaction
        service.completeTransaction(
            transaction = transaction,
            userAction = UserAction.VERIFY,
            signedData = signTransaction(transaction)
        )
    }
}
```

## Testing

### Unit Tests

```kotlin
@Test
fun `token refresh persists before returning success`() = runTest {
    val mockCallback = mockk<TokenPersistenceCallback>()
    coEvery { mockCallback.onTokenRefreshed(any(), any()) } returns Result.success(Unit)
    
    val service = CloudAuthenticatorService(
        _accessToken = "old-token",
        _refreshUri = URL("https://example.com/refresh"),
        _transactionUri = URL("https://example.com/transactions"),
        _authenticatorId = "auth-id",
        httpClient = mockHttpClient,
        persistenceCallback = mockCallback
    )
    
    service.refreshToken("refresh-token", null)
    
    coVerify { mockCallback.onTokenRefreshed("auth-id", any()) }
}
```

## Documentation

- **Release Notes:** [`3.2.15`](../../docs/releases/3.2.15.md), [`3.2.14`](../../docs/releases/3.2.14.md), [`3.2.13`](../../docs/releases/3.2.13.md), [`3.2.12`](../../docs/releases/3.2.12.md), [`3.2.11`](../../docs/releases/3.2.11.md), [`3.2.10`](../../docs/releases/3.2.10.md), [`3.2.9`](../../docs/releases/3.2.9.md), [`3.2.8`](../../docs/releases/3.2.8.md)
- **SSL Certificate Bypass:** [`docs/SSL_CERTIFICATE_BYPASS.md`](../../docs/SSL_CERTIFICATE_BYPASS.md)

## Migration Notes

### From v3.0.x to v3.1.x

**Breaking Changes:**
- `FactorType.Face` and `FactorType.Fingerprint` consolidated into `FactorType.Biometric`
- Exception-based error handling (replaced error classes with exceptions)
- `nextTransaction()` returns `Pair<List<PendingTransactionInfo>, Int>` (was single transaction)

**New Features:**
- Blocking token persistence (prevents authenticator corruption)
- `HttpClient` constructor injection (better testability)
- HOTP `generatePasscode(incrementCounter: Boolean)` for preview
- Improved thread safety with immutable services

**Deprecations:**
- None (clean API in 3.1.x)

## Support

- **Issues:** Report bugs via GitHub Issues
- **Documentation:** See the [`docs`](../../docs) directory
- **Examples:** See [`examples/mfa_demo`](../../examples/mfa_demo) for a complete implementation

## Logging

The MFA module routes internal logs through `VerifyLogging` in `:sdk:core`. Use `VerifyLogging.level` and `VerifyLogging.sink` to configure log levels and custom destinations, and `NetworkHelper.logLevel` for HTTP traffic logs. See the Core SDK documentation for details.

---

**Minimum Android SDK:** 29
**Target Android SDK:** 37