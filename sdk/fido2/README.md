# IBM Verify FIDO2™ SDK for Android

![SDK Version](https://img.shields.io/github/v/release/ibm-verify/verify-sdk-android?label=IBM%20Security%20Verify%20FIDO2%20SDK)
![Android Version](https://img.shields.io/badge/Android-10+-green.svg)
![Android Version](https://img.shields.io/badge/Android%20API-29+-green.svg)

**Package:** `com.ibm.security.verifysdk.fido2`

The IBM Verify FIDO2™ SDK for Android is a native implementation of FIDO attestation and
assertion ceremonies. The SDK essentially provides the equivalent of
WebAuthn's `navigator.credentials.create()` and `navigator.credentials.get()` for native mobile
applications with specific security requirements. It is distinctly different from
Google's [FIDO2 API for Android](https://developers.google.com/identity/fido/android/native-apps),
in the following ways:

- The Verify FIDO2 SDK for Android always creates device-bound ES256 keys using the Android
  native [KeyPairGenerator API](https://developer.android.com/reference/kotlin/java/security/KeyPairGenerator.html).
  The Verify FIDO2 SDK for Android integrates with platform credential management and permits
  credential creation including synchronised credentials in any registered credential provider.
- The Verify FIDO2 SDK for Android allows the integration of extensions such as the `txAuthSimple`
  extension which facilitates "what you see is what you sign" operations. The FIDO2 API for Android
  is for authentication only and does not support modifications to the text displayed in system
  authentication dialogs.
- The Verify FIDO2 SDK for Android permits integration of your own attestation implementation if
  desired. The FIDO2 API for Android currently relies on Google Play Store to provide an
  attestation. This is not always available on all Android devices.

This Verify FIDO2 SDK for Android is well suited for developers of pure native mobile applications
that wish to provision only device-bound keys in scenarios where the use of synchronized passkeys
for example is not suitable.

## Recent Improvements (v3.2.15)

- **Logging cleanup**: `Fido2Api` no longer uses `println`. When the biometric prompt fails, only the error code is logged, at `WARN`, through the `VerifyLogger` facade in `:sdk:core`. The error message is not logged. No public API or behaviour changed. Logging can be controlled with `VerifyLogging` (see the [Core SDK README](../core/README.md#logging)). See [`docs/releases/3.2.15.md`](../../docs/releases/3.2.15.md).

### (v3.2.14)

- **Jackson 2.22.4**: the `jackson-core` and `jackson-dataformat-cbor` dependencies of this module are raised from 2.22.3 to 2.22.4 (patch release; includes the `jackson-core` fix for CVE-2026-89425). No FIDO2 SDK production code changed. See [`docs/releases/3.2.14.md`](../../docs/releases/3.2.14.md).

### (v3.2.13)

- No FIDO2 SDK production code changed in this release. The module's build configuration now uses the `sdk.android.library`, `sdk.ktor.client` and `sdk.publish` convention plugins from [`build-logic`](../../build-logic). See [`docs/releases/3.2.13.md`](../../docs/releases/3.2.13.md).

### (v3.2.12)

- No FIDO2 SDK production code changed in this release. See [`docs/releases/3.2.12.md`](../../docs/releases/3.2.12.md).

### (v3.2.10)

- **Performance Optimizations** (v3.2.8): COSEKey lazy initialization provides ~95% performance improvement for cached CBOR serialization.
- **Shared Resources** (v3.2.8): CBORMapper instance shared across all COSEKey instances reduces memory footprint.
- **Modern APIs** (v3.2.8): Migrated demo app from deprecated Ktor Base64 utilities to Kotlin stdlib `Base64.Default.decode()`.
- **Thread Safety** (v3.2.8): Immutable map usage in COSEKey for better thread safety.

## Example

An [example](../../examples/fido2_demo) application is available for the Verify FIDO2 SDK for Android.

## Getting started

### Integrating with your project

See [here](../../README.md#integrating-with-your-project)

### API documentation

The FIDO2 SDK API can be reviewed [here](https://ibm-verify.github.io/android/fido2/docs).

### Add the SDK to your project

1. Add JitPack to the list of repositories in `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}
```

2. Add the libraries to the dependencies list in `build.gradle.kts` (app). The Core SDK is
   included transitively by the FIDO2 SDK:

```kotlin
dependencies {
    implementation("com.github.ibm-verify.verify-sdk-android:verify-sdk-fido2:3.2.15")
    ...
}
```

Sync project with Gradle files.

## Usage

For convenience, the SDK provides a network request handler. Alternatively, you can use your own
handler and use the SDK to create and parse the data.

### Attestation

#### Initiate attestation

To get the attestation options, perform a HTTPS request to a relying party
endpoint  `POST <server>/attestation/options`. The call needs to be executed in a coroutine.

```Kotlin
val fido2Api = Fido2Api()

lifecycleScope.launch {
    fido2Api.initiateAttestation(
        attestationOptionsUrl = "$relyingPartyUrl/attestation/options",
        authorization = accessToken,
        AttestationOptions(displayName = "Thomas J. Watson")
    )
        .onSuccess { publicKeyCredentialCreationOptions ->
            println("Success: $publicKeyCredentialCreationOptions")
            // handle PublicKeyCredentialCreationOptions
        }
        .onFailure {
            println("Failure: $it.message")
        }
}
```

#### Send attestation request

Create an attestation request using the `PublicKeyCredentialCreationOptions` from the previous
section.

```Kotlin
// Construct builder for the biometric authentication dialog
val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
    .setTitle("FIDO2 Demo")
    .setSubtitle("User Verification")
    .setNegativeButtonText("Cancel")

// Define flags for Attestation Credential Data
var flags: Byte = 0x01  // userPresence (UP)
flags = (flags or 0x04) // userVerification (UV)
flags = (flags or 0x40) // attestedCredentialData (AT)
```

Pass the activity context, the dialog builder, the `publicKeyCredentialCreationOptions` from the
previous network request and few other parameters to generate
the `AuthenticatorAttestationResponse`. Due to the authentication dialog, this call needs to be
wrapped in a coroutine.

```Kotlin
lifecycleScope.launch {
    val authenticatorAssertionResponse: AuthenticatorAttestationResponse =
        fido2Api.buildAuthenticatorAttestationResponse(
            this@RegistrationActivity,
            ContextCompat.getMainExecutor(this@RegistrationActivity),
            promptInfoBuilder,
            "ABCDEFGH-1234-5678-IJKL-MNOPQRSTUVWX",
            keyName,
            flags,
            publicKeyCredentialCreationOptions,
            nickName
        )
}
```

Send the `AuthenticatorAttestationResponse` to the `POST <server>/attestation/result` endpoint:

```Kotlin
fido2Api.sendAttestation(
    attestationResultUrl = "$relyingPartyUrl/attestation/result",
    authorization = accessToken,
    authenticatorAssertionResponse
)
    .onSuccess { attestationResultResponse ->
        println("Success: $attestationResultResponse")
        // handle AttestationResultResponse
    }
    .onFailure {
        println("Failure: $it.message")
    }
```

### Assertion

#### Initiate assertion

To get assertion options, perform a HTTPS request to a relying party
endpoint `POST <server>/assertion/options` with `userVerification = preferred`.

```Kotlin
lifecycleScope.launch {
    fido2Api.initiateAssertion(
        assertionOptionsUrl = "$relyingPartyUrl/assertion/options",
        authorization = accessToken,
        AssertionOptions(userName, "preferred")
    )
        .onSuccess { publicKeyCredentialRequestOptions ->
            println("Success: $publicKeyCredentialRequestOptions")
            // handle PublicKeyCredentialRequestOptions
        }

        .onFailure {
            println("Failure: $it.message")
        }
}
```

#### Send assertion request

Create an `AuthenticatorAssertionResponse` using the `PublicKeyCredentialRequestOptions` from the
previous section.

```Kotlin
// Construct builder for the biometric authentication dialog
val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
    .setTitle("FIDO2 Demo")
    .setSubtitle(transactionMessage)
    .setNegativeButtonText("Cancel")

// Define flags for Attestation Credential Data
var flags: Byte
val message: String?

// Add transaction message if enabled
if (allowTransaction) {
    flags = 0x01.toByte()               // userPresence (UP)
    flags = (flags or 0x04)             // userVerification (UV)
    flags = (flags or 0x80.toByte())    // extensionData (ED)
    message = transactionMessage
} else {
    flags = 0x01            // userPresence (UP)
    flags = (flags or 0x04) // userVerification (UV)
    message = null
}
```

Pass the activity context, the dialog builder, the `publicKeyCredentialRequestOptions` from the
previous network request and few other parameters to generate the `AuthenticatorAssertionResponse`.
Due to the authentication dialog, this call needs to be wrapped in a coroutine.

```Kotlin
lifecycleScope.launch {
    val authenticatorAssertionResponse: AuthenticatorAssertionResponse =
        fido2Api.buildAuthenticatorAssertionResponse(
            this@AuthenticationActivity,
            ContextCompat.getMainExecutor(this@AuthenticationActivity),
            promptInfoBuilder,
            keyName,
            flags,
            publicKeyCredentialRequestOptions,
            message
        )
}
```

Send the `authenticatorAssertionResponse` to the `POST <server>/assertion/result` endpoint:

```Kotlin
lifecycleScope.launch {
    fido2Api.sendAssertion(
            assertionResultUrl = "$relyingPartyUrl/assertion/result",
            authorization = accessToken,
            authenticatorAssertionResponse
        )
            .onSuccess { assertionResultResponse ->
                println("Success: $assertionResultResponse")
                // handle AssertionResultResponse
            }

            .onFailure {
                println("Failure: ${it.message}")
            }
}
```

## License

This package contains code licensed under the MIT License (the "License"). You may view the License
in the [LICENSE](../../LICENSE) file within this package.
<br/><br/>
FIDO™ and FIDO2™ are trademarks (registered in numerous countries) of FIDO Alliance, Inc. 
