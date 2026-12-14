# IBM Verify Authentication SDK for Android

![SDK Version](https://img.shields.io/github/v/release/ibm-verify/verify-sdk-android?label=IBM%20Security%20Verify%20Authentication%20SDK)
![Android Version](https://img.shields.io/badge/Android-10+-green.svg)
![Android Version](https://img.shields.io/badge/Android%20API-29+-green.svg)

The IBM Verify Authentication SDK for Android is a comprehensive implementation of OAuth 2.0 and OpenID Connect (OIDC) protocols, specifically designed for native mobile applications. It provides secure authentication flows with support for modern security standards including PKCE and DPoP.

## Features

- **OAuth 2.0 Authorization Code Flow** - Standard OAuth 2.0 authorization with browser-based authentication
- **PKCE Support** - Proof Key for Code Exchange for enhanced security in public clients
- **DPoP Support** - Demonstrating Proof-of-Possession for sender-constrained tokens (RFC 9449)
- **OpenID Connect** - Full OIDC support including ID tokens and userinfo endpoints
- **Password Grant Flow** - Resource Owner Password Credentials grant type
- **Token Refresh** - Automatic token refresh with refresh tokens
- **OIDC Discovery** - Automatic endpoint discovery via `.well-known/openid-configuration`
- **Browser-based Authentication** - Secure authentication via the system browser using Android App Links
- **Custom Tabs Support** - Enhanced user experience with the Android Custom Tabs protocol, supported by Google Chrome, Mozilla Firefox, and Microsoft Edge

## Recent Improvements (v3.2.15)

- **Browser Auth Crash Fix**: Guarded against `ActivityNotFoundException` when launching custom tabs / browser for OAuth authorization. `singleTop` launch mode added to `AuthenticationActivity` and error `ISVSDKOP03` returned when browser launch fails.
- **VerifyLogging Migration**: `DPoPHelper` migrated to lazy `VerifyLogger` calls without logging DPoP JWT proofs or token hashes. See [`docs/releases/3.2.15.md`](../../docs/releases/3.2.15.md).

### (v3.2.14)

- No Authentication SDK production code changed in this release. See [`docs/releases/3.2.14.md`](../../docs/releases/3.2.14.md).

### (v3.2.13)

- No Authentication SDK production code changed in this release. The module's build configuration now uses the `sdk.android.library`, `sdk.ktor.client` and `sdk.publish` convention plugins from [`build-logic`](../../build-logic). See [`docs/releases/3.2.13.md`](../../docs/releases/3.2.13.md).

### (v3.2.12)

- **`authorizeWithBrowser` launcher lifecycle**: the `ActivityResultLauncher` is now unregistered as soon as a result arrives, results delivered after the call has completed are ignored (no more `IllegalStateException: Already resumed`), and a result that the registry replays during registration (for example after activity recreation) is consumed without launching the browser a second time.
- **`CancellationException` propagation**: `authorizeWithBrowser` now re-throws `CancellationException` instead of wrapping it in `Result.failure`.
- **`AuthenticationActivity` state restoration**: `hasAuthenticationStarted` and the received authorization `code` survive activity recreation, so the activity no longer opens a second Custom Tab or loses the code.
- **New tests**: `AuthorizeWithBrowserTest` (4 Robolectric JVM tests).

### (v3.2.10)

- **Ephemeral browser session** (`OAuthProvider.ephemeralSession`): New `Boolean` property (default `false`). When `true`, `authorizeWithBrowser` passes `setEphemeralBrowsingEnabled(true)` to `CustomTabsIntent.Builder`, opening the browser in a private/incognito session. `AuthenticationActivity` now uses a per-call builder so the flag applies correctly every time. Requires `androidx.browser` 1.8.0+. Note: `setEphemeralBrowsingEnabled` is a Chrome-specific API (Chrome 107+); other Custom Tabs providers such as Firefox and Edge may ignore the flag.
- **`CancellationException` propagation hardened**: `authorize` (both overloads) and `refresh` now re-throw `CancellationException` before any `catch (e: Throwable)` handler, preserving Kotlin structured concurrency.
- **New tests**: 7 new `OAuthProviderTest` cases covering `ephemeralSession` default/setter/independence, `refresh` CE propagation, and both `authorize` CE overloads.
- **Double-Slash URL Fix** (v3.2.8): `authorizeWithBrowser()` strips the leading `/` from `java.net.URL.getPath()` before calling `Uri.Builder.appendEncodedPath()`.
- **`buildAuthorizeUri()` Helper** (v3.2.8): URI construction extracted to `internal fun buildAuthorizeUri()` for independent testability.

## Getting started

### Prerequisites

- Android API Level 29 (Android 10.0) or higher
- IBM Verify tenant or IBM Verify Identity Access server
- OAuth 2.0 / OIDC configured application

### Integrating with your project

See [here](../../README.md#integrating-with-your-project)

### API documentation

The Authentication SDK API can be reviewed [here](https://ibm-verify.github.io/android/authentication/docs/).

## Usage

### Basic OAuth 2.0 Setup

Initialize the `OAuthProvider` with your client credentials:

```kotlin
import com.ibm.security.verifysdk.authentication.api.OAuthProvider

val oauthProvider = OAuthProvider(
    clientId = "your-client-id",
    clientSecret = "your-client-secret" // Optional for public clients
)
```

### Authorization Code Flow

The authorization code flow is the recommended approach for mobile applications. It uses the system browser for authentication and returns an authorization code that is exchanged for tokens.

#### Step 1: Configure Deep Links

Configure your app to handle OAuth redirect callbacks. See the [Authorization Code Flow Demo](../../examples/authcodeflow_demo/README.md#deep-link-configuration-oauth-redirect-handling) for detailed setup instructions.

#### Step 2: Generate PKCE Parameters (Recommended)

```kotlin
import com.ibm.security.verifysdk.authentication.PKCEHelper

// Generate code verifier and challenge
val codeVerifier = PKCEHelper.generateCodeVerifier()
val codeChallenge = PKCEHelper.generateCodeChallenge(codeVerifier)
```

#### Step 3: Initiate Browser-Based Authorization

Use the `authorizeWithBrowser` function to launch the system browser and obtain an authorization code:

```kotlin
import java.net.URL

lifecycleScope.launch {
    // Launch browser and get authorization code
    oauthProvider.authorizeWithBrowser(
        url = URL("https://your-server.com/oauth2/authorize"),
        redirectUrl = redirectUri,
        codeChallenge = codeChallenge,
        method = CodeChallengeMethod.S256,
        scope = arrayOf("openid", "profile"),
        activity = this@MainActivity
    )
        .onSuccess { authorizationCode ->
            println("Authorization code received: $authorizationCode")
            // Proceed to exchange code for tokens
        }
        .onFailure { error ->
            println("Authorization failed: ${error.message}")
        }
}
```

**Parameters**:
- `url`: The authorization endpoint URL
- `redirectUrl`: The redirect URI configured in your OAuth server
- `codeChallenge`: The PKCE code challenge (optional but recommended)
- `method`: The code challenge method (`S256` or `PLAIN`)
- `scope`: Array of requested scopes (defaults to `["openid"]`)
- `state`: Optional state parameter for CSRF protection
- `activity`: The ComponentActivity invoking this method

#### Step 4: Exchange Authorization Code for Tokens

After receiving the authorization code from `authorizeWithBrowser`, exchange it for tokens:

```kotlin
lifecycleScope.launch {
    oauthProvider.authorize(
        url = URL("https://your-server.com/oauth2/token"),
        redirectUrl = redirectUri,
        authorizationCode = authorizationCode,
        codeVerifier = codeVerifier
    )
        .onSuccess { tokenInfo ->
            println("Authorization succeeded. Token expires in: ${tokenInfo.expiresIn} seconds")
            // Securely store tokenInfo in encrypted storage (never log raw tokens)
        }
        .onFailure { error ->
            println("Authorization failed: ${error.message}")
        }
}
```

### Password Grant Flow

For scenarios where the authorization code flow is not suitable:

```kotlin
// Collect credentials from the user at runtime; never hardcode them in source.
lifecycleScope.launch {
    oauthProvider.authorize(
        url = URL("https://your-server.com/oauth2/token"),
        username = usernameInput,
        password = passwordInput // pragma: allowlist secret (runtime user input, not a literal)
    )
        .onSuccess { tokenInfo ->
            println("Authentication succeeded. Token expires in: ${tokenInfo.expiresIn} seconds")
            // Securely store tokenInfo in encrypted storage (never log raw tokens)
        }
        .onFailure { error ->
            println("Authentication failed: ${error.message}")
        }
}
```

### Token Refresh

Refresh an expired access token using a refresh token:

```kotlin
lifecycleScope.launch {
    oauthProvider.refresh(
        url = URL("https://your-server.com/oauth2/token"),
        refreshToken = tokenInfo.refreshToken
    )
        .onSuccess { newTokenInfo ->
            println("Token refresh succeeded. Token expires in: ${newTokenInfo.expiresIn} seconds")
            // Securely store newTokenInfo in encrypted storage (never log raw tokens)
        }
        .onFailure { error ->
            println("Token refresh failed: ${error.message}")
        }
}
```

### OIDC Discovery

Automatically discover OAuth/OIDC endpoints:

The URL must end with `.well-known/openid-configuration`; otherwise the call fails with a `MalformedURLException`.

```kotlin
import java.net.URL

lifecycleScope.launch {
    oauthProvider.discover(url = URL("https://your-server.com/.well-known/openid-configuration"))
        .onSuccess { metadata ->
            println("Authorization endpoint: ${metadata.authorizationEndpoint}")
            println("Token endpoint: ${metadata.tokenEndpoint}")
            println("Userinfo endpoint: ${metadata.userinfoEndpoint}")
            println("Issuer: ${metadata.issuer}")
        }
        .onFailure { error ->
            println("Discovery failed: ${error.message}")
        }
}
```

### DPoP (Demonstrating Proof-of-Possession)

DPoP provides sender-constrained tokens for enhanced security. See [DPOP_USAGE.md](DPOP_USAGE.md) for comprehensive documentation.

#### Enable DPoP

```kotlin
val oauthProvider = OAuthProvider(
    clientId = "your-client-id"
)

// Enable DPoP
oauthProvider.useDPoP = true

// Optional: Use custom key alias
oauthProvider.dpopKeyAlias = "my-custom-dpop-key"
```

#### Authorization with DPoP

```kotlin
lifecycleScope.launch {
    oauthProvider.authorize(
        url = tokenEndpointUrl, // java.net.URL
        redirectUrl = redirectUri,
        authorizationCode = code,
        codeVerifier = codeVerifier
    )
        .onSuccess { tokenInfo ->
            println("Token type: ${tokenInfo.tokenType}") // Should be "DPoP"
        }
}
```

#### Using DPoP Tokens with Resource Servers

```kotlin
import com.ibm.security.verifysdk.authentication.DPoPHelper

// Generate DPoP proof for API request
val dpopProof = DPoPHelper.generateDPoPToken(
    htu = "https://api.example.com/data",
    htm = "GET",
    accessToken = tokenInfo.accessToken
)

// Make authenticated request
val response = httpClient.get("https://api.example.com/data") {
    header("Authorization", "DPoP ${tokenInfo.accessToken}")
    header("DPoP", dpopProof)
}
```

### PKCE Helper Methods

The `PKCEHelper` class provides utility methods for PKCE:

```kotlin
import com.ibm.security.verifysdk.authentication.PKCEHelper

// Generate code verifier (43-128 characters)
val codeVerifier = PKCEHelper.generateCodeVerifier()

// Generate code challenge using S256 method
val codeChallenge = PKCEHelper.generateCodeChallenge(codeVerifier)
```

## Code Challenge Methods

The SDK supports both PKCE code challenge methods:

```kotlin
import com.ibm.security.verifysdk.authentication.CodeChallengeMethod

// S256 (SHA-256) - Recommended
val method = CodeChallengeMethod.S256

// Plain - Not recommended for production
val method = CodeChallengeMethod.PLAIN
```

## Token Information

The `TokenInfo` class contains the OAuth token response (abridged; see the
[API documentation](https://ibm-verify.github.io/android/authentication/docs/) for the full definition):

```kotlin
data class TokenInfo(
    val accessToken: String = "",
    val refreshToken: String = "",
    val idToken: String? = null,
    val createdOn: Instant,
    val expiresIn: Int = 0,
    val expiresOn: Instant,
    val scope: String = "",
    val tokenType: String = "",
    val additionalData: Map<String, Any?>
)
```

Use the `TokenInfo.shouldRefresh()` extension to decide whether the access token is close to expiry.

## Security Considerations

1. **Use PKCE**: Always use PKCE for authorization code flow in mobile apps
2. **Secure Storage**: Store tokens securely using Android Keystore or encrypted SharedPreferences
3. **Token Expiration**: Implement proper token refresh logic before tokens expire
4. **DPoP**: Consider using DPoP for enhanced token security
5. **Browser Security**: The SDK uses the Android Custom Tabs protocol for authentication, which provides process isolation from the app. Google Chrome, Mozilla Firefox, and Microsoft Edge all support Custom Tabs on Android including the redirect contract.
6. **Deep Link Validation**: Validate redirect URIs and authorization codes

## Examples

- [Authorization Code Flow Demo](../../examples/authcodeflow_demo/) - Complete example with PKCE and OIDC support
- [DPoP Demo](../../examples/dpop_demo/) - Token request and validation with DPoP proofs
- [DPoP Usage Guide](DPOP_USAGE.md) - Comprehensive DPoP implementation guide

## Requirements

- Android API Level 29 (Android 10.0) or higher
- Kotlin 2.3 or higher
- JDK 17 (when building from source)
- AndroidX libraries

## Dependencies

The Authentication SDK depends on:

- `:sdk:core` (`verify-sdk-core`) - Core SDK functionality
- AndroidX AppCompat, Biometric, Browser, and Core KTX
- Ktor for HTTP networking
- kotlinx-serialization for JSON handling
- jose4j for JWT/JWE/JWS operations

## Troubleshooting

### `ActivityNotFoundException` from `AuthenticationActivity`

**Symptom:** `Unable to resume activity {…AuthenticationActivity}` caused by `ActivityNotFoundException: No Activity found to handle Intent { act=android.intent.action.VIEW dat= }`.

**Cause and fix (3.2.15 and later):** An empty `dat=` means `AuthenticationActivity` was resumed without an authorization URL, typically a second instance created by the redirect. The SDK now declares `launchMode="singleTop"` so the redirect reaches the waiting instance, and it no longer crashes if the URL is missing or no browser can handle the request. In those cases `authorizeWithBrowser` returns a failure with error id `ISVSDKOP03`; a user cancellation remains `ISVSDKOP02`. If your app overrides the activity in its manifest with `tools:node="replace"`, keep `android:launchMode="singleTop"`.

### Browser Compatibility — Custom Tabs redirect not working

**Symptom:** The Custom Tab opens and the user can log in, but the browser never returns the user to the app after the redirect.

**Cause:** The Custom Tabs protocol requires the browser to fire the redirect URI as a standard `VIEW` intent that the registered `AuthenticationActivity` can receive. Not all browsers that support Custom Tabs implement this redirect contract.

**Supported browsers (redirect works correctly):**
| Browser | Notes |
|---|---|
| Google Chrome | Full support including `setEphemeralBrowsingEnabled` |
| Mozilla Firefox | Full Custom Tabs support; `setEphemeralBrowsingEnabled` may be ignored |
| Microsoft Edge | Full Custom Tabs support; `setEphemeralBrowsingEnabled` may be ignored |

**Resolution:** If a non-compliant browser is the device default, redirects may not return to the app. The SDK selects the default browser when launching the Custom Tab; there is no API to override this choice without building a custom browser picker.

### Authorization Code Not Received

- Verify deep link configuration in AndroidManifest.xml
- Check that redirect URI matches OAuth server configuration
- Test deep link with `adb shell am start -a android.intent.action.VIEW -d "your-redirect-uri"`

### Token Request Fails

- Verify client ID and client secret (if applicable)
- Check that code verifier matches the code challenge used in authorization
- Ensure token endpoint URL is correct

### DPoP Issues

- Verify the device supports the Android KeyStore (minimum API 29 for this SDK)
- Check that authorization server supports DPoP
- Ensure `htu` and `htm` claims match the request exactly

## License

This package contains code licensed under the MIT License (the "License"). You may view the License in the [LICENSE](../../LICENSE) file within this package.