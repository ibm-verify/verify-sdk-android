/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.helper

import com.ibm.security.verifysdk.core.logging.VerifyLogLevel
import com.ibm.security.verifysdk.core.logging.VerifyLogging
import com.ibm.security.verifysdk.core.logging.logger
import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.logging.ANDROID
import io.ktor.client.plugins.logging.LogLevel
import io.ktor.client.plugins.logging.Logger
import io.ktor.client.plugins.logging.Logging
import io.ktor.serialization.kotlinx.json.json
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import kotlin.coroutines.cancellation.CancellationException

@Suppress("MemberVisibilityCanBePrivate")
object NetworkHelper {

    private val log = logger(NetworkHelper::class.java)

    @Volatile
    private var client: HttpClient? = null

    @Volatile
    private var defaultClient: HttpClient? = null

    @Volatile
    private var customEngine: HttpClientEngine? = null

    /** Header names whose values are replaced by a placeholder in HTTP log output. */
    internal val SENSITIVE_HEADERS = listOf(
        "Authorization",
        "Proxy-Authorization",
        "DPoP",
        "Cookie",
        "Set-Cookie"
    )

    var connectTimeoutMillis: Long = 15000L
    var requestTimeoutMillis: Long = 15000L
    var readTimeOutMillis: Long = 15000L

    /**
     * Controls the detail level of HTTP wire traffic logging captured by Ktor's Logging plugin
     * ([LogLevel.NONE], [LogLevel.INFO], [LogLevel.HEADERS], [LogLevel.BODY], [LogLevel.ALL]).
     *
     * ### Relationship with [com.ibm.security.verifysdk.core.logging.VerifyLogging.level]:
     * - **Master Mute Precedence:** If [com.ibm.security.verifysdk.core.logging.VerifyLogging.level] is set to
     *   [com.ibm.security.verifysdk.core.logging.VerifyLogLevel.NONE], all HTTP wire traffic logging is
     *   **instantly muted** regardless of [logLevel].
     * - **Independent Wire Control:** When [com.ibm.security.verifysdk.core.logging.VerifyLogging.level] is active
     *   (e.g. `WARN`, `INFO`, `DEBUG`, or `null`), [logLevel] independently controls the amount of HTTP
     *   metadata captured on the wire. For example, you can set `VerifyLogging.level = VerifyLogLevel.WARN`
     *   and `NetworkHelper.logLevel = LogLevel.NONE` to silence HTTP wire logs while keeping SDK component error
     *   and warning logs active.
     * - **Internal Warnings:** Internal diagnostics emitted by [NetworkHelper] itself (such as insecure
     *   logging warnings) route through [com.ibm.security.verifysdk.core.logging.VerifyLogger] and strictly follow
     *   [com.ibm.security.verifysdk.core.logging.VerifyLogging.level].
     *
     * @see logger
     * @see com.ibm.security.verifysdk.core.logging.VerifyLogging.level
     */
    var logLevel = LogLevel.HEADERS

    /**
     * Destination logger for Ktor HTTP wire traffic logs.
     * Defaults to [Logger.ANDROID] (Android Logcat under tag `ktor.client.HttpClient`).
     *
     * Note: Respects [com.ibm.security.verifysdk.core.logging.VerifyLogging.level] master mute (`NONE`).
     */
    var logger = Logger.ANDROID
    var followRedirects = true
    var followSslRedirects = true
    var customInterceptor: Interceptor? = null
    /**
     * Optional OkHttp logging interceptor supplied by the host application.
     *
     * Note: [customLoggingInterceptor] is configured directly on the underlying OkHttp client and
     * is not subject to SDK header sanitization.
     */
    var customLoggingInterceptor: HttpLoggingInterceptor? = null
    var certificatePinner: CertificatePinner? = null

    /**
     * Controls whether SSL certificate bypass is allowed for authenticators with self-signed certificates.
     *
     * ## Two-Level Security Model
     *
     * This flag works in conjunction with the per-authenticator `ignoreSSLCertificate` flag to provide
     * two levels of security control:
     *
     * 1. **App-Level Permission** (`allowInsecureSSL`): Controls whether the application is allowed
     *    to bypass SSL validation at all. This is a global permission that must be explicitly enabled
     *    by the application developer.
     *
     * 2. **Authenticator-Level Need** (`ignoreSSLCertificate`): Indicates whether a specific
     *    authenticator requires SSL bypass (typically from QR code with `"ignoreSSLCertificate":true`).
     *
     * **Both conditions must be true** for SSL bypass to occur for a specific authenticator.
     *
     * ## Security Warning
     *
     * ⚠️ Enabling this in production exposes your application to man-in-the-middle attacks.
     * Only enable this if you need to connect to OnPremise servers with self-signed certificates
     * that you trust.
     *
     * ## Default Behavior
     *
     * - **Default**: `false` (SSL bypass disabled - secure default)
     * - All authenticators use standard SSL certificate validation
     * - Attempting to register an authenticator with `ignoreSSLCertificate=true` will fail
     *
     * ## Usage Example
     *
     * ```kotlin
     * class MyApplication : Application() {
     *     override fun onCreate() {
     *         super.onCreate()
     *
     *         // Enable SSL bypass capability for OnPrem authenticators
     *         NetworkHelper.allowInsecureSSL = true
     *     }
     * }
     * ```
     *
     * ## Provider Behavior
     *
     * - **CloudRegistrationProvider**: Never uses SSL bypass (always secure)
     * - **OnPremiseRegistrationProvider**: Uses SSL bypass when both conditions are met
     *
     * ## When to Enable
     *
     * Enable this flag only when:
     * - You need to connect to OnPremise IBM Verify Access servers
     * - Those servers use self-signed certificates or private CAs
     * - You trust those servers and their network environment
     * - You understand the security implications
     *
     * ## Documentation
     *
     * For comprehensive information on SSL certificate bypass, including security considerations,
     * implementation details, and best practices, see:
     * [SSL Certificate Bypass Documentation](../../../docs/SSL_CERTIFICATE_BYPASS.md)
     *
     * @see createInsecureClient
     * @see com.ibm.security.verifysdk.mfa.api.OnPremiseRegistrationProvider
     * @see com.ibm.security.verifysdk.mfa.api.CloudRegistrationProvider
     */
    var allowInsecureSSL: Boolean = false

    /**
     * Optional Certificate Transparency (CT) interceptor for this SDK's HTTP client.
     *
     * When set, the provided interceptor enforces Certificate Transparency checks for
     * applicable HTTPS connections made by this SDK. These checks are performed in
     * addition to normal TLS certificate validation.
     *
     * Certificate Transparency helps detect mis-issued publicly trusted certificates
     * by requiring certificates to include valid Signed Certificate Timestamps (SCTs)
     * from accepted public CT logs.
     *
     * Security note:
     * CT enforcement is typically fail-closed. If a certificate does not provide
     * valid CT proof when required, the connection may be rejected even if the TLS
     * certificate chain is otherwise valid.
     *
     * SDK best practice:
     * This SDK uses the interceptor approach because it is scoped to this SDK's HTTP
     * client. The Java Security Provider approach
     * ({@code installCertificateTransparencyProvider(...)}) is generally not
     * recommended for SDKs because it applies process-wide and may conflict with the
     * host application's networking or CT configuration.
     *
     * Example:
     * {@code
     * import com.appmattus.certificatetransparency.certificateTransparencyInterceptor
     *
     * NetworkHelper.certificateTransparencyInterceptor = certificateTransparencyInterceptor {
     *     // Exclude any subdomain, but not the apex domain itself
     *     -"*.appmattus.com"
     *
     *     // Exclude a specific domain
     *     -"example.com"
     *
     *     // Re-include a specific subdomain
     *     +"allowed.appmattus.com"
     * }
     * }
     *
     * Future:
     * If Android provides suitable built-in Certificate Transparency enforcement for
     * this use case, this property can be set to {@code null} to disable SDK-level
     * CT interception.
     *
     * Default: {@code null} (disabled)
     */
    var certificateTransparencyInterceptor: Interceptor? = null
        set(value) {
            if (field != value) {
                field = value
                invalidateClient()
            }
        }

    var sslContext: SSLContext? = null
    var hostnameVerifier: HostnameVerifier? = null
        set(value) {
            if (field != value) {
                field = value
                invalidateClient()
            }
        }

    var trustManager: X509TrustManager? = null
        set(value) {
            if (field != value) {
                field = value
                invalidateClient()
            }
        }

    var customDnsResolver: Dns? = null
        set(value) {
            if (field != value) {
                field = value
                invalidateClient()
            }
        }

    /**
     * Custom User-Agent header to be included in all HTTP requests made by the SDK.
     *
     * When set, this User-Agent string will be added to all HTTP requests made by the SDK,
     * replacing the default User-Agent provided by the underlying HTTP client (OkHttp/Ktor).
     *
     * ## Use Cases
     * - Identify your application in server logs
     * - Include app version and platform information
     * - Meet compliance or analytics requirements
     * - Debug and troubleshoot API issues
     *
     * ## Example
     * ```kotlin
     * class MyApplication : Application() {
     *     override fun onCreate() {
     *         super.onCreate()
     *
     *         // Set custom User-Agent for all SDK requests
     *         NetworkHelper.customUserAgent = "MyApp/1.0.0 (Android ${Build.VERSION.RELEASE})"
     *     }
     * }
     * ```
     *
     * ## Format Recommendations
     * Follow the standard User-Agent format:
     * ```
     * AppName/Version (Platform Details) [Optional Additional Info]
     * ```
     *
     * Examples:
     * - `"MyBankApp/2.1.0 (Android 13)"`
     * - `"MyApp/1.0.0 (Android 13; Build 42)"`
     * - `"CorporateApp/3.0 (Android 12; Model SM-G998B)"`
     *
     * ## Thread Safety
     * This property is thread-safe. Changing it will invalidate and recreate the HTTP client,
     * ensuring all subsequent requests use the new User-Agent.
     *
     * ## Advanced Use Cases
     * For dynamic or per-request User-Agent logic, use [customInterceptor] instead:
     * ```kotlin
     * NetworkHelper.customInterceptor = Interceptor { chain ->
     *     val userAgent = calculateDynamicUserAgent()
     *     chain.proceed(chain.request().newBuilder()
     *         .header("User-Agent", userAgent)
     *         .build())
     * }
     * ```
     *
     * @see customInterceptor
     * @since 3.2.6
     */
    var customUserAgent: String? = null
        set(value) {
            if (field != value) {
                field = value
                invalidateClient()
            }
        }

    /**
     * Returns the singleton HttpClient instance.
     *
     * Uses lazy initialization for better performance - the client is only created
     * when first accessed. If a custom client has been set via [initialize], that
     * client is returned instead.
     *
     * Thread-safe: Synchronized to prevent race conditions and ensure proper
     * initialization of defaultClient.
     */
    val getInstance: HttpClient
        @Synchronized
        get() {
            if (client != null) return client!!
            if (defaultClient == null) {
                defaultClient = buildClient(null)
            }
            return defaultClient!!
        }

    /**
     * Initializes the HttpClient with a custom client or engine.
     *
     * This method provides two ways to customize the SDK's HTTP networking:
     *
     * ## Option 1: Custom Client (`customClient`)
     *
     * Provide a fully configured [HttpClient] when you need complete control over all
     * Ktor plugins and configuration.
     *
     * **Use when:**
     * - You need custom authentication, logging, or other Ktor plugins
     * - You want to manage the client lifecycle yourself
     * - You don't need SSL bypass for OnPremise authenticators
     *
     * **Example:**
     * ```kotlin
     * val myClient = HttpClient(OkHttp) {
     *     install(ContentNegotiation) { json() }
     *     install(Logging) { level = LogLevel.BODY }
     *     install(Auth) { /* custom auth */ }
     * }
     * NetworkHelper.initialize(customClient = myClient)
     * ```
     *
     * **Limitation:** SSL bypass ([createInsecureClient]) will not work because the SDK
     * cannot access the underlying engine to create insecure variants.
     *
     * ## Option 2: Custom Engine (`httpClientEngine`)
     *
     * Provide just the transport layer ([HttpClientEngine]) when you want to customize
     * network behavior while letting the SDK configure Ktor plugins.
     *
     * **Use when:**
     * - You need custom connection pooling, timeouts, or proxy configuration
     * - You want to use a different HTTP engine (CIO, Darwin, etc.)
     * - You need SSL bypass to work with your custom configuration
     * - You want the SDK to handle JSON serialization and other plugins
     *
     * **Example:**
     * ```kotlin
     * val customEngine = OkHttp.create {
     *     config {
     *         connectTimeout(30, TimeUnit.SECONDS)
     *         proxy(myProxy)
     *         dns(myCustomDNS)
     *     }
     * }
     * NetworkHelper.initialize(httpClientEngine = customEngine)
     * ```
     *
     * **Benefit:** The engine is stored and reused for both secure and insecure clients,
     * enabling SSL bypass ([createInsecureClient]) to work with your custom configuration.
     *
     * ## Testing
     *
     * Tests typically use `httpClientEngine` with Ktor's MockEngine:
     * ```kotlin
     * val mockEngine = MockEngine { request ->
     *     respond(content = "...", status = HttpStatusCode.OK)
     * }
     * NetworkHelper.initialize(httpClientEngine = mockEngine)
     * ```
     *
     * @param customClient A pre-configured HttpClient to use instead of the default.
     *                     Mutually exclusive with [httpClientEngine].
     * @param httpClientEngine A custom HttpClientEngine to use for building the client.
     *                         The SDK will configure Ktor plugins on top of this engine.
     *                         Mutually exclusive with [customClient].
     *
     * @see createInsecureClient
     * @see allowInsecureSSL
     */
    @Synchronized
    fun initialize(customClient: HttpClient? = null, httpClientEngine: HttpClientEngine? = null) {
        client = customClient ?: buildClient(httpClientEngine)
        customEngine = httpClientEngine // Store for reuse in createInsecureClient()
    }

    @Synchronized
    private fun invalidateClient() {
        client?.close()
        client = null
        defaultClient?.close()
        defaultClient = null
        customEngine = null
    }

    private fun buildClient(httpClientEngine: HttpClientEngine?): HttpClient {

        if (logLevel == LogLevel.ALL || logLevel == LogLevel.BODY) {
            log.w { "LogLevel.$logLevel logs full HTTP message content and should not be used in production" }
        }

        return httpClientEngine?.let { engine ->
            HttpClient(engine) {
                configureClient()
            }
        } ?: HttpClient(OkHttp) {
            engine {
                config {
                    followRedirects(this@NetworkHelper.followRedirects)
                    followSslRedirects(this@NetworkHelper.followSslRedirects)
                    customInterceptor?.let { addInterceptor(it) }
                    customLoggingInterceptor?.let { addInterceptor(it) }
                }
                preconfigured = createOkHttpClient()
            }
            configureClient()
        }
    }

    private fun HttpClientConfig<*>.configureClient() {
        install(Logging) {
            val configuredLogger = this@NetworkHelper.logger
            logger = object : Logger {
                override fun log(message: String) {
                    if (VerifyLogging.level != VerifyLogLevel.NONE) {
                        configuredLogger.log(message)
                    }
                }
            }
            level = this@NetworkHelper.logLevel
            // Credentials must never reach the log, whatever the configured level is.
            // This changes the log text only, never the request that is sent.
            sanitizeHeader { header -> SENSITIVE_HEADERS.any { it.equals(header, ignoreCase = true) } }
        }
        install(ContentNegotiation) {
            json(Json {
                explicitNulls = false
                encodeDefaults = true
                ignoreUnknownKeys = true
                isLenient = true
            })
        }
        install(HttpTimeout) {
            connectTimeoutMillis = this@NetworkHelper.connectTimeoutMillis
            requestTimeoutMillis = this@NetworkHelper.requestTimeoutMillis
        }
    }

    internal fun createOkHttpClient(): OkHttpClient {
        return OkHttpClient.Builder().apply {
            readTimeout(readTimeOutMillis, TimeUnit.MILLISECONDS)
            certificatePinner?.let { certificatePinner(it) }
            certificateTransparencyInterceptor?.let { addNetworkInterceptor(it) }
            createUserAgentInterceptor()?.let { addInterceptor(it) }
            sslContext?.let { sslContext ->
                trustManager?.let {
                    sslSocketFactory(sslContext.socketFactory, it)
                }
            }
            hostnameVerifier?.let { hostnameVerifier(it) }
            customDnsResolver?.let { dns(it) }
        }.build()
    }

    /**
     * Creates an OkHttp interceptor that adds a custom User-Agent header to all requests.
     *
     * This internal helper method is used by both [createOkHttpClient] and [createInsecureClient]
     * to ensure consistent User-Agent header injection across all HTTP clients created by the SDK.
     *
     * @return An [Interceptor] that adds the User-Agent header, or null if [customUserAgent] is not set
     */
    private fun createUserAgentInterceptor(): Interceptor? {
        return customUserAgent?.let { userAgent ->
            Interceptor { chain ->
                val request = chain.request().newBuilder()
                    .header("User-Agent", userAgent)
                    .build()
                chain.proceed(request)
            }
        }
    }

    /**
     * Creates an HttpClient with SSL certificate validation disabled.
     *
     * ## Two-Level Security Check
     *
     * This method enforces the two-level security model:
     * 1. Checks [allowInsecureSSL] flag (app-level permission)
     * 2. Should only be called for authenticators with `ignoreSSLCertificate=true` (authenticator-level need)
     *
     * ## Testing Support
     *
     * If a custom engine was provided via [initialize], it will be reused here. This allows
     * tests to inject mock engines that will be used for both secure and insecure clients.
     *
     * ## Security Warning
     *
     * **WARNING**: This creates an HTTP client that accepts ALL SSL certificates, including:
     * - Self-signed certificates
     * - Expired certificates
     * - Certificates with mismatched hostnames
     * - Certificates from untrusted Certificate Authorities
     *
     * This exposes your application to man-in-the-middle attacks. Only use this when:
     * - Connecting to trusted OnPremise IBM Verify Access servers
     * - Those servers use self-signed certificates
     * - You control or trust the network environment
     *
     * ## Usage
     *
     * This method is called internally by the SDK when an authenticator with `ignoreSSLCertificate=true`
     * is used. Application developers typically don't need to call this method directly.
     *
     * ### Automatic Usage (Recommended)
     *
     * OnPremise registration providers automatically use the correct client:
     * ```kotlin
     * val provider = OnPremiseRegistrationProvider(qrData)
     * provider.initiate(accountName, pushToken)
     *
     * // Automatically uses insecure client if ignoreSSLCertificate=true
     * provider.enrollBiometric()
     * provider.finalize()
     * ```
     *
     * ### Manual Usage (Advanced)
     *
     * For advanced scenarios, you can create and pass an insecure client explicitly:
     * ```kotlin
     * val insecureClient = NetworkHelper.createInsecureClient()
     * provider.enrollBiometric(httpClient = insecureClient)
     * ```
     *
     * ### Internal Implementation
     *
     * ```kotlin
     * // In OnPremiseRegistrationProvider.initiate()
     * registrationHttpClient = if (initializationInfo.ignoreSSLCertificate) {
     *     NetworkHelper.createInsecureClient()  // Only if allowInsecureSSL=true
     * } else {
     *     httpClient  // Use secure client
     * }
     *
     * // In enrollment methods
     * val client = httpClient ?: registrationHttpClient  // Falls back to configured client
     * ```
     *
     * @return HttpClient configured to accept all SSL certificates
     * @throws IllegalStateException if [allowInsecureSSL] is false
     *
     * @see allowInsecureSSL
     * @see insecureTrustManager
     */
    fun createInsecureClient(): HttpClient {
        if (!allowInsecureSSL) {
            throw IllegalStateException(
                "SSL bypass is disabled. To enable SSL bypass for self-signed certificates, " +
                        "set NetworkHelper.allowInsecureSSL = true in your application initialization. " +
                        "WARNING: This should only be used with trusted OnPremise servers. " +
                        "See NetworkHelper.allowInsecureSSL documentation for details."
            )
        }

        // If a custom engine was provided (e.g., MockEngine for testing), use it
        // This allows tests to inject mock engines that work for both secure and insecure clients
        return customEngine?.let { engine ->
            HttpClient(engine) {
                configureClient()
                // Note: Insecure SSL settings are NOT applied to custom engines
                // as they are assumed to be mocks or already configured appropriately
            }
        } ?: run {
            // Production path: Create real insecure OkHttp client
            val trustManager = insecureTrustManager()
            val sslContext = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(trustManager), java.security.SecureRandom())
            }

            val insecureOkHttpClient = OkHttpClient.Builder().apply {
                readTimeout(readTimeOutMillis, TimeUnit.MILLISECONDS)
                sslSocketFactory(sslContext.socketFactory, trustManager)
                hostnameVerifier { _, _ -> true } // Accept all hostnames
                followRedirects(followRedirects)
                followSslRedirects(followSslRedirects)
                customInterceptor?.let { addInterceptor(it) }
                customLoggingInterceptor?.let { addInterceptor(it) }
                createUserAgentInterceptor()?.let { addInterceptor(it) }
            }.build()

            HttpClient(OkHttp) {
                engine {
                    preconfigured = insecureOkHttpClient
                }
                configureClient()
            }
        }
    }

    fun insecureTrustManager(): X509TrustManager {
        return object : X509TrustManager {
            override fun checkClientTrusted(
                chain: Array<out java.security.cert.X509Certificate>?,
                authType: String?
            ) {
            }

            override fun checkServerTrusted(
                chain: Array<out java.security.cert.X509Certificate>?,
                authType: String?
            ) {
            }

            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
        }
    }

    /**
     * Closes the current HttpClient and releases its resources.
     *
     * This method is necessary because NetworkHelper is a singleton that lives for the
     * entire app lifecycle. Without explicit cleanup, the HttpClient would never be closed
     * even though it implements Closeable.
     *
     * **When to call:**
     * - During app shutdown or cleanup
     * - When experiencing memory pressure
     * - After changing configuration properties (automatically called by property setters)
     * - When you want to force recreation of the client
     *
     * **Note:** The client will be automatically recreated on next access via [getInstance].
     *
     * **Example:**
     * ```kotlin
     * // Clean up resources during app shutdown
     * override fun onDestroy() {
     *     super.onDestroy()
     *     NetworkHelper.closeClient()
     * }
     * ```
     */
    @Synchronized
    fun closeClient() {
        client?.close()
        client = null
        defaultClient?.close()
        defaultClient = null
    }
}


inline fun <R> safeRunCatching(block: () -> R): Result<R> {
    return try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Result.failure(e)
    }
}

suspend inline fun <R> safeRunCatchingSuspend(block: suspend () -> R): Result<R> {
    return try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Result.failure(e)
    }
}
