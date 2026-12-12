/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import com.ibm.security.verifysdk.core.helper.NetworkHelper
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.logging.LogLevel
import io.ktor.client.plugins.logging.Logger
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class NetworkHelperLoggingTest {

    private val loggedMessages = mutableListOf<String>()
    private val testLogger = object : Logger {
        override fun log(message: String) {
            loggedMessages.add(message)
        }
    }

    private var originalLogLevel: LogLevel = NetworkHelper.logLevel
    private var originalLogger: Logger = NetworkHelper.logger

    @Before
    fun setUp() {
        VerifyLogging.reset()
        originalLogLevel = NetworkHelper.logLevel
        originalLogger = NetworkHelper.logger
        loggedMessages.clear()
        NetworkHelper.logger = testLogger
    }

    @After
    fun tearDown() {
        NetworkHelper.logLevel = originalLogLevel
        NetworkHelper.logger = originalLogger
        VerifyLogging.reset()
        NetworkHelper.initialize() // reset client
    }

    @Test
    fun `the wrapped logger forwards when the level is not NONE and drops when it is`() = runBlocking {
        val mockEngine = MockEngine {
            respond(content = "OK", status = HttpStatusCode.OK)
        }
        NetworkHelper.logLevel = LogLevel.INFO
        NetworkHelper.initialize(httpClientEngine = mockEngine)

        // Default level (null / not NONE) - logs should be forwarded
        val client = NetworkHelper.getInstance
        client.get("https://example.com/test")
        assertTrue("Messages should be logged when level is not NONE", loggedMessages.isNotEmpty())

        // Set level to NONE - subsequent requests should NOT produce logs
        loggedMessages.clear()
        VerifyLogging.level = VerifyLogLevel.NONE
        client.get("https://example.com/test")
        assertTrue("Messages should be dropped when VerifyLogging.level is NONE", loggedMessages.isEmpty())

        // Set level back to DEBUG - logs should be forwarded again
        VerifyLogging.level = VerifyLogLevel.DEBUG
        client.get("https://example.com/test")
        assertTrue("Messages should be forwarded again when VerifyLogging.level is DEBUG", loggedMessages.isNotEmpty())
    }

    @Test
    fun `VerifyLogging level NONE overrides NetworkHelper logLevel ALL`() = runBlocking {
        val mockEngine = MockEngine {
            respond(content = "{\"status\":\"ok\"}", status = HttpStatusCode.OK)
        }
        // NetworkHelper configured for maximum wire logging
        NetworkHelper.logLevel = LogLevel.ALL
        NetworkHelper.initialize(httpClientEngine = mockEngine)

        // VerifyLogging master kill switch active
        VerifyLogging.level = VerifyLogLevel.NONE
        val client = NetworkHelper.getInstance

        client.get("https://example.com/test")
        assertTrue(
            "HTTP wire traffic must be completely suppressed when VerifyLogging.level is NONE, even if NetworkHelper.logLevel is ALL",
            loggedMessages.isEmpty()
        )
    }

    @Test
    fun `NetworkHelper logLevel NONE mutes HTTP wire traffic while VerifyLogger component logs pass`() = runBlocking {
        val mockEngine = MockEngine {
            respond(content = "OK", status = HttpStatusCode.OK)
        }
        val componentEvents = mutableListOf<String>()
        VerifyLogging.sink = VerifyLogSink { _, _, message, _ -> componentEvents.add(message) }
        VerifyLogging.level = VerifyLogLevel.DEBUG

        // Mute HTTP wire logs specifically
        NetworkHelper.logLevel = LogLevel.NONE
        NetworkHelper.initialize(httpClientEngine = mockEngine)

        val componentLogger = VerifyLogger("TestComponent", "TestComponent")
        componentLogger.d { "Component diagnostic message" }
        componentLogger.w { "Component warning message" }

        val client = NetworkHelper.getInstance
        client.get("https://example.com/test")

        // Assert HTTP traffic is muted on NetworkHelper's testLogger
        assertTrue("HTTP wire logs must be empty when NetworkHelper.logLevel is NONE", loggedMessages.isEmpty())
        // Assert component logs were delivered through VerifyLogging
        assertEquals(listOf("Component diagnostic message", "Component warning message"), componentEvents)
    }

    @Test
    fun `VerifyLogging level WARN drops component debug logs while NetworkHelper logLevel HEADERS captures HTTP traffic`() = runBlocking {
        val mockEngine = MockEngine {
            respond(content = "OK", status = HttpStatusCode.OK)
        }
        val componentEvents = mutableListOf<String>()
        VerifyLogging.sink = VerifyLogSink { _, _, message, _ -> componentEvents.add(message) }
        // VerifyLogging set to WARN only
        VerifyLogging.level = VerifyLogLevel.WARN

        // NetworkHelper set to HEADERS
        NetworkHelper.logLevel = LogLevel.HEADERS
        NetworkHelper.initialize(httpClientEngine = mockEngine)

        val componentLogger = VerifyLogger("TestComponent", "TestComponent")
        componentLogger.d { "Filtered debug message" }
        componentLogger.w { "Passed warning message" }

        val client = NetworkHelper.getInstance
        client.get("https://example.com/test")

        // Component debug message dropped, warning message passed
        assertEquals(listOf("Passed warning message"), componentEvents)
        // HTTP wire traffic captured by NetworkHelper logger
        assertTrue("HTTP headers should be logged by NetworkHelper", loggedMessages.isNotEmpty())
    }

    @Test
    fun `sensitive headers are sanitized in HTTP logs`() = runBlocking {
        val mockEngine = MockEngine {
            respond(
                content = "OK",
                status = HttpStatusCode.OK,
                headers = io.ktor.http.headersOf("Set-Cookie", "secret-session-cookie-value")
            )
        }
        NetworkHelper.logLevel = LogLevel.HEADERS
        NetworkHelper.initialize(httpClientEngine = mockEngine)

        val client = NetworkHelper.getInstance
        client.get("https://example.com/auth") {
            header("Authorization", "Bearer super-secret-access-token")
            header("DPoP", "secret-dpop-jwt-proof")
            header("Cookie", "session_id=confidential-session-id")
            header("Proxy-Authorization", "Basic c2VjcmV0OnBhc3N3b3Jk")
        }

        assertTrue("Log entries should have been recorded", loggedMessages.isNotEmpty())
        val combinedLogs = loggedMessages.joinToString("\n")

        // Assert that raw secrets do not appear in the logs
        assertFalse("Bearer token must be sanitized", combinedLogs.contains("super-secret-access-token"))
        assertFalse("DPoP proof must be sanitized", combinedLogs.contains("secret-dpop-jwt-proof"))
        assertFalse("Cookie value must be sanitized", combinedLogs.contains("confidential-session-id"))
        assertFalse("Proxy authorization must be sanitized", combinedLogs.contains("c2VjcmV0OnBhc3N3b3Jk"))
        assertFalse("Set-Cookie value must be sanitized", combinedLogs.contains("secret-session-cookie-value"))

        // Assert headers were sanitized with placeholder (***)
        assertTrue("Authorization header should be sanitized with ***", combinedLogs.contains("Authorization: ***") || combinedLogs.contains("AUTHORIZATION: ***"))
    }

    @Test
    fun `initialize with mockEngine and customClient works properly`() {
        val mockEngine = MockEngine {
            respond(content = "OK", status = HttpStatusCode.OK)
        }
        NetworkHelper.initialize(httpClientEngine = mockEngine)
        val mockClient = NetworkHelper.getInstance
        assertTrue(mockClient.hashCode() != 0)

        val customClient = HttpClient()
        NetworkHelper.initialize(customClient = customClient)
        val resolvedClient = NetworkHelper.getInstance
        assertSame(customClient, resolvedClient)
        customClient.close()
    }
}
