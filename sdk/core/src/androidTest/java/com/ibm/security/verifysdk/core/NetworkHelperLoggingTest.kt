/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core

import com.ibm.security.verifysdk.core.helper.NetworkHelper
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.logging.LogLevel
import io.ktor.client.plugins.logging.Logger
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Verifies that credentials in HTTP headers never reach the Ktor log output,
 * and that redaction does not alter the request that is actually sent.
 */
internal class NetworkHelperLoggingTest {

    private val captured = mutableListOf<String>()
    private val originalLogger = NetworkHelper.logger
    private val originalLogLevel = NetworkHelper.logLevel

    @Before
    fun setUp() {
        captured.clear()
        NetworkHelper.logger = object : Logger {
            override fun log(message: String) {
                captured.add(message)
            }
        }
        NetworkHelper.logLevel = LogLevel.ALL
    }

    @After
    fun tearDown() {
        NetworkHelper.logger = originalLogger
        NetworkHelper.logLevel = originalLogLevel
        NetworkHelper.initialize()
    }

    @Test
    fun sensitiveRequestHeaders_areNotLogged_butStillSent() = runBlocking {
        var sentAuthorization: String? = null
        var sentDpop: String? = null
        val engine = MockEngine { request ->
            sentAuthorization = request.headers[HttpHeaders.Authorization]
            sentDpop = request.headers["DPoP"]
            respond("{}", HttpStatusCode.OK)
        }
        NetworkHelper.initialize(httpClientEngine = engine)

        NetworkHelper.getInstance.get("https://example.com/resource") {
            header(HttpHeaders.Authorization, "Bearer $ACCESS_TOKEN")
            header("DPoP", DPOP_PROOF)
            header(HttpHeaders.Cookie, "session=$COOKIE_VALUE")
            header("X-Not-Sensitive", "visible-value")
        }

        val log = captured.joinToString("\n")
        assertFalse("access token must not be logged", log.contains(ACCESS_TOKEN))
        assertFalse("DPoP proof must not be logged", log.contains(DPOP_PROOF))
        assertFalse("cookie value must not be logged", log.contains(COOKIE_VALUE))
        assertTrue("header names must still be logged", log.contains("Authorization"))
        assertTrue("other headers must stay visible", log.contains("visible-value"))

        assertEquals("Bearer $ACCESS_TOKEN", sentAuthorization)
        assertEquals(DPOP_PROOF, sentDpop)
    }

    @Test
    fun sensitiveResponseHeaders_areNotLogged() = runBlocking {
        val engine = MockEngine {
            respond(
                content = "{}",
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.SetCookie, "session=$COOKIE_VALUE")
            )
        }
        NetworkHelper.initialize(httpClientEngine = engine)

        NetworkHelper.getInstance.get("https://example.com/resource")

        assertFalse(captured.joinToString("\n").contains(COOKIE_VALUE))
    }

    @Test
    fun headerMatching_isCaseInsensitive() = runBlocking {
        val engine = MockEngine { respond("{}", HttpStatusCode.OK) }
        NetworkHelper.initialize(httpClientEngine = engine)

        NetworkHelper.getInstance.get("https://example.com/resource") {
            header("authorization", "Bearer $ACCESS_TOKEN")
            header("dpop", DPOP_PROOF)
        }

        val log = captured.joinToString("\n")
        assertFalse(log.contains(ACCESS_TOKEN))
        assertFalse(log.contains(DPOP_PROOF))
    }

    private companion object {
        // Placeholders only. These are not real credentials.
        const val ACCESS_TOKEN = "TEST-ACCESS-TOKEN-0001"
        const val DPOP_PROOF = "TEST-DPOP-PROOF-0002"
        const val COOKIE_VALUE = "TEST-COOKIE-0003"
    }
}
