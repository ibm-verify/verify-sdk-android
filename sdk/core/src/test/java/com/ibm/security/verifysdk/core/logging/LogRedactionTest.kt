/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class LogRedactionTest {

    @Test
    fun `redactedLength reports the length and never the value`() {
        val result = redactedLength("s3cr3t-value")

        assertEquals("<redacted, 12 chars>", result)
        assertFalse(result.contains("s3cr3t"))
    }

    @Test
    fun `redactedLength handles null and empty input`() {
        assertEquals("<null>", redactedLength(null))
        assertEquals("<redacted, 0 chars>", redactedLength(""))
    }

    @Test
    fun `redactedHost keeps scheme and host only`() {
        val result = redactedHost("https://user:pw@tenant.example.com:8443/v1.0/authenticators?token=abc#frag")

        assertEquals("https://tenant.example.com", result)
    }

    @Test
    fun `redactedHost never echoes unparseable input`() {
        assertEquals("<invalid url>", redactedHost("https://bad host/?token=abc"))
        assertEquals("<empty>", redactedHost(null))
        assertEquals("<empty>", redactedHost("  "))
        assertEquals("<no host>", redactedHost("mailto:someone@example.com"))
    }
}
