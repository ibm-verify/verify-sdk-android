/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.slf4j.ILoggerFactory
import org.slf4j.Logger
import org.slf4j.Marker
import org.slf4j.event.Level
import org.slf4j.helpers.AbstractLogger
import org.slf4j.helpers.NOPLoggerFactory
import org.slf4j.helpers.SubstituteLoggerFactory

class VerifyLoggingTest {

    private data class Event(val level: VerifyLogLevel, val tag: String, val message: String, val throwable: Throwable?)

    private class FakeLogcat(var loggable: Boolean = true) : LogcatBackend {
        val loggableQueries = mutableListOf<Pair<String, VerifyLogLevel>>()
        val written = mutableListOf<Event>()

        override fun isLoggable(tag: String, level: VerifyLogLevel): Boolean {
            loggableQueries.add(tag to level)
            return loggable
        }

        override fun write(level: VerifyLogLevel, tag: String, message: String, throwable: Throwable?) {
            written.add(Event(level, tag, message, throwable))
        }
    }

    /** A real (non-NOP, non-substitute) SLF4J backend that records calls. */
    private class FakeSlf4jFactory(var enabledFrom: Level = Level.TRACE) : ILoggerFactory {
        val names = mutableListOf<String>()
        val written = mutableListOf<Pair<Level, String>>()

        override fun getLogger(name: String): Logger {
            names.add(name)
            val factory = this
            return object : AbstractLogger() {
                override fun isTraceEnabled() = factory.enabledFrom.toInt() <= Level.TRACE.toInt()
                override fun isTraceEnabled(marker: Marker?) = isTraceEnabled
                override fun isDebugEnabled() = factory.enabledFrom.toInt() <= Level.DEBUG.toInt()
                override fun isDebugEnabled(marker: Marker?) = isDebugEnabled
                override fun isInfoEnabled() = factory.enabledFrom.toInt() <= Level.INFO.toInt()
                override fun isInfoEnabled(marker: Marker?) = isInfoEnabled
                override fun isWarnEnabled() = factory.enabledFrom.toInt() <= Level.WARN.toInt()
                override fun isWarnEnabled(marker: Marker?) = isWarnEnabled
                override fun isErrorEnabled() = factory.enabledFrom.toInt() <= Level.ERROR.toInt()
                override fun isErrorEnabled(marker: Marker?) = isErrorEnabled
                override fun getFullyQualifiedCallerName(): String? = null
                override fun handleNormalizedLoggingCall(
                    level: Level, marker: Marker?, messagePattern: String?, arguments: Array<out Any?>?, throwable: Throwable?
                ) {
                    factory.written.add(level to (messagePattern ?: ""))
                }
            }
        }
    }

    private val logcat = FakeLogcat()
    private val testLogger = VerifyLogger("com.example.Thing", "Thing")

    @Before
    fun setUp() {
        VerifyLogging.reset()
        VerifyLogging.logcat = logcat
        VerifyLogging.loggerFactory = { NOPLoggerFactory() }
    }

    @After
    fun tearDown() {
        VerifyLogging.reset()
    }

    // --- level ---

    @Test
    fun `an explicit level drops lower events without evaluating the message`() {
        VerifyLogging.level = VerifyLogLevel.WARN
        var evaluated = false

        testLogger.d { evaluated = true; "hidden" }

        assertFalse("the message lambda must not run when the event is disabled", evaluated)
        assertTrue(logcat.written.isEmpty())
    }

    @Test
    fun `an explicit level lets events at or above it through to the sink`() {
        VerifyLogging.level = VerifyLogLevel.WARN
        val events = mutableListOf<Event>()
        VerifyLogging.sink = VerifyLogSink { level, tag, message, t -> events.add(Event(level, tag, message, t)) }

        testLogger.i { "info" }
        testLogger.w { "warn" }
        testLogger.e { "error" }

        assertEquals(listOf("warn", "error"), events.map { it.message })
    }

    @Test
    fun `NONE mutes every level and never evaluates the message`() {
        VerifyLogging.level = VerifyLogLevel.NONE
        val events = mutableListOf<Event>()
        VerifyLogging.sink = VerifyLogSink { level, tag, message, t -> events.add(Event(level, tag, message, t)) }
        var evaluated = false

        testLogger.v { evaluated = true; "x" }
        testLogger.e { evaluated = true; "x" }

        assertFalse(evaluated)
        assertTrue(events.isEmpty())
    }

    @Test
    fun `a level can be changed at run time`() {
        val events = mutableListOf<String>()
        VerifyLogging.sink = VerifyLogSink { _, _, message, _ -> events.add(message) }

        VerifyLogging.level = VerifyLogLevel.NONE
        testLogger.e { "muted" }
        VerifyLogging.level = VerifyLogLevel.ERROR
        testLogger.e { "audible" }

        assertEquals(listOf("audible"), events)
    }

    // --- sink ---

    @Test
    fun `with no level a custom sink receives every event including the tag and throwable`() {
        val events = mutableListOf<Event>()
        VerifyLogging.sink = VerifyLogSink { level, tag, message, t -> events.add(Event(level, tag, message, t)) }
        val failure = IllegalStateException("boom")

        testLogger.v { "a" }
        testLogger.e(failure) { "b" }

        assertEquals(VerifyLogLevel.VERBOSE, events[0].level)
        assertEquals("Thing", events[0].tag)
        assertEquals(VerifyLogLevel.ERROR, events[1].level)
        assertSame(failure, events[1].throwable)
        assertTrue("a custom sink replaces the automatic backend", logcat.written.isEmpty())
    }

    @Test
    fun `a sink that throws does not propagate`() {
        VerifyLogging.sink = VerifyLogSink { _, _, _, _ -> throw IllegalStateException("sink failure") }

        testLogger.e { "still fine" }
    }

    @Test
    fun `a message lambda that throws does not propagate and is not delivered as the original`() {
        val events = mutableListOf<String>()
        VerifyLogging.sink = VerifyLogSink { _, _, message, _ -> events.add(message) }

        testLogger.d { throw IllegalArgumentException("secret detail") }

        assertEquals(1, events.size)
        assertFalse("the exception text must not be logged", events[0].contains("secret detail"))
        assertTrue(events[0].contains("IllegalArgumentException"))
    }

    // --- automatic backend ---

    @Test
    fun `without an SLF4J provider and without a level logcat isLoggable decides`() {
        logcat.loggable = false
        testLogger.d { "hidden" }
        assertTrue(logcat.written.isEmpty())
        assertEquals(listOf("Thing" to VerifyLogLevel.DEBUG), logcat.loggableQueries)

        logcat.loggable = true
        testLogger.d { "shown" }
        assertEquals(listOf("shown"), logcat.written.map { it.message })
        assertEquals("Thing", logcat.written.single().tag)
    }

    @Test
    fun `without an SLF4J provider an explicit level is the decision`() {
        logcat.loggable = false
        VerifyLogging.level = VerifyLogLevel.DEBUG

        testLogger.d { "shown despite isLoggable" }

        assertEquals(listOf("shown despite isLoggable"), logcat.written.map { it.message })
    }

    @Test
    fun `with a real SLF4J provider events go to the provider under the class name`() {
        val slf4j = FakeSlf4jFactory()
        VerifyLogging.loggerFactory = { slf4j }

        testLogger.d { "to slf4j" }

        assertEquals(listOf(Level.DEBUG to "to slf4j"), slf4j.written)
        assertTrue(slf4j.names.all { it == "com.example.Thing" })
        assertTrue("logcat must not be used when a provider is present", logcat.written.isEmpty())
    }

    @Test
    fun `with a real SLF4J provider the provider configuration still restricts`() {
        val slf4j = FakeSlf4jFactory(enabledFrom = Level.WARN)
        VerifyLogging.loggerFactory = { slf4j }
        var evaluated = false

        testLogger.d { evaluated = true; "hidden by provider" }

        assertFalse(evaluated)
        assertTrue(slf4j.written.isEmpty())
    }

    @Test
    fun `with a real SLF4J provider an SDK level cannot widen what the provider allows`() {
        val slf4j = FakeSlf4jFactory(enabledFrom = Level.WARN)
        VerifyLogging.loggerFactory = { slf4j }
        VerifyLogging.level = VerifyLogLevel.VERBOSE

        testLogger.d { "x" }

        assertTrue(slf4j.written.isEmpty())
    }

    @Test
    fun `a substitute factory is treated as undecided and falls back to logcat`() {
        VerifyLogging.loggerFactory = { SubstituteLoggerFactory() }

        assertFalse(VerifyLogging.slf4jProviderPresent())
        testLogger.i { "via logcat" }
        assertEquals(listOf("via logcat"), logcat.written.map { it.message })
    }

    @Test
    fun `a failing factory lookup falls back to logcat`() {
        VerifyLogging.loggerFactory = { throw IllegalStateException("no slf4j") }

        assertFalse(VerifyLogging.slf4jProviderPresent())
        testLogger.i { "via logcat" }
        assertEquals(1, logcat.written.size)
    }

    @Test
    fun `provider detection is re-evaluated so a later binding is picked up`() {
        assertFalse(VerifyLogging.slf4jProviderPresent())
        VerifyLogging.loggerFactory = { FakeSlf4jFactory() }
        assertTrue(VerifyLogging.slf4jProviderPresent())
    }

    @Test
    fun `defaults are unset`() {
        VerifyLogging.reset()
        assertNull(VerifyLogging.level)
        assertNull(VerifyLogging.sink)
    }

    @Test
    fun `the factory creates a logger named after the class`() {
        val created = logger(String::class.java)
        assertEquals("java.lang.String", created.name)
        assertEquals("String", created.tag)
    }
}
