/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import android.util.Log
import org.slf4j.ILoggerFactory
import org.slf4j.LoggerFactory
import org.slf4j.helpers.NOPLoggerFactory
import org.slf4j.helpers.SubstituteLoggerFactory

/**
 * Severity of an SDK log event, ordered from most to least verbose.
 *
 * [NONE] is only meaningful as a threshold for [VerifyLogging.level]. It is never the level of an event.
 *
 * @since 3.2.15
 */
enum class VerifyLogLevel {
    VERBOSE, DEBUG, INFO, WARN, ERROR, NONE
}

/**
 * Receives SDK log events that passed the level filter. Install it with [VerifyLogging.sink] to route
 * SDK logs to the host application's own logger.
 *
 * Implementations must be fast and thread-safe. An exception thrown by a sink is swallowed so that
 * logging can never change the result of an SDK operation.
 *
 * @since 3.2.15
 */
fun interface VerifyLogSink {
    fun log(level: VerifyLogLevel, tag: String, message: String, throwable: Throwable?)
}

/**
 * Single control surface for the logging of the IBM Verify SDK.
 *
 * ## Level
 *
 * - `null` (default): the SDK does not filter. The backend decides, exactly as before this API existed.
 *   With an SLF4J provider bound, the provider configuration applies per class. Without one, the
 *   Android system property `log.tag.<TAG>` applies.
 * - A level: events below it are dropped before their message is built. With an SLF4J provider
 *   bound, the provider can restrict further but cannot widen the level.
 * - [VerifyLogLevel.NONE]: nothing is logged.
 *
 * With a custom [sink] and a `null` level, every event is delivered. Set a level to filter.
 *
 * ## Sink
 *
 * - `null` (default): events go to SLF4J if a real provider is bound, otherwise to `android.util.Log`.
 * - A [VerifyLogSink]: replaces the automatic backend entirely.
 *
 * Both properties can be changed at any time, from any thread. They take effect for the next event.
 *
 * ## What the SDK logs
 *
 * The SDK never passes tokens, OTP secrets, DPoP proofs, request or response bodies, or the values
 * of `Authorization`, `DPoP` or cookie headers to a log call. See `docs/LOGGING_REVIEW.md`.
 *
 * @since 3.2.15
 */
object VerifyLogging {

    /**
     * Minimum level to log for all SDK component loggers. `null` defers to the backend.
     *
     * ### Relationship with HTTP Traffic Logging:
     * - Setting [level] to [VerifyLogLevel.NONE] acts as a master kill switch, muting all SDK component
     *   logs as well as Ktor HTTP network traffic logs captured by
     *   [com.ibm.security.verifysdk.core.helper.NetworkHelper], regardless of [com.ibm.security.verifysdk.core.helper.NetworkHelper.logLevel].
     * - When [level] is active (e.g. `WARN`, `INFO`, `DEBUG`, or `null`), HTTP wire traffic capture detail
     *   is independently controlled by [com.ibm.security.verifysdk.core.helper.NetworkHelper.logLevel].
     */
    @Volatile
    var level: VerifyLogLevel? = null

    /** Destination for log events. `null` selects SLF4J or `android.util.Log` automatically. */
    @Volatile
    var sink: VerifyLogSink? = null

    /** Looks up the SLF4J factory. Replaced in unit tests. */
    @Volatile
    internal var loggerFactory: () -> ILoggerFactory = { LoggerFactory.getILoggerFactory() }

    /** Writes to `android.util.Log`. Replaced in unit tests. */
    @Volatile
    internal var logcat: LogcatBackend = AndroidLogcatBackend

    /** Restores the defaults. For tests. */
    internal fun reset() {
        level = null
        sink = null
        loggerFactory = { LoggerFactory.getILoggerFactory() }
        logcat = AndroidLogcatBackend
    }

    /**
     * True when a real SLF4J provider is bound. A substitute factory means SLF4J is still
     * initialising, which is treated as "not yet decided" and re-checked on the next call.
     */
    internal fun slf4jProviderPresent(): Boolean {
        val factory = try {
            loggerFactory()
        } catch (_: Exception) {
            return false
        }
        return factory !is NOPLoggerFactory && factory !is SubstituteLoggerFactory
    }

    @PublishedApi
    internal fun isEnabled(logger: VerifyLogger, level: VerifyLogLevel): Boolean {
        val configured = this.level
        if (configured == VerifyLogLevel.NONE) return false
        if (configured != null && level.ordinal < configured.ordinal) return false
        if (sink != null) return true

        if (slf4jProviderPresent()) {
            return try {
                val slf4j = loggerFactory().getLogger(logger.name)
                when (level) {
                    VerifyLogLevel.VERBOSE -> slf4j.isTraceEnabled
                    VerifyLogLevel.DEBUG -> slf4j.isDebugEnabled
                    VerifyLogLevel.INFO -> slf4j.isInfoEnabled
                    VerifyLogLevel.WARN -> slf4j.isWarnEnabled
                    else -> slf4j.isErrorEnabled
                }
            } catch (_: Exception) {
                false
            }
        }
        // No provider. An explicit SDK level is the decision. Without one, `log.tag.<TAG>` decides,
        // which is what the existing logDebug/logInfo helpers do.
        return configured != null || logcat.isLoggable(logger.tag, level)
    }

    @PublishedApi
    internal fun dispatch(logger: VerifyLogger, level: VerifyLogLevel, throwable: Throwable?, message: String) {
        val custom = sink
        try {
            if (custom != null) {
                custom.log(level, logger.tag, message, throwable)
            } else if (slf4jProviderPresent()) {
                val slf4j = loggerFactory().getLogger(logger.name)
                when (level) {
                    VerifyLogLevel.VERBOSE -> slf4j.trace(message, throwable)
                    VerifyLogLevel.DEBUG -> slf4j.debug(message, throwable)
                    VerifyLogLevel.INFO -> slf4j.info(message, throwable)
                    VerifyLogLevel.WARN -> slf4j.warn(message, throwable)
                    else -> slf4j.error(message, throwable)
                }
            } else {
                logcat.write(level, logger.tag, message, throwable)
            }
        } catch (_: Exception) {
            // A faulty sink or backend must never change the outcome of an SDK operation.
        }
    }
}

/** Minimal view of `android.util.Log`, so that it can be replaced in JVM unit tests. */
internal interface LogcatBackend {
    fun isLoggable(tag: String, level: VerifyLogLevel): Boolean
    fun write(level: VerifyLogLevel, tag: String, message: String, throwable: Throwable?)
}

/**
 * Backed by `android.util.Log`. In JVM unit tests without Android stubs the framework throws
 * `RuntimeException("not mocked")`. That is treated as "disabled", so SDK code that logs stays
 * usable in plain unit tests.
 */
internal object AndroidLogcatBackend : LogcatBackend {

    override fun isLoggable(tag: String, level: VerifyLogLevel): Boolean = try {
        Log.isLoggable(tag.take(MAX_TAG_LENGTH), priority(level))
    } catch (_: RuntimeException) {
        false
    }

    override fun write(level: VerifyLogLevel, tag: String, message: String, throwable: Throwable?) {
        try {
            val safeTag = tag.take(MAX_TAG_LENGTH)
            if (throwable == null) {
                Log.println(priority(level), safeTag, message)
            } else {
                when (level) {
                    VerifyLogLevel.VERBOSE -> Log.v(safeTag, message, throwable)
                    VerifyLogLevel.DEBUG -> Log.d(safeTag, message, throwable)
                    VerifyLogLevel.INFO -> Log.i(safeTag, message, throwable)
                    VerifyLogLevel.WARN -> Log.w(safeTag, message, throwable)
                    else -> Log.e(safeTag, message, throwable)
                }
            }
        } catch (_: RuntimeException) {
            // Not running on Android (JVM unit test).
        }
    }

    private fun priority(level: VerifyLogLevel): Int = when (level) {
        VerifyLogLevel.VERBOSE -> Log.VERBOSE
        VerifyLogLevel.DEBUG -> Log.DEBUG
        VerifyLogLevel.INFO -> Log.INFO
        VerifyLogLevel.WARN -> Log.WARN
        else -> Log.ERROR
    }

    // Log.isLoggable throws IllegalArgumentException for tags longer than 23 characters on API < 26.
    private const val MAX_TAG_LENGTH = 23
}
