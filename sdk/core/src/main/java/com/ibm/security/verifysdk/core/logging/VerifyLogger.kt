/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import androidx.annotation.RestrictTo
import kotlin.coroutines.cancellation.CancellationException

/**
 * Logger used by SDK code. Messages are built lazily, only if the event is enabled.
 *
 * Public only so that the other SDK modules can use it. It is not part of the supported API and may
 * change without notice. Integrators control logging through [VerifyLogging].
 *
 * @property name SLF4J logger name. Use the fully qualified class name so that an integrator's
 * per-class provider configuration keeps working.
 * @property tag Android log tag.
 */
@RestrictTo(RestrictTo.Scope.LIBRARY_GROUP)
class VerifyLogger(val name: String, val tag: String) {

    inline fun v(message: () -> String) = log(VerifyLogLevel.VERBOSE, null, message)

    inline fun d(message: () -> String) = log(VerifyLogLevel.DEBUG, null, message)

    inline fun i(message: () -> String) = log(VerifyLogLevel.INFO, null, message)

    inline fun w(throwable: Throwable? = null, message: () -> String) =
        log(VerifyLogLevel.WARN, throwable, message)

    inline fun e(throwable: Throwable? = null, message: () -> String) =
        log(VerifyLogLevel.ERROR, throwable, message)

    inline fun log(level: VerifyLogLevel, throwable: Throwable?, message: () -> String) {
        if (VerifyLogging.isEnabled(this, level)) {
            val text = try {
                message()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A log message must never change the outcome of an SDK operation.
                "<log message failed: ${e.javaClass.simpleName}>"
            }
            VerifyLogging.dispatch(this, level, throwable, text)
        }
    }
}

/** Creates a logger named after [cls] (fully qualified) with the given Android [tag]. */
@RestrictTo(RestrictTo.Scope.LIBRARY_GROUP)
fun logger(cls: Class<*>, tag: String = cls.simpleName): VerifyLogger =
    VerifyLogger(cls.name, tag)
