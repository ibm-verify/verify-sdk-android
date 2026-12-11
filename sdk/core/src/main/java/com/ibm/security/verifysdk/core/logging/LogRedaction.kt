/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.core.logging

import androidx.annotation.RestrictTo
import java.net.URI

/**
 * Describes a secret by its length only, for the rare case where that is useful in a log.
 * The value itself is never part of the result.
 */
@RestrictTo(RestrictTo.Scope.LIBRARY_GROUP)
fun redactedLength(secret: CharSequence?): String =
    if (secret == null) "<null>" else "<redacted, ${secret.length} chars>"

/**
 * Reduces [url] to scheme and host. Path, query, fragment, user info and port are dropped because
 * they can carry identifiers or credentials.
 */
@RestrictTo(RestrictTo.Scope.LIBRARY_GROUP)
fun redactedHost(url: String?): String {
    if (url.isNullOrBlank()) return "<empty>"
    return try {
        val uri = URI(url.trim())
        val host = uri.host ?: return "<no host>"
        if (uri.scheme != null) "${uri.scheme}://$host" else host
    } catch (_: Exception) {
        "<invalid url>"
    }
}
