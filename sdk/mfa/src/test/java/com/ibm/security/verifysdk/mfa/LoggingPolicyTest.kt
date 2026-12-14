/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.mfa

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source-scan guard for the logging policy: credentials, response bodies and raw exception
 * messages must not be written to any log. See `docs/LOGGING_REVIEW.md`.
 *
 * This is a heuristic. It catches the patterns that were removed. It cannot prove that no
 * other statement logs sensitive data.
 */
class LoggingPolicyTest {

    // Unit tests run with the module directory as the working directory.
    private val mainSources = File("src/main/java")

    private val logCall = Regex("""(\blog\.(trace|debug|info|warn|error)\(|\blog\.[vdiwe]\s*[({]|\blog(Debug|Info|Warn|Error)\(|\bLog\.[diwe]\()""")

    private val forbiddenInLogCall = listOf(
        Regex("""accessToken\b"""),
        Regex("""refreshToken\b"""),
        Regex("""bodyAsText"""),
        Regex("""errorBody"""),
        Regex("""responseBodyData"""),
        Regex("""\.message\b"""),
        Regex("""localizedMessage""")
    )

    /**
     * Derived facts about a token are allowed because they do not reveal the value:
     * its presence (`isNotEmpty()`) and its length (`length`).
     */
    private val allowedDerivedFact = Regex("""(accessToken|refreshToken)\.(isNotEmpty\(\)|length\b)|\b(accessToken|refreshToken) (present|length):""")

    @Test
    fun mainSourcesExist() {
        assertTrue("expected ${mainSources.absolutePath} to exist", mainSources.isDirectory)
    }

    @Test
    fun logStatementsDoNotContainSensitiveData() {
        val violations = mutableListOf<String>()
        mainSources.walkTopDown().filter { it.extension == "kt" }.forEach { file ->
            file.readLines().forEachIndexed { index, line ->
                val trimmed = line.trim()
                if (trimmed.startsWith("//") || trimmed.startsWith("*")) return@forEachIndexed
                if (!logCall.containsMatchIn(line)) return@forEachIndexed
                val sanitized = allowedDerivedFact.replace(line, "")
                forbiddenInLogCall.firstOrNull { it.containsMatchIn(sanitized) }?.let {
                    violations.add("${file.path}:${index + 1}: ${trimmed}")
                }
            }
        }
        assertTrue(
            "Log statements must not include tokens, bodies or exception messages:\n" +
                violations.joinToString("\n"),
            violations.isEmpty()
        )
    }

    @Test
    fun noPrintlnInProductionCode() {
        val violations = mainSources.walkTopDown().filter { it.extension == "kt" }.flatMap { file ->
            file.readLines().mapIndexedNotNull { index, line ->
                val trimmed = line.trim()
                if (trimmed.startsWith("//") || trimmed.startsWith("*")) null
                else if (Regex("""(^|\s)println\(""").containsMatchIn(line)) "${file.path}:${index + 1}" else null
            }
        }.toList()
        assertTrue("println is not allowed:\n" + violations.joinToString("\n"), violations.isEmpty())
    }
}
