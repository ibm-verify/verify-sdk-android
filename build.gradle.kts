// Top-level build file where you can add configuration options common to all sub-projects/modules.

// Mend: CVE-2026-110262 / CVE-2026-110270 affect OW2 ASM asm-commons before 9.11.
// AGP 9.3.2 pulls asm-commons 9.9 onto the Gradle buildscript classpath. Constrain the whole
// ASM family (they must move together) to a fixed version. Build tooling only; ASM is not
// packaged in any release artifact.
buildscript {
    dependencies {
        constraints {
            listOf("asm", "asm-commons", "asm-tree", "asm-analysis", "asm-util").forEach {
                classpath("org.ow2.asm:$it:9.11.1") {
                    because("CVE-2026-110262, CVE-2026-110270: asm-commons < 9.11")
                }
            }
            // Mend HIGH/CRITICAL findings on build-tooling transitives (AGP lint / sdk-common and
            // the Dokka plugin). Build classpath only; none of these are packaged in a release artifact.
            listOf("bcprov-jdk18on", "bcpkix-jdk18on", "bcutil-jdk18on").forEach {
                classpath("org.bouncycastle:$it:1.86") {
                    because("CVE-2025-14813, CVE-2026-5598, CVE-2026-71888, CVE-2026-71889 and others: Bouncy Castle < 1.86")
                }
            }
            listOf("jackson-core", "jackson-databind").forEach {
                classpath("com.fasterxml.jackson.core:$it:2.22.4") {
                    because("CVE-2026-110879 (jackson-databind CRITICAL) and CVE-2026-89425 (jackson-core)")
                }
            }
            // Keep the rest of the Jackson family aligned with core/databind (annotations is versioned 2.22).
            classpath("com.fasterxml.jackson.core:jackson-annotations:2.22") {
                because("Must match jackson-databind 2.22.x")
            }
            classpath("com.fasterxml.jackson.module:jackson-module-kotlin:2.22.4") {
                because("Must match jackson-databind 2.22.x")
            }
            classpath("com.fasterxml.jackson.dataformat:jackson-dataformat-xml:2.22.4") {
                because("Must match jackson-databind 2.22.x")
            }
            classpath("org.freemarker:freemarker:2.3.35") {
                because("CVE-2026-84939: freemarker < 2.3.35")
            }
            classpath("org.jsoup:jsoup:1.23.2") {
                because("CVE-2026-75140: jsoup < 1.23.2")
            }
            classpath("com.google.guava:guava:33.7.2-jre") {
                because("CVE-2026-102554: guava < 33.7.2")
            }
            // AGP's bundletool pulls jose4j 0.9.5 onto the buildscript classpath.
            classpath("org.bitbucket.b_c:jose4j:0.9.6") {
                because("CVE-2024-29371: jose4j < 0.9.6")
            }
        }
    }
}

plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.jetbrains.kotlin.jvm) apply false
    alias(libs.plugins.jetbrains.dokka)
    java
    jacoco
    alias(libs.plugins.neotech.rootcoverage) apply true
    alias(libs.plugins.kotlin.kapt) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.jetbrains.compose) apply false
    alias(libs.plugins.compose.compiler) apply false
    id("com.google.gms.google-services") version "4.4.4" apply false
}

// used for release naming and in MFA SDK
extra["versionName"] = "3.2.15"
extra["versionCode"] = "133"

allprojects {
    val jacksonModules = listOf(
        "com.fasterxml.jackson.core:jackson-core:2.22.4",
        "com.fasterxml.jackson.core:jackson-databind:2.22.4",
        "com.fasterxml.jackson.core:jackson-annotations:2.22",
        "com.fasterxml.jackson.dataformat:jackson-dataformat-cbor:2.22.4",
        "com.fasterxml.jackson.module:jackson-module-kotlin:2.22.4",
        "com.fasterxml.jackson.dataformat:jackson-dataformat-xml:2.22.4",
        "com.fasterxml.jackson.module:jackson-module-jaxb-annotations:2.22.4"
    )

    configurations.configureEach {
        resolutionStrategy {
            failOnVersionConflict()
            preferProjectModules()
            // Force versions not covered by BOM
            force("com.fasterxml.woodstox:woodstox-core:6.6.2")
            force("com.google.guava:guava:33.7.2-jre")
            // Updated to protobuf 4.x for AGP 9.1.0 compatibility
            force("com.google.protobuf:protobuf-java:4.29.3")
            force("com.google.protobuf:protobuf-javalite:4.29.3")
            force("commons-io:commons-io:2.14.0")
            force("io.netty:netty-codec-http2:4.2.20.Final")
            force("io.netty:netty-codec-compression:4.2.20.Final")
            force("io.netty:netty-handler-proxy:4.2.20.Final")
            // Bouncy Castle >= 1.86 (CVE-2026-71888 / CVE-2026-71889 and others)
            force("org.bouncycastle:bcprov-jdk18on:1.86")
            force("org.bouncycastle:bcpkix-jdk18on:1.86")
            force("org.bouncycastle:bcutil-jdk18on:1.86")
            // CVE-2026-110262 / CVE-2026-110270: asm-commons < 9.11 (Robolectric test classpaths)
            force("org.ow2.asm:asm:9.11.1")
            force("org.ow2.asm:asm-commons:9.11.1")
            force("org.ow2.asm:asm-tree:9.11.1")
            force("org.ow2.asm:asm-analysis:9.11.1")
            force("org.ow2.asm:asm-util:9.11.1")
            // Force all Jackson modules to 2.22.4 across every configuration,
            // including transitive pulls from jose4j and other libraries.
            jacksonModules.forEach { force(it) }
            // Dokka generator classpaths (documentation tooling only, not packaged in any artifact).
            if (name.contains("dokka", ignoreCase = true)) {
                force("org.freemarker:freemarker:2.3.35") // CVE-2026-84939
                force("org.jsoup:jsoup:1.23.2") // CVE-2026-75140
            }
        }
    }
}

rootCoverage {
    excludes = listOf(
        "**/R.class",
        "**/R\$*.class",
        "**/*Companion*.class",
        "**/*Function0*.class",
        "**/BuildConfig.*",
        "**/Manifest*.*",
        "**/*Test*.*",
        "android/**/*.*",
        "**/*\$Lambda$*.*",  // Jacoco can't handle several "$" in class names.
        "**/*\$inlined$*.*",  // Kotlin specific classes Jacoco can't handle.
        "**/net/bytebuddy/**"  // Exclude byte-buddy from Jacoco instrumentation
    )

    generateHtml = true
    generateXml = true
}

subprojects {
    if (path.startsWith(":examples")) {
        tasks.matching { it.name.startsWith("connected") && it.name.endsWith("AndroidTest") }
            .configureEach {
                enabled = false
            }
    }
}

tasks.named<JacocoReport>("rootCoverageReport") {
    executionData.setFrom(
        fileTree(rootDir) {
            include("**/build/outputs/unit_test_code_coverage/**/test*.exec")
            include("**/build/outputs/code_coverage/**/connected/**/*.ec")
            exclude("examples/**")
            exclude("**/examples/**")
        }
    )
}

tasks.jacocoTestCoverageVerification {
    violationRules {
        rule {
            limit {
                counter = "BRANCH"
                value = "COVEREDRATIO"
                minimum = "0.50".toBigDecimal() // Adjust the threshold for branch coverage
            }
        }
    }
}

subprojects {
    apply {
        plugin("maven-publish")
        plugin("org.jetbrains.dokka")
    }

    /**
     * List all first-level dependencies for a specific module.
     */
    tasks.register("listFirstLevelDependencies") {
        doLast {
            configurations["releaseCompileClasspath"]
                .resolvedConfiguration
                .firstLevelModuleDependencies
                .forEach { dependency ->
                    println("${dependency.moduleGroup}:${dependency.moduleName}:${dependency.moduleVersion}")
                }
        }
    }

    /**
     * List all dependencies for a specific module.
     */
    tasks.register<DependencyReportTask>("allDeps")
}

/**
 * Inspect the dependencies of all leaf projects and reports any dependencies that belong to a
 * specific module (starting with modulePrefixFilter value).
 *
 * Helps detect if certain modules pull in older or unexpected versions of libraries, which is
 * exactly what happens with Mend scans.
 *
 * Example output:
 *      Project :sdk:mfa
 *          Config: :sdk:mfa:debugAndroidTestCompileClasspath
 *              -->  com.fasterxml.jackson.core:jackson-core:2.15.3
 *               -->  com.fasterxml.jackson:jackson-bom:2.15.3
 *
 */
tasks.register("inspectLibDependencies") {

    val modulePrefixFilter = "com.fasterxml.jackson"

    doLast {
        val leafProjects = rootProject.allprojects.filter {
            it.subprojects.isEmpty() && it.path !in listOf(
                ":examples",
                ":sdk"
            )
        }

        leafProjects.forEach { p ->
            println("Project ${p.path}")

            val configs = p.configurations.filter { it.isCanBeResolved }

            configs.forEach { config ->
                try {
                    val result = config.incoming.resolutionResult.allDependencies
                        .filterIsInstance<ResolvedDependencyResult>()
                        .map { it.selected }
                        .filter { it.moduleVersion?.group?.startsWith(modulePrefixFilter) == true }

                    if (result.isNotEmpty()) {
                        println("  Config: ${p.path}:${config.name}")
                        result.forEach { dep ->
                            println("    -->  ${dep.moduleVersion?.group}:${dep.moduleVersion?.name}:${dep.moduleVersion?.version}")
                        }
                    }
                } catch (e: Exception) {
                    println("    *** Could not resolve ${config.name}: ${e.message}")
                }
            }
        }
    }
}

/**
 * List a collective, deduplicated set of all resolved external dependencies across all leaf modules.
 *
 * Default output format:
 *   group:name:version
 *     used by:
 *       - :modulePath:configurationName
 *
 * Library-only output:
 *   ./gradlew listAllModuleDependencies -PlibrariesOnly=true
 */
tasks.register("listAllModuleDependencies") {
    group = "help"
    description =
        "Lists all resolved external dependencies across all leaf modules and the configurations that use them."

    doLast {
        val librariesOnly = providers.gradleProperty("librariesOnly")
            .map { it.equals("true", ignoreCase = true) }
            .orElse(false)
            .get()

        val leafProjects = rootProject.allprojects.filter {
            it.subprojects.isEmpty() && it.path !in listOf(
                ":examples",
                ":sdk"
            )
        }

        val dependencyUsage = sortedMapOf<String, MutableSet<String>>()

        leafProjects.forEach { p ->
            val configs = p.configurations.filter { it.isCanBeResolved }

            configs.forEach { config ->
                try {
                    config.incoming.resolutionResult.allDependencies
                        .filterIsInstance<ResolvedDependencyResult>()
                        .mapNotNull { it.selected.moduleVersion }
                        .forEach { moduleVersion ->
                            val coordinate =
                                "${moduleVersion.group}:${moduleVersion.name}:${moduleVersion.version}"
                            dependencyUsage
                                .getOrPut(coordinate) { sortedSetOf() }
                                .add("${p.path}:${config.name}")
                        }
                } catch (e: Exception) {
                    println("*** Could not resolve ${p.path}:${config.name}: ${e.message}")
                }
            }
        }

        dependencyUsage.forEach { (dependency, usages) ->
            println(dependency)
            if (!librariesOnly) {
                println("  used by:")
                usages.forEach { usage ->
                    println("    - $usage")
                }
            }
        }

        if (!librariesOnly) {
            println()
            println("Total unique external dependencies: ${dependencyUsage.size}")
        }
    }
}

// ---------------------------------------------------------------------------
// SDK-wide aggregate test tasks
//
//   testSdk                  – runs all JVM unit tests across every :sdk:* module
//                              equivalent to: ./gradlew :sdk:core:testDebugUnitTest
//                                                        :sdk:authentication:testDebugUnitTest …
//
//   connectedAndroidTestSdk  – runs all instrumented (on-device) tests across every :sdk:* module
//                              equivalent to: ./gradlew :sdk:core:connectedDebugAndroidTest
//                                                        :sdk:authentication:connectedDebugAndroidTest …
//
// Usage:
//   ./gradlew testSdk
//   ./gradlew connectedAndroidTestSdk
// ---------------------------------------------------------------------------

val testSdkTask = tasks.register("testSdk") {
    group = "verification"
    description = "Runs all JVM unit tests for every module under :sdk/*."
}

val connectedAndroidTestSdkTask = tasks.register("connectedAndroidTestSdk") {
    group = "verification"
    description = "Runs all instrumented (on-device) Android tests for every module under :sdk/*."
}

// Configure task dependencies only after each Android library plugin has created
// its variant-specific test tasks. This avoids eager task lookups and supports
// Gradle's configuration cache.
subprojects {
    if (!path.startsWith(":sdk:")) return@subprojects

    pluginManager.withPlugin("com.android.library") {
        testSdkTask.configure {
            dependsOn(tasks.named("testDebugUnitTest"))
        }
        connectedAndroidTestSdkTask.configure {
            dependsOn(tasks.named("connectedDebugAndroidTest"))
        }
    }
}
