plugins {
    `kotlin-dsl`
}

dependencies {
    // CVE-2026-110262 / CVE-2026-110270: asm-commons < 9.11 is pulled in transitively by AGP.
    // Constrain the whole ASM family to 9.11.1 for the build-logic classpath.
    constraints {
        listOf("asm", "asm-commons", "asm-tree", "asm-analysis", "asm-util").forEach {
            implementation("org.ow2.asm:$it:9.11.1") {
                because("CVE-2026-110262, CVE-2026-110270: asm-commons < 9.11")
            }
        }
    }

    // org.bouncycastle:bcprov-jdk18on 1.79 is pulled in transitively by AGP and is vulnerable.
    // Constrain the Bouncy Castle family to 1.86 (matching the root buildscript) for the
    // build-logic classpath. bcpkix-jdk18on 1.79: CVE-2026-5588.
    constraints {
        listOf("bcprov-jdk18on", "bcpkix-jdk18on", "bcutil-jdk18on").forEach {
            implementation("org.bouncycastle:$it:1.86") {
                because("bouncycastle 1.79 (transitive via AGP) has known vulnerabilities, e.g. CVE-2026-5588")
            }
        }
    }

    // Transitive build-tooling dependencies of AGP / Dokka with known CVEs.
    // Build classpath only; none of these are packaged in a release artifact.
    constraints {
        implementation("org.bitbucket.b_c:jose4j:0.9.6") {
            because("CVE-2024-29371: jose4j < 0.9.6")
        }
        implementation("org.jdom:jdom2:2.0.6.1") {
            because("CVE-2021-33813: jdom2 < 2.0.6.1")
        }
        implementation("org.apache.commons:commons-lang3:3.18.0") {
            because("CVE-2025-48924: commons-lang3 < 3.18.0")
        }
        implementation("com.google.guava:guava:33.7.2-jre") {
            because("CVE-2026-102554: guava < 33.7.2")
        }
        // Dokka pulls Jackson 2.15.3; keep the Jackson modules on one version.
        listOf("jackson-core", "jackson-databind").forEach {
            implementation("com.fasterxml.jackson.core:$it:2.22.4") {
                because("CVE-2026-89425, CVE-2026-68494 (jackson-core) and CVE-2026-54512 and others (jackson-databind) in 2.15.3")
            }
        }
        implementation("com.fasterxml.jackson.core:jackson-annotations:2.22") {
            because("Must match jackson-databind 2.22.x")
        }
    }

    implementation("com.android.tools.build:gradle:${libs.versions.agp.get()}")
    implementation("org.jetbrains.kotlin:kotlin-gradle-plugin:${libs.versions.kotlin.get()}")
    implementation("org.jetbrains.dokka:dokka-gradle-plugin:${libs.versions.dokka.get()}")
}
