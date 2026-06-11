// Copyright (c) 2026 AustinSoft.com

plugins {
    kotlin("jvm") version "2.2.10"
    jacoco
}

group = "com.austinsoft"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// The core library and its TLS integration use only APIs that are present on
// both the JVM and Android (java.security.cert.*, javax.net.ssl.*,
// javax.security.auth.x500.*), so the module is a plain Kotlin/JVM library
// that can be dropped into an Android app or any JVM project. Target 17 to
// match modern Android (which supports Java 17 language/runtime features).
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("passed", "skipped", "failed")
    }
    finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
        csv.required.set(true)
    }
}
