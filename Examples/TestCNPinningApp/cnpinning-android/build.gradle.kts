// Copyright (c) 2026 AustinSoft.com

// The Android integration artifact for CNPinning. It depends on the Android SDK (it needs a
// `Context` to read app metadata/assets, which the pure-JVM core deliberately cannot), so the SDK
// dependency is isolated here and the core library stays plain Kotlin/JVM and desktop-testable.
plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.austinsoft.cnpinning.android"

    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        minSdk = 29
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // The pure-JVM CNPinning-Android core, supplied by the composite build in settings.gradle.kts.
    api("com.austinsoft:CNPinning-Android:1.0.0")
}
