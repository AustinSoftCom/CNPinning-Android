// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * Errors thrown while parsing a pinning configuration (from a configuration map or
 * from the explicit builder APIs).
 *
 * This mirrors the Swift `CNParseError` enum. Each case becomes a `data class`/`object`
 * so that value equality works in tests, exactly like the `Equatable` conformance on
 * the Apple side.
 *
 * Apple's `atsConflict` maps to [NscConflict]: Android's Network Security Configuration trust
 * overrides (`<pin-set>` and/or `<trust-anchors>`) are the platform analog of App Transport Security
 * pinning (`NSPinnedDomains`).
 *
 * Apple's `noInfoPlist` has no Android analog and is intentionally omitted: Android has no
 * process-global, `Context`-free `Info.plist` to load, so the configuration is always supplied
 * explicitly (see [CNPinningManager.fromConfiguration]); an absent or empty configuration instead
 * surfaces as [MissingValue] for the missing top-level key.
 */
sealed class CNParseError(message: String) : Exception(message) {
    /** A required value was missing from a configuration entry. Carries the missing key. */
    data class MissingValue(val key: String) : CNParseError("Missing value: \"$key\"")

    /** A chain link declared a `type` that is not one of the known [CNChainLink.LinkType] values. */
    data class InvalidLinkType(val type: String) : CNParseError("Invalid link type: \"$type\"")

    /**
     * The app's Android Network Security Configuration already overrides trust evaluation in a way
     * that conflicts with CNPinning — it declares certificate pinning (`<pin-set>`) and/or a custom
     * set of trust anchors (`<trust-anchors>`). This is the Android analog of Apple's `atsConflict`
     * (App Transport Security pinning declared via `NSPinnedDomains`): running two competing trust
     * mechanisms at once is a misconfiguration, so the manager fails fast instead.
     */
    data object NscConflict : CNParseError(
        "Network Security Configuration overrides trust evaluation (pin-set/trust-anchors), " +
            "which conflicts with CNPinning",
    )

    /** A pinned-domain entry was not a configuration map. Carries the offending domain name. */
    data class InvalidType(val domain: String) : CNParseError("Invalid type for domain: \"$domain\"")

    /** A configuration was declared with an empty `chainSet`. */
    data object NoChainsDefined : CNParseError("No chains defined")

    /** A configuration declared the same chain twice. Carries the index of the duplicate. */
    data class DuplicateChain(val index: Int) : CNParseError("Duplicate chain at index $index")
}
