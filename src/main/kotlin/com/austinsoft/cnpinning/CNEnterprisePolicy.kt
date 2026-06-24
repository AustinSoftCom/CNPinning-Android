// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * A signed set of enterprise pinning configurations, keyed by host (with `"*"` as a wildcard),
 * carried as the JSON payload of a JWS and applied at runtime via
 * [CNPinningManager.applyEnterprisePolicy].
 *
 * Mirrors the Swift `CNEnterprisePolicy` struct. The [issuedAt]/[expirationDate] timestamps are the
 * JWT `iat`/`exp` claims (`NumericDate`, whole seconds since the Unix epoch); construction truncates
 * them to whole seconds, matching the Swift initializer, so they round-trip cleanly through the
 * integer-seconds wire form.
 *
 * @property issuedAt the policy issue time (`iat`).
 * @property expirationDate the policy expiry time (`exp`).
 * @property configuration the per-host enterprise configurations, keyed by host or `"*"`.
 */
@ConsistentCopyVisibility
data class CNEnterprisePolicy private constructor(
    val issuedAt: Instant,
    val expirationDate: Instant,
    val configuration: Map<String, CNEnterpriseConfiguration>,
) {
    /**
     * The result of looking up the configuration that applies to a host. Mirrors the Swift nested
     * `MatchType` enum: an exact host match versus a fallback `"*"` wildcard match.
     */
    sealed interface MatchType {
        val configuration: CNEnterpriseConfiguration

        /** The host matched an explicit entry in the policy. */
        data class Match(override val configuration: CNEnterpriseConfiguration) : MatchType

        /** The host did not match explicitly but the policy declares a `"*"` wildcard entry. */
        data class Wildcard(override val configuration: CNEnterpriseConfiguration) : MatchType
    }

    /**
     * Returns the enterprise configuration that applies to [host] at time [at]:
     *  1. `null` if the policy is not valid at [at] (outside its `[iat, exp)` window), otherwise
     *  2. an exact host match ([MatchType.Match]), otherwise
     *  3. the `"*"` wildcard entry ([MatchType.Wildcard]), otherwise
     *  4. `null`.
     *
     * The validity gate is enforced here so an expired or not-yet-valid policy can never contribute
     * its mappings, regardless of the caller. Mirrors the Swift `getConfiguration(for:at:)`.
     */
    fun getConfiguration(host: String, at: Instant): MatchType? {
        if (!isValid(at)) return null
        return configuration[host]?.let { MatchType.Match(it) }
            ?: configuration["*"]?.let { MatchType.Wildcard(it) }
    }

    /**
     * Returns whether the policy is in effect at [at] — that is, whether `at` falls within the
     * half-open `[issuedAt, expirationDate)` window: valid from `iat` (inclusive) until `exp`
     * (exclusive), per the JWT `exp` convention. An expired or not-yet-valid policy must not
     * contribute its mappings (see [CNPinningManager.getConfiguration]).
     */
    fun isValid(at: Instant): Boolean = issuedAt <= at && at < expirationDate

    // Emits a Kotlin construction expression, e.g. CNEnterprisePolicy(issuedAt =
    // Instant.ofEpochSecond(1000000), expirationDate = Instant.ofEpochSecond(2000000), configuration = mapOf("*" to ...)).
    override fun toString(): String {
        val configDescription = configuration.entries.joinToString(", ") { "\"${it.key}\" to ${it.value}" }
        return "CNEnterprisePolicy(issuedAt = Instant.ofEpochSecond(${issuedAt.epochSecond}), " +
            "expirationDate = Instant.ofEpochSecond(${expirationDate.epochSecond}), " +
            "configuration = mapOf($configDescription))"
    }

    /**
     * Encodes this policy to the untyped JSON object model used by [Json] — the `iat`/`exp` claims
     * plus one entry per host — the inverse of [fromJson]. Mirrors the Swift `Codable` encode and is
     * used by the tests to build signed policy payloads.
     */
    fun toJson(): Map<String, Any?> {
        val result = LinkedHashMap<String, Any?>()
        result["iat"] = issuedAt.epochSecond
        result["exp"] = expirationDate.epochSecond
        for ((host, config) in configuration) {
            result[host] = config.toJson()
        }
        return result
    }

    companion object {
        /**
         * Builds a policy, truncating [issuedAt]/[expirationDate] to whole seconds (the JWT
         * `NumericDate` granularity). Mirrors the Swift initializer.
         */
        operator fun invoke(
            issuedAt: Instant,
            expirationDate: Instant,
            configuration: Map<String, CNEnterpriseConfiguration>,
        ): CNEnterprisePolicy = CNEnterprisePolicy(
            issuedAt.truncatedTo(ChronoUnit.SECONDS),
            expirationDate.truncatedTo(ChronoUnit.SECONDS),
            configuration,
        )

        /**
         * Decodes a policy from the untyped JSON object model produced by [Json.parse]: the `iat`
         * and `exp` integer claims plus one entry per host (any other key) whose value is an
         * enterprise configuration. Mirrors the Swift `Codable` decode (a keyed container for
         * `iat`/`exp` and a dynamic-key container for the per-host configurations).
         *
         * @throws CNParseError.MissingValue if `iat` or `exp` is absent or non-numeric.
         */
        fun fromJson(value: Any?): CNEnterprisePolicy {
            val map = value as? Map<*, *> ?: throw CNParseError.MissingValue("iat")
            val issuedAt = (map["iat"] as? Number)?.toLong() ?: throw CNParseError.MissingValue("iat")
            val expirationDate = (map["exp"] as? Number)?.toLong() ?: throw CNParseError.MissingValue("exp")

            val configuration = LinkedHashMap<String, CNEnterpriseConfiguration>()
            for ((rawKey, rawValue) in map) {
                val key = rawKey as? String ?: continue
                if (key == "iat" || key == "exp") continue
                configuration[key] = CNEnterpriseConfiguration.fromEntry(rawValue as List<*>)
            }
            return CNEnterprisePolicy(
                Instant.ofEpochSecond(issuedAt),
                Instant.ofEpochSecond(expirationDate),
                configuration,
            )
        }
    }
}
