// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * An enterprise-supplied pinning configuration for a host (or the `"*"` wildcard) carried inside a
 * signed [CNEnterprisePolicy].
 *
 * Mirrors the Swift `CNEnterpriseConfiguration` struct (`Equatable`, `CNPinningMatches`). Unlike the
 * app-baked [CNConfiguration] it carries no `includesSubdomains` flag (host selection is handled by
 * the enclosing policy) and performs no non-empty/duplicate validation — it is simply the set of
 * acceptable chains decoded from the policy.
 */
data class CNEnterpriseConfiguration(val chainSet: List<CNChain>) : CNPinningMatches {
    /** Matches if **any** of the configuration's chains matches the given commonNames. */
    override fun matches(commonNames: List<String>): Boolean =
        chainSet.any { it.matches(commonNames) }

    // Emits a Kotlin construction expression, e.g.
    // CNEnterpriseConfiguration(chainSet = listOf(CNChain(listOf(...)))).
    override fun toString(): String =
        "CNEnterpriseConfiguration(chainSet = listOf(${chainSet.joinToString(", ")}))"

    /**
     * Encodes this configuration to the untyped JSON model used by [Json] — an array of chains — the
     * inverse of [fromEntry]. Mirrors the Swift `Codable` single-value encode of `[CNChain]`.
     */
    fun toJson(): List<Any?> = chainSet.map { it.toJson() }

    companion object {
        /**
         * Builds a configuration from the untyped JSON value carried in a policy — an array of
         * chains, each itself an array of link entries. Mirrors the Swift `Codable` single-value
         * decode of `[CNChain]`.
         */
        fun fromEntry(entry: List<*>): CNEnterpriseConfiguration =
            CNEnterpriseConfiguration(
                entry.map { rawChain ->
                    @Suppress("UNCHECKED_CAST")
                    CNChain.fromEntry(rawChain as List<Map<String, Any?>>)
                },
            )
    }
}
