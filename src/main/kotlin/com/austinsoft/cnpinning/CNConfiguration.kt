// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * The pinning configuration for a single domain: whether it also applies to subdomains,
 * and the set of acceptable certificate chains.
 *
 * Mirrors the Swift `CNConfiguration` struct (`Equatable`, `CNPinningMatches`). Construction
 * validates that the chain set is non-empty and free of duplicates, throwing [CNParseError]
 * otherwise.
 */
@ConsistentCopyVisibility
data class CNConfiguration private constructor(
    val includesSubdomains: Boolean,
    val chainSet: List<CNChain>,
) : CNPinningMatches {
    /** A configuration matches if **any** of its chains matches the given commonNames. */
    override fun matches(commonNames: List<String>): Boolean =
        chainSet.any { it.matches(commonNames) }

    // Emits a Kotlin construction expression, e.g.
    // CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(...)), CNChain(listOf(...)))).
    override fun toString(): String =
        "CNConfiguration(includesSubdomains = $includesSubdomains, chains = listOf(${chainSet.joinToString(", ")}))"

    companion object {
        /**
         * Builds a configuration from already-typed chains. Mirrors the Swift
         * `init(includesSubdomains:_:)`.
         *
         * @throws CNParseError.NoChainsDefined if [chains] is empty.
         * @throws CNParseError.DuplicateChain if a chain appears more than once.
         */
        operator fun invoke(includesSubdomains: Boolean = false, chains: List<CNChain>): CNConfiguration {
            if (chains.isEmpty()) throw CNParseError.NoChainsDefined

            val seen = mutableSetOf<CNChain>()
            chains.forEachIndexed { index, chain ->
                if (!seen.add(chain)) throw CNParseError.DuplicateChain(index)
            }
            return CNConfiguration(includesSubdomains, chains)
        }

        /**
         * Builds a configuration from an untyped configuration entry. Mirrors the Swift
         * `init(entry:)`.
         *
         * @throws CNParseError.MissingValue if `includesSubdomains` or `chainSet` is absent.
         */
        fun fromEntry(entry: Map<String, Any?>): CNConfiguration {
            val includesSubdomains = entry["includesSubdomains"] as? Boolean
                ?: throw CNParseError.MissingValue("includesSubdomains")
            val chainData = entry["chainSet"] as? List<*>
                ?: throw CNParseError.MissingValue("chainSet")

            val chains = chainData.map { rawChain ->
                @Suppress("UNCHECKED_CAST")
                CNChain.fromEntry(rawChain as List<Map<String, Any?>>)
            }
            return invoke(includesSubdomains, chains)
        }
    }
}
