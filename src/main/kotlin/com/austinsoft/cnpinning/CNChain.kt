// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * An ordered set of [CNChainLink] rules describing one acceptable certificate chain.
 *
 * Mirrors the Swift `CNChain` struct (`Hashable`, so it can live in a `Set` for
 * duplicate detection). Equality and hashing are based on the stored [links].
 *
 * Developers declare chains **root-to-leaf**, but the TLS stack delivers the peer
 * certificate chain **leaf-to-root**. To avoid reversing the (untrusted, attacker-
 * influenced) runtime chain on every evaluation, we reverse the developer-supplied
 * chain once, at construction time, and store it leaf-to-root.
 */
class CNChain {
    /** The links, stored leaf-to-root (i.e. reversed from how they were declared). */
    val links: List<CNChainLink>

    /** Builds a chain from links declared root-to-leaf. */
    constructor(chain: List<CNChainLink>) {
        this.links = chain.reversed()
    }

    /**
     * Returns whether [commonNames] (leaf-to-root, as delivered by the TLS stack) satisfies
     * every link of this chain. The counts must match exactly, otherwise the chain can never
     * be valid.
     */
    fun matches(commonNames: List<String>): Boolean {
        if (commonNames.size != links.size) return false
        return links.zip(commonNames).all { (link, name) -> link.matches(name) }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is CNChain && links == other.links)

    override fun hashCode(): Int = links.hashCode()

    // Emits a Kotlin construction expression, displaying the chain as it was entered (root-to-leaf),
    // e.g. CNChain(listOf(CNChainLink(LinkType.EXACT, "a"), CNChainLink(LinkType.PREFIX, "b"))).
    override fun toString(): String = "CNChain(listOf(${links.reversed().joinToString(", ")}))"

    /**
     * Encodes this chain to the untyped JSON model used by [Json] — an array of link entries in the
     * declared root-to-leaf order, the inverse of [fromEntry]. Mirrors the Swift `Codable` encode,
     * which encodes `links.reversed()`.
     */
    fun toJson(): List<Map<String, Any?>> = links.reversed().map { it.toJson() }

    companion object {
        /**
         * Builds a chain from an untyped configuration entry — a list of link entries declared
         * root-to-leaf. Mirrors the Swift `init(entry:)`.
         */
        fun fromEntry(entry: List<Map<String, Any?>>): CNChain =
            CNChain(entry.map(CNChainLink::fromEntry))
    }
}
