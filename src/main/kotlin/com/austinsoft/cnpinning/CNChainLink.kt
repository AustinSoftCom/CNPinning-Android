// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * A single matching rule applied to one certificate's commonName within a [CNChain].
 *
 * Represents an X.509 commonName to use for one link in the certificate validation chain.
 * **All matching is case-sensitive.**
 *
 * Mirrors the Swift `CNChainLink` struct (value type with `Hashable`/`Equatable`
 * semantics — represented here as a `data class`).
 *
 * A link's [value] may not be empty — an empty value is rejected with [CNParseError.MissingValue].
 * Because both construction paths (the public constructor and [fromEntry]) run through this
 * constructor, the check covers both, mirroring the Swift inits.
 *
 * @property linkType the kind of matching to use for this link
 * @property value the value to match against a certificate's commonName
 */
data class CNChainLink(val linkType: LinkType, val value: String) {

    init {
        if (value.isEmpty()) throw CNParseError.MissingValue("${linkType.raw} value")
    }

    /** The kind of match a link performs against a certificate commonName. */
    enum class LinkType(val raw: String) {
        /** The commonName must equal [value] exactly. */
        EXACT("exact"),

        /** The commonName must start with [value]. */
        PREFIX("prefix"),

        /** The commonName must start with [value] and the remainder must be one or more digits. */
        PREFIX_WITH_NUMBER("prefixWithNumber"),

        /** The commonName must end with [value]. */
        SUFFIX("suffix");

        companion object {
            /** Returns the [LinkType] whose [raw] value matches [raw], or `null` if none do. */
            fun fromRaw(raw: String): LinkType? = entries.firstOrNull { it.raw == raw }
        }
    }

    /** Returns whether [commonName] satisfies this link's rule. */
    fun matches(commonName: String): Boolean = when (linkType) {
        LinkType.EXACT -> commonName == value
        LinkType.PREFIX -> commonName.startsWith(value)
        LinkType.PREFIX_WITH_NUMBER -> {
            if (!commonName.startsWith(value)) {
                false
            } else {
                val suffix = commonName.substring(value.length)
                suffix.isNotEmpty() && suffix.all { it.isNumber() }
            }
        }
        LinkType.SUFFIX -> commonName.endsWith(value)
    }

    // Emits a Kotlin construction expression, e.g. CNChainLink(LinkType.EXACT, "example.com").
    override fun toString(): String = "CNChainLink(LinkType.${linkType.name}, \"$value\")"

    /**
     * Encodes this link to the untyped JSON object model used by [Json], the inverse of [fromEntry].
     * Mirrors the Swift `Codable` encode (`{"type": ..., "value": ...}`).
     */
    fun toJson(): Map<String, Any?> = linkedMapOf("type" to linkType.raw, "value" to value)

    companion object {
        /**
         * Builds a link from an untyped configuration entry (e.g. parsed from JSON, a
         * resource, or AndroidManifest meta-data).
         *
         * Mirrors the Swift `init(entry:)`:
         *  - `value` is required ([CNParseError.MissingValue]).
         *  - `type` is optional; when present it must name a known [LinkType]
         *    ([CNParseError.InvalidLinkType]), and when absent it defaults to [LinkType.EXACT].
         */
        fun fromEntry(entry: Map<String, Any?>): CNChainLink {
            val value = entry["value"] as? String ?: throw CNParseError.MissingValue("value")

            val typeString = entry["type"] as? String
            val linkType = if (typeString != null) {
                LinkType.fromRaw(typeString) ?: throw CNParseError.InvalidLinkType(typeString)
            } else {
                System.err.println("CNChainLink: missing type for $value, defaulting to .exact")
                LinkType.EXACT
            }
            return CNChainLink(linkType, value)
        }

        /**
         * Faithful port of Swift's `Character.isNumber`, which is broader than ASCII digits:
         * it is true for any Unicode scalar with a numeric value (decimal digits, letter
         * numbers, and other numbers). Kotlin's [Char.isDigit] only covers decimal digits,
         * so we widen the check to match the Apple behavior.
         */
        private fun Char.isNumber(): Boolean = when (Character.getType(this)) {
            Character.DECIMAL_DIGIT_NUMBER.toInt(),
            Character.LETTER_NUMBER.toInt(),
            Character.OTHER_NUMBER.toInt() -> true
            else -> false
        }
    }
}
