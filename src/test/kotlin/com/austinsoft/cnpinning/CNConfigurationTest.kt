// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class CNConfigurationTest {

    private val expectedDescription =
        "CNConfiguration(includesSubdomains = %s, chains = listOf(" +
            "CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.EXACT, \"www.apple.com\"))), " +
            "CNChain(listOf(CNChainLink(LinkType.EXACT, \"a\"), CNChainLink(LinkType.EXACT, \"b\")))))"

    @Test
    fun decode() {
        val configuration = CNConfiguration.fromEntry(
            mapOf(
                "includesSubdomains" to false,
                "chainSet" to listOf(
                    listOf(
                        mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                        mapOf("type" to "exact", "value" to "www.apple.com"),
                    ),
                    listOf(
                        mapOf("type" to "exact", "value" to "a"),
                        mapOf("type" to "exact", "value" to "b"),
                    ),
                ),
            )
        )
        assertEquals(expectedDescription.format("false"), configuration.toString())
        assertTrue(configuration.matches(listOf("www.apple.com", "DigiCert C4")))
        assertFalse(configuration.matches(listOf("foo.www.apple.com", "DigiCert C4")))
        assertFalse(configuration.matches(listOf("foo.www.apple.com", "DigiCert CA")))
        assertTrue(configuration.matches(listOf("b", "a")))
    }

    @Test
    fun init() {
        val configuration = CNConfiguration(
            includesSubdomains = true,
            chains = listOf(
                CNChain(
                    listOf(
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
                        CNChainLink(LinkType.EXACT, "www.apple.com"),
                    )
                ),
                CNChain(
                    listOf(
                        CNChainLink(LinkType.EXACT, "a"),
                        CNChainLink(LinkType.EXACT, "b"),
                    )
                ),
            ),
        )
        assertEquals(expectedDescription.format("true"), configuration.toString())
        assertTrue(configuration.matches(listOf("www.apple.com", "DigiCert C4")))
        assertFalse(configuration.matches(listOf("foo.www.apple.com", "DigiCert C4")))
        assertFalse(configuration.matches(listOf("foo.www.apple.com", "DigiCert CA")))
        assertTrue(configuration.matches(listOf("b", "a")))
    }

    @Test
    fun initDefaultsIncludesSubdomainsToFalse() {
        // Exercises the `includesSubdomains = false` default of the invoke operator.
        val configuration = CNConfiguration(chains = listOf(CNChain(listOf(CNChainLink(LinkType.EXACT, "a")))))
        assertFalse(configuration.includesSubdomains)
    }

    @Test
    fun initFailNoSubdomain() {
        val error = assertThrows<CNParseError.MissingValue> {
            CNConfiguration.fromEntry(
                mapOf(
                    "chainSet" to listOf(
                        listOf(
                            mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                            mapOf("type" to "exact", "value" to "www.apple.com"),
                        ),
                        listOf(
                            mapOf("type" to "exact", "value" to "a"),
                            mapOf("type" to "exact", "value" to "b"),
                        ),
                    ),
                )
            )
        }
        assertEquals(CNParseError.MissingValue("includesSubdomains"), error)
    }

    @Test
    fun initFailNoChains() {
        val error = assertThrows<CNParseError.MissingValue> {
            CNConfiguration.fromEntry(mapOf("includesSubdomains" to true))
        }
        assertEquals(CNParseError.MissingValue("chainSet"), error)
    }

    @Test
    fun initFailEmptyChain() {
        assertThrows<CNParseError.NoChainsDefined> {
            CNConfiguration.fromEntry(
                mapOf("includesSubdomains" to true, "chainSet" to emptyList<Any?>())
            )
        }
    }

    @Test
    fun initFailDuplicateChain() {
        val error = assertThrows<CNParseError.DuplicateChain> {
            CNConfiguration.fromEntry(
                mapOf(
                    "includesSubdomains" to true,
                    "chainSet" to listOf(
                        listOf(
                            mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                            mapOf("type" to "exact", "value" to "www.apple.com"),
                        ),
                        listOf(
                            mapOf("type" to "exact", "value" to "a"),
                            mapOf("type" to "exact", "value" to "b"),
                        ),
                        listOf(
                            mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                            mapOf("type" to "exact", "value" to "www.apple.com"),
                        ),
                    ),
                )
            )
        }
        assertEquals(CNParseError.DuplicateChain(2), error)
    }
}
