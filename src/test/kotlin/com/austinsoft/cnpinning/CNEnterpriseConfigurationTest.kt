// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Instant

/** Ports the Apple `CNEnterpriseConfigurationTests`. */
class CNEnterpriseConfigurationTest {

    // The chain reused throughout, declared root-to-leaf.
    private fun exampleChain() = CNChain(
        listOf(
            CNChainLink(LinkType.EXACT, "Certificate Authority Name"),
            CNChainLink(LinkType.EXACT, "Certificate Intermediate 1"),
            CNChainLink(LinkType.EXACT, "Certificate Intermediate 2"),
            CNChainLink(LinkType.SUFFIX, ".example.com"),
        ),
    )

    private fun exampleConfig() = CNEnterpriseConfiguration(listOf(exampleChain()))

    private fun policy(configuration: Map<String, CNEnterpriseConfiguration>) =
        CNEnterprisePolicy(
            issuedAt = Instant.ofEpochSecond(1_000_000),
            expirationDate = Instant.ofEpochSecond(2_000_000),
            configuration = configuration,
        )

    // An instant inside every test policy's [1_000_000, 2_000_000) validity window.
    private val within = Instant.ofEpochSecond(1_500_000)

    @Test
    fun enterpriseConfigDescription() {
        val enterprisePolicy = policy(mapOf("*" to exampleConfig()))
        assertEquals(
            "CNEnterprisePolicy(issuedAt = Instant.ofEpochSecond(1000000), " +
                "expirationDate = Instant.ofEpochSecond(2000000), configuration = mapOf(" +
                "\"*\" to CNEnterpriseConfiguration(chainSet = listOf(CNChain(listOf(" +
                "CNChainLink(LinkType.EXACT, \"Certificate Authority Name\"), " +
                "CNChainLink(LinkType.EXACT, \"Certificate Intermediate 1\"), " +
                "CNChainLink(LinkType.EXACT, \"Certificate Intermediate 2\"), " +
                "CNChainLink(LinkType.SUFFIX, \".example.com\")))))))",
            enterprisePolicy.toString(),
        )
    }

    @Test
    fun enterpriseConfigMatchesHost() {
        val enterprisePolicy = policy(mapOf("sub.example.com" to exampleConfig()))
        val configuration = enterprisePolicy.getConfiguration("sub.example.com", within)
        val expect = enterprisePolicy.configuration.getValue("sub.example.com")
        assertEquals(CNEnterprisePolicy.MatchType.Match(expect), configuration)
    }

    @Test
    fun enterpriseConfigMatchesWildcard() {
        val enterprisePolicy = policy(mapOf("*" to exampleConfig()))
        val configuration = enterprisePolicy.getConfiguration("sub.example.com", within)
        val expect = enterprisePolicy.configuration.getValue("*")
        assertEquals(CNEnterprisePolicy.MatchType.Wildcard(expect), configuration)
    }

    @Test
    fun enterpriseConfigMatchesNothing() {
        val enterprisePolicy = policy(mapOf("example.com" to exampleConfig()))
        assertNull(enterprisePolicy.getConfiguration("sub.example.com", within))
    }

    @Test
    fun enterpriseConfigOutsideWindowReturnsNull() {
        // The policy gates on its own [1_000_000, 2_000_000) window: outside it, even a matching host
        // (or the wildcard) yields no configuration.
        val enterprisePolicy = policy(mapOf("*" to exampleConfig()))
        assertNull(enterprisePolicy.getConfiguration("sub.example.com", Instant.ofEpochSecond(2_000_000)))
        assertNull(enterprisePolicy.getConfiguration("sub.example.com", Instant.ofEpochSecond(999_999)))
    }

    @Test
    fun enterpriseConfigEqualsNotMatching() {
        val enterprisePolicy = policy(
            mapOf(
                "example.com" to exampleConfig(),
                "sub.example.com" to CNEnterpriseConfiguration(
                    listOf(
                        CNChain(
                            listOf(
                                CNChainLink(LinkType.EXACT, "Sub Certificate Authority Name"),
                                CNChainLink(LinkType.EXACT, "Certificate Intermediate 1"),
                                CNChainLink(LinkType.EXACT, "Certificate Intermediate 2"),
                                CNChainLink(LinkType.SUFFIX, ".example.com"),
                            ),
                        ),
                    ),
                ),
            ),
        )
        val notMatching = enterprisePolicy.configuration.getValue("sub.example.com")
        assertNotEquals(
            CNEnterprisePolicy.MatchType.Match(notMatching),
            enterprisePolicy.getConfiguration("example.com", within),
        )
    }

    @Test
    fun configurationChainExactMatch() {
        val enterpriseConfiguration = exampleConfig()

        // Remember, names are in reverse order because that's how the TLS stack passes them to us.
        val names = enterpriseConfiguration.chainSet.first().links.map { it.value }.reversed().toMutableList()
        names.removeAt(names.size - 1)
        names.add("www.example.com")
        assertEquals(
            listOf(
                "Certificate Authority Name",
                "Certificate Intermediate 1",
                "Certificate Intermediate 2",
                "www.example.com",
            ),
            names,
        )
        assertTrue(enterpriseConfiguration.matches(names.reversed()))

        names.removeAt(names.size - 1)
        names.add("example.com")
        assertFalse(enterpriseConfiguration.matches(names.reversed()))
    }

    @Test
    fun enterpriseMatchTypeNoMatch() {
        val left = policy(mapOf("example.com" to exampleConfig())).configuration.getValue("example.com")
        val right = policy(mapOf("*" to exampleConfig())).configuration.getValue("*")
        assertNotEquals(
            CNEnterprisePolicy.MatchType.Match(left),
            CNEnterprisePolicy.MatchType.Wildcard(right),
        )
    }

    @Test
    fun policyIsValidWithinWindow() {
        val enterprisePolicy = policy(mapOf("*" to exampleConfig())) // window [1_000_000, 2_000_000]
        assertFalse(enterprisePolicy.isValid(Instant.ofEpochSecond(999_999)))   // before iat
        assertTrue(enterprisePolicy.isValid(Instant.ofEpochSecond(1_000_000)))  // at iat (inclusive)
        assertTrue(enterprisePolicy.isValid(Instant.ofEpochSecond(1_500_000)))  // within
        assertFalse(enterprisePolicy.isValid(Instant.ofEpochSecond(2_000_000))) // at exp (exclusive)
        assertFalse(enterprisePolicy.isValid(Instant.ofEpochSecond(2_000_001))) // after exp
    }

    @Test
    fun policyConstructorTruncatesToWholeSeconds() {
        val enterprisePolicy = CNEnterprisePolicy(
            issuedAt = Instant.ofEpochSecond(1_000_000, 750_000_000),
            expirationDate = Instant.ofEpochSecond(2_000_000, 250_000_000),
            configuration = mapOf("*" to exampleConfig()),
        )
        assertEquals(Instant.ofEpochSecond(1_000_000), enterprisePolicy.issuedAt)
        assertEquals(Instant.ofEpochSecond(2_000_000), enterprisePolicy.expirationDate)
    }

    @Test
    fun policyJsonRoundTrip() {
        // Encode → JSON text → decode reproduces the policy (the path JWS signing/verification uses).
        val enterprisePolicy = policy(mapOf("*" to exampleConfig(), "sub.example.com" to exampleConfig()))
        val decoded = CNEnterprisePolicy.fromJson(Json.parse(Json.stringify(enterprisePolicy.toJson())))
        assertEquals(enterprisePolicy, decoded)
    }

    @Test
    fun policyFromJsonRejectsMissingClaims() {
        assertThrows<CNParseError.MissingValue> { CNEnterprisePolicy.fromJson("not a map") }
        assertThrows<CNParseError.MissingValue> {
            CNEnterprisePolicy.fromJson(mapOf("exp" to 2_000_000L))
        }
        assertThrows<CNParseError.MissingValue> {
            CNEnterprisePolicy.fromJson(mapOf("iat" to 1_000_000L))
        }
    }

    @Test
    fun policyFromJsonSkipsNonStringKeys() {
        // A non-String key cannot occur in real JSON, but fromJson tolerates it by skipping it.
        val decoded = CNEnterprisePolicy.fromJson(
            linkedMapOf<Any?, Any?>(
                "iat" to 1_000_000L,
                "exp" to 2_000_000L,
                42 to exampleConfig().toJson(),
                "*" to exampleConfig().toJson(),
            ),
        )
        assertEquals(setOf("*"), decoded.configuration.keys)
    }
}
