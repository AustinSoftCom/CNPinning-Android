// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class CNPinningManagerTest {

    // --- Shared configuration fixtures (mirroring the repeated literals in the Swift tests). ---

    private fun appleConfig() = CNConfiguration(
        includesSubdomains = true,
        chains = listOf(
            CNChain(
                listOf(
                    CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
                    CNChainLink(LinkType.SUFFIX, ".apple.com"),
                )
            )
        ),
    )

    private fun wwwAppleConfig() = CNConfiguration(
        includesSubdomains = false,
        chains = listOf(
            CNChain(
                listOf(
                    CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
                    CNChainLink(LinkType.EXACT, "www.apple.com"),
                )
            )
        ),
    )

    private fun standardMap() = mapOf(
        "apple.com" to appleConfig(),
        "www.apple.com" to wwwAppleConfig(),
    )

    private fun standardManager(osCalls: OsCalls = failingOsCalls(), order: List<String>? = null) =
        CNPinningManager(domainOrder = order, domainConfigurationMap = standardMap(), osCalls = osCalls)

    // --- Decoding / construction ---

    @Test
    fun decode() {
        // The host reads the source itself (JSON from assets / <meta-data>) and passes the parsed
        // map straight in — there is no Bundle.main-style seam on Android.
        val configuration = mapOf(
            "CNPinningManager" to mapOf(
                "PinnedDomains" to mapOf(
                    "www.apple.com" to mapOf(
                        "includesSubdomains" to false,
                        "chainSet" to listOf(
                            listOf(
                                mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                                mapOf("type" to "exact", "value" to "www.apple.com"),
                            )
                        ),
                    )
                )
            )
        )
        val manager = CNPinningManager.fromConfiguration(configuration)
        assertEquals(
            "CNPinningManager(mapOf(\"www.apple.com\" to " +
                "CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(" +
                "CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), " +
                "CNChainLink(LinkType.EXACT, \"www.apple.com\")))))" +
                "), listOf(\"www.apple.com\"))",
            manager.toString(),
        )
    }

    @Test
    fun init() {
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("www.apple.com" to wwwAppleConfig()),
            osCalls = failingOsCalls(),
        )
        assertEquals(
            "CNPinningManager(mapOf(\"www.apple.com\" to " +
                "CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(" +
                "CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), " +
                "CNChainLink(LinkType.EXACT, \"www.apple.com\")))))" +
                "))",
            manager.toString(),
        )
    }

    @Test
    fun supportExplicitSubdomainsAndDomainOrder() {
        val manager = standardManager(order = listOf("www.apple.com", "apple.com"))
        assertEquals(
            "CNPinningManager(mapOf(" +
                "\"www.apple.com\" to CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.EXACT, \"www.apple.com\"))))), " +
                "\"apple.com\" to CNConfiguration(includesSubdomains = true, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.SUFFIX, \".apple.com\")))))" +
                "), listOf(\"www.apple.com\", \"apple.com\"))",
            manager.toString(),
        )
    }

    @Test
    fun noCNPinningManager() {
        val error = assertThrows<CNParseError.MissingValue> { CNPinningManager.fromConfiguration(emptyMap()) }
        assertEquals(CNParseError.MissingValue("CNPinningManager"), error)
    }

    @Test
    fun noPinnedDomains() {
        val configuration = mapOf("CNPinningManager" to emptyMap<String, Any?>())
        val error = assertThrows<CNParseError.MissingValue> { CNPinningManager.fromConfiguration(configuration) }
        assertEquals(CNParseError.MissingValue("PinnedDomains"), error)
    }

    @Test
    fun pinnedDomainTypeWrong() {
        val configuration = mapOf("CNPinningManager" to mapOf("PinnedDomains" to mapOf("www.apple.com" to false)))
        val error = assertThrows<CNParseError.InvalidType> { CNPinningManager.fromConfiguration(configuration) }
        assertEquals(CNParseError.InvalidType("www.apple.com"), error)
    }

    @Test
    fun networkSecurityConfigConflict() {
        // Mirrors Apple's atsConflict: a conflicting platform trust configuration (an NSC <pin-set>
        // and/or <trust-anchors>) is rejected *before* the CNPinning structure is read, so even an
        // otherwise-empty map fails with NscConflict rather than MissingValue("CNPinningManager").
        val error = assertThrows<CNParseError.NscConflict> {
            CNPinningManager.fromConfiguration(emptyMap(), hasNetworkSecurityConfigConflict = true)
        }
        assertEquals(CNParseError.NscConflict, error)
    }

    @Test
    fun noNetworkSecurityConfigConflict() {
        // The default (no conflict reported) parses normally.
        val configuration = mapOf(
            "CNPinningManager" to mapOf(
                "PinnedDomains" to mapOf(
                    "www.apple.com" to mapOf(
                        "includesSubdomains" to false,
                        "chainSet" to listOf(
                            listOf(mapOf("type" to "exact", "value" to "www.apple.com")),
                        ),
                    )
                )
            )
        )
        val manager = CNPinningManager.fromConfiguration(configuration, hasNetworkSecurityConfigConflict = false)
        assertEquals(
            wwwAppleConfig().includesSubdomains,
            (manager.getConfiguration("www.apple.com").single() as CNConfiguration).includesSubdomains,
        )
    }

    // --- getConfiguration ---

    @Test
    fun getConfigurationExact() {
        val manager = standardManager()
        assertEquals(listOf(wwwAppleConfig()), manager.getConfiguration("www.apple.com"))
    }

    @Test
    fun getSubdomainConfiguration() {
        val manager = standardManager()
        assertEquals(listOf(appleConfig()), manager.getConfiguration("sub.apple.com"))
    }

    @Test
    fun getDomainConfiguration() {
        val manager = standardManager()
        assertEquals(listOf(appleConfig()), manager.getConfiguration("apple.com"))
    }

    @Test
    fun getLongerDomainConfiguration() {
        val wwwSubdomainConfig = CNConfiguration(
            includesSubdomains = true,
            chains = listOf(
                CNChain(
                    listOf(
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
                        CNChainLink(LinkType.SUFFIX, ".www.apple.com"),
                    )
                )
            ),
        )
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("apple.com" to appleConfig(), "www.apple.com" to wwwSubdomainConfig),
            osCalls = failingOsCalls(),
        )
        assertEquals(listOf(wwwSubdomainConfig), manager.getConfiguration("sub.www.apple.com"))

        // Same data with the longer domain listed first, so the longest-match comparison runs the
        // other way (the shorter candidate is compared against the running maximum and rejected).
        val reordered = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("www.apple.com" to wwwSubdomainConfig, "apple.com" to appleConfig()),
            osCalls = failingOsCalls(),
        )
        assertEquals(listOf(wwwSubdomainConfig), reordered.getConfiguration("sub.www.apple.com"))
    }

    @Test
    fun getLongestAmongThreeMatchingSubdomains() {
        // Three nested subdomains all match the host, so the longest-match loop iterates more than
        // once before settling on the deepest (longest) configuration.
        fun suffixConfig(suffix: String) = CNConfiguration(
            includesSubdomains = true,
            chains = listOf(CNChain(listOf(CNChainLink(LinkType.SUFFIX, suffix)))),
        )
        val a = suffixConfig(".a.com")
        val xa = suffixConfig(".x.a.com")
        val yxa = suffixConfig(".y.x.a.com")
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("a.com" to a, "x.a.com" to xa, "y.x.a.com" to yxa),
            osCalls = failingOsCalls(),
        )
        assertEquals(listOf(yxa), manager.getConfiguration("h.y.x.a.com"))
    }

    @Test
    fun noSortOrder() {
        val manager = standardManager()
        assertEquals(
            "CNPinningManager(mapOf(" +
                "\"apple.com\" to CNConfiguration(includesSubdomains = true, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.SUFFIX, \".apple.com\"))))), " +
                "\"www.apple.com\" to CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.EXACT, \"www.apple.com\")))))" +
                "))",
            manager.toString(),
        )
    }

    @Test
    fun specifyBadDomainName() {
        val manager = standardManager(order = listOf("www.apple.com", "apple.com", "example.com"))
        assertEquals(
            "CNPinningManager(mapOf(" +
                "\"www.apple.com\" to CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.EXACT, \"www.apple.com\"))))), " +
                "\"apple.com\" to CNConfiguration(includesSubdomains = true, chains = listOf(CNChain(listOf(CNChainLink(LinkType.PREFIX_WITH_NUMBER, \"DigiCert C\"), CNChainLink(LinkType.SUFFIX, \".apple.com\")))))" +
                "), listOf(\"www.apple.com\", \"apple.com\", \"example.com\"))",
            manager.toString(),
        )
    }

    // --- validate: not pinned ---

    @Test
    fun validateNotPinned() {
        val manager = standardManager()
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("example.com")) { captured = it }
        assertFalse(handled)
        assertNull(captured)
    }

    @Test
    fun throwingValidateNotPinned() {
        val manager = standardManager()
        assertThrows<CNPinningError.NotPinned> { manager.validate(buildChallenge("example.com")) }
    }

    // --- validate: pinned, but no trust ---

    @Test
    fun validatePinnedNoTrust() {
        val manager = standardManager(failingOsCalls(getServerTrust = { null }))
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("sub.apple.com")) { captured = it }
        assertTrue(handled)
        assertEquals(AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE, captured)
    }

    @Test
    fun throwingValidatePinnedNoTrust() {
        val manager = standardManager(failingOsCalls(getServerTrust = { null }))
        assertEquals(
            AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE,
            manager.validate(buildChallenge("sub.apple.com")),
        )
    }

    // --- validate: pinned, trust present, but no/invalid chain ---

    @Test
    fun validatePinnedTrustNoCertChain() {
        val testServerTrust = TestServerTrust()
        val manager = standardManager(
            failingOsCalls(
                getServerTrust = { testServerTrust },
                getCertificateChain = { trust ->
                    assertSame(testServerTrust, trust)
                    null
                },
            )
        )
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("sub.apple.com")) { captured = it }
        assertTrue(handled)
        assertEquals(AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE, captured)
    }

    @Test
    fun validatePinnedTrustInvalidNamesInCertChain() {
        val testServerTrust = TestServerTrust()
        // Certs are delivered leaf-to-root, so leaf first.
        val certificates = listOf(
            TestCertificate("Leaf Certificate"),
            TestCertificate("Intermediate CA 2"),
            TestCertificate("Intermediate CA 1"),
            TestCertificate("CA Root Certificate"),
        )
        val manager = standardManager(
            failingOsCalls(
                getServerTrust = { testServerTrust },
                getCertificateChain = { certificates },
                getCommonName = { null },
            )
        )
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("sub.apple.com")) { captured = it }
        assertTrue(handled)
        assertEquals(AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE, captured)
    }

    @Test
    fun validatePinnedTrustCertNamesFail() {
        val testServerTrust = TestServerTrust()
        val certificates = listOf(
            TestCertificate("Leaf Certificate"),
            TestCertificate("Intermediate CA 1"),
            TestCertificate("CA Root Certificate"),
        )
        val manager = standardManager(
            failingOsCalls(
                getServerTrust = { testServerTrust },
                getCertificateChain = { certificates },
                getCommonName = { (it as TestCertificate).name },
            )
        )
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("sub.apple.com")) { captured = it }
        assertTrue(handled)
        assertEquals(AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE, captured)
    }

    // --- validate: pinned, trust present, chain matches ---

    private fun matchingManager(): CNPinningManager {
        val testServerTrust = TestServerTrust()
        val certificates = listOf(
            TestCertificate("Leaf Certificate"),
            TestCertificate("Intermediate CA 1"),
            TestCertificate("CA Root Certificate G9"),
        )
        val matchingApple = CNConfiguration(
            includesSubdomains = true,
            chains = listOf(
                CNChain(
                    listOf(
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "CA Root Certificate G"),
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "Intermediate CA "),
                        CNChainLink(LinkType.EXACT, "Leaf Certificate"),
                    )
                )
            ),
        )
        return CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("apple.com" to matchingApple, "www.apple.com" to wwwAppleConfig()),
            osCalls = failingOsCalls(
                getServerTrust = { testServerTrust },
                getCertificateChain = { certificates },
                getCommonName = { (it as TestCertificate).name },
            ),
        )
    }

    @Test
    fun validatePinnedTrustCertNamesPass() {
        val manager = matchingManager()
        var captured: AuthChallengeDisposition? = null
        val handled = manager.validate(buildChallenge("sub.apple.com")) { captured = it }
        assertTrue(handled)
        assertEquals(AuthChallengeDisposition.PERFORM_DEFAULT_HANDLING, captured)
    }

    @Test
    fun throwingValidatePinnedTrustCertNamesPass() {
        val manager = matchingManager()
        assertEquals(
            AuthChallengeDisposition.PERFORM_DEFAULT_HANDLING,
            manager.validate(buildChallenge("sub.apple.com")),
        )
    }
}
