// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.PrivateKey
import java.time.Instant

/** Ports the Apple `CNPinning1_2Tests` (enterprise pinning). */
class CNPinning12Test {

    private val alg = JWTAlgorithm.ES256

    private fun chain(authority: String) = CNChain(
        listOf(
            CNChainLink(LinkType.EXACT, authority),
            CNChainLink(LinkType.EXACT, "Certificate Intermediate 1"),
            CNChainLink(LinkType.EXACT, "Certificate Intermediate 2"),
            CNChainLink(LinkType.SUFFIX, ".example.com"),
        ),
    )

    private fun appConfig(authority: String = "Certificate Authority Name") =
        CNConfiguration(includesSubdomains = true, chains = listOf(chain(authority)))

    // The policy's validity window is [1_000_000, 2_000_000]; WITHIN_WINDOW is an instant inside it.
    private val withinWindow = Instant.ofEpochSecond(1_500_000)

    private fun wildcardPolicy(authority: String = "Certificate Authority Name") = CNEnterprisePolicy(
        issuedAt = Instant.ofEpochSecond(1_000_000),
        expirationDate = Instant.ofEpochSecond(2_000_000),
        configuration = mapOf("*" to CNEnterpriseConfiguration(listOf(chain(authority)))),
    )

    private fun signedPolicy(policy: CNEnterprisePolicy, key: PrivateKey): ByteArray =
        JWT.signing(alg, Json.stringify(policy.toJson()).toByteArray(), key).encoded!!

    @Test
    fun newInitServerNameAndSecKey() {
        val keypair = generateTestKeypair(alg)
        val configuration = mapOf(
            "CNPinningManager" to mapOf(
                "PinnedDomains" to mapOf(
                    "www.apple.com" to mapOf(
                        "includesSubdomains" to false,
                        "chainSet" to listOf(
                            listOf(
                                mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                                mapOf("type" to "exact", "value" to "www.apple.com"),
                            ),
                        ),
                    ),
                ),
            ),
        )
        val manager = CNPinningManager.fromConfiguration(
            configuration,
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        assertEquals(1, manager.domainConfigurationMap.size)
        assertEquals("auth.example.com", manager.authenticationHost)
        assertEquals(keypair.public, manager.policySigningKey)
        assertNull(manager.currentEnterprisePolicy())
    }

    @Test
    fun newInitServerNameSecKeyConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf("www.apple.com" to appConfig()),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        assertEquals(1, manager.domainConfigurationMap.size)
        assertEquals("auth.example.com", manager.authenticationHost)
        assertEquals(keypair.public, manager.policySigningKey)
        assertNull(manager.currentEnterprisePolicy())
    }

    @Test
    fun initializeEnterpriseConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        assertNull(manager.currentEnterprisePolicy())

        val policy = wildcardPolicy()
        manager.applyEnterprisePolicy(signedPolicy(policy, keypair.private))
        assertEquals(policy, manager.currentEnterprisePolicy())
    }

    @Test
    fun doubleApplyEnterpriseConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        val signed = signedPolicy(wildcardPolicy(), keypair.private)
        manager.applyEnterprisePolicy(signed)
        assertThrows<CNPinningError.ExistingEnterpriseConfiguration> {
            manager.applyEnterprisePolicy(signed)
        }
    }

    @Test
    fun signOutEnterpriseConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy(), keypair.private))
        assertNotNull(manager.currentEnterprisePolicy())
        manager.signOut()
        assertNull(manager.currentEnterprisePolicy())
    }

    @Test
    fun enterprisePolicyDates() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        // No policy yet → both accessors are null.
        assertNull(manager.enterprisePolicyIssuedAt)
        assertNull(manager.enterprisePolicyExpiry)

        manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy(), keypair.private))
        assertEquals(Instant.ofEpochSecond(1_000_000), manager.enterprisePolicyIssuedAt)
        assertEquals(Instant.ofEpochSecond(2_000_000), manager.enterprisePolicyExpiry)

        // After signing out they revert to null.
        manager.signOut()
        assertNull(manager.enterprisePolicyIssuedAt)
        assertNull(manager.enterprisePolicyExpiry)
    }

    @Test
    fun initializeEnterpriseBasic() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf("example.com" to appConfig()),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        assertNull(manager.currentEnterprisePolicy())
    }

    @Test
    fun refreshNoEnterpriseConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        assertThrows<CNPinningError.MissingEnterpriseConfiguration> {
            manager.refreshEnterprisePolicy(signedPolicy(wildcardPolicy(), keypair.private))
        }
    }

    @Test
    fun applyRefreshEnterpriseConfiguration() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = emptyMap(),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        val signed = signedPolicy(wildcardPolicy(), keypair.private)
        manager.applyEnterprisePolicy(signed)
        manager.refreshEnterprisePolicy(signed)
    }

    @Test
    fun applyNoEnterpriseConfiguration() {
        // No authenticationHost/policySigningKey, so the manager is not configured for enterprise use.
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(domainConfigurationMap = mapOf("example.com" to appConfig()))
        assertNull(manager.currentEnterprisePolicy())
        assertThrows<CNPinningError.EnterpriseNotConfigured> {
            manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy(), keypair.private))
        }
    }

    @Test
    fun processWithEnterprise() {
        val keypair = generateTestKeypair(alg)
        // A fixed clock inside the policy's validity window keeps the test deterministic.
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("www.example.com" to appConfig()),
            osCalls = OsCalls(now = { withinWindow }),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy("Enterprise Authority Name"), keypair.private))

        val result = manager.getConfiguration("www.example.com")
        assertEquals(2, result.size)
        assertTrue(result[0] is CNEnterpriseConfiguration)
        assertTrue(result[1] is CNConfiguration)
    }

    @Test
    fun processWithExpiredEnterprise() {
        val keypair = generateTestKeypair(alg)
        // A clock past the policy's expiration: the enterprise configuration is ignored.
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("www.example.com" to appConfig()),
            osCalls = OsCalls(now = { Instant.ofEpochSecond(2_000_001) }),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy("Enterprise Authority Name"), keypair.private))
        // The policy is still applied (the accessors report it), but it no longer contributes mappings.
        assertNotNull(manager.currentEnterprisePolicy())

        val result = manager.getConfiguration("www.example.com")
        assertEquals(1, result.size)
        assertTrue(result[0] is CNConfiguration)
    }

    @Test
    fun processAuthHostWithEnterprise() {
        val keypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf("auth.example.com" to appConfig()),
            osCalls = OsCalls(now = { withinWindow }),
            authenticationHost = "auth.example.com",
            policySigningKey = keypair.public,
        )
        manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy("Enterprise Authority Name"), keypair.private))

        val result = manager.getConfiguration("auth.example.com")
        assertEquals(1, result.size)
        assertTrue(result[0] is CNConfiguration)
    }

    @Test
    fun processIncorrectKeyWithEnterprise() {
        // The manager verifies against a different public key than the one that signed the policy,
        // so verification fails (the analog of Apple's "sign and verify with the same private key").
        val signingKeypair = generateTestKeypair(alg)
        val wrongKeypair = generateTestKeypair(alg)
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf("auth.example.com" to appConfig()),
            authenticationHost = "auth.example.com",
            policySigningKey = wrongKeypair.public,
        )
        assertThrows<CNPinningError.InvalidJWSFormat> {
            manager.applyEnterprisePolicy(signedPolicy(wildcardPolicy("Enterprise Authority Name"), signingKeypair.private))
        }
    }
}
