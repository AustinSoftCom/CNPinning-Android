// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager

/**
 * The Android analog of the Apple `URLSession.cnPinningManager` associated-object tests.
 *
 * Apple attaches a [CNPinningManager] to a `URLSession`; Android wires it into TLS through a
 * [CNPinningTrustManager], so the equivalent contract is that the trust manager owns and exposes
 * the [CNPinningManager] it was constructed with, and is a usable [X509ExtendedTrustManager].
 */
class CNPinningTrustManagerTest {

    private fun manager() = CNPinningManager(
        domainConfigurationMap = mapOf(
            "www.apple.com" to CNConfiguration(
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
        )
    )

    @Test
    fun trustManagerExposesItsPinningManager() {
        val pinningManager = manager()
        val trustManager = CNPinningTrustManager(pinningManager)
        assertSame(pinningManager, trustManager.pinningManager)
    }

    @Test
    fun trustManagerIsAnX509ExtendedTrustManager() {
        val trustManager: X509ExtendedTrustManager = CNPinningTrustManager(manager())
        // The system default delegate exposes accepted issuers, which we pass through.
        assertNotNull(trustManager.acceptedIssuers)
    }

    @Test
    fun sslContextCanBeBuilt() {
        val trustManager = CNPinningTrustManager(manager())
        val context = CNPinningTrustManager.sslContext(trustManager)
        assertNotNull(context.socketFactory)
    }

    // --- Default-handling delegation through the OsCalls seam. ---
    //
    // These drive the standard-validation path (the `.performDefaultHandling` analog) without a live
    // socket. The pinning-and-host path is exercised end-to-end by the live test, which is the only
    // place a real peer host is available off an SSLSocket/SSLEngine.

    /** Builds a trust manager whose pinning manager records / drives [performDefaultTrust]. */
    private fun trustManagerWith(
        performDefaultTrust: (List<X509Certificate>, String) -> Unit,
    ): CNPinningTrustManager {
        val pinningManager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = emptyMap(),
            osCalls = failingOsCalls(performDefaultTrust = performDefaultTrust),
        )
        return CNPinningTrustManager(pinningManager)
    }

    @Test
    fun hostlessCheckServerTrustedRunsDefaultHandling() {
        val seen = mutableListOf<String>()
        val trustManager = trustManagerWith { _, authType -> seen.add(authType) }
        trustManager.checkServerTrusted(emptyArray(), "ECDHE_RSA")
        assertEquals(listOf("ECDHE_RSA"), seen)
    }

    @Test
    fun checkServerTrustedPropagatesDefaultHandlingFailure() {
        val trustManager = trustManagerWith { _, _ -> throw CertificateException("untrusted") }
        assertThrows<CertificateException> { trustManager.checkServerTrusted(emptyArray(), "RSA") }
    }

    @Test
    fun clientTrustOverloadsRunDefaultHandling() {
        val seen = mutableListOf<String>()
        val trustManager = trustManagerWith { _, authType -> seen.add(authType) }
        trustManager.checkClientTrusted(emptyArray(), "a")
        trustManager.checkClientTrusted(emptyArray(), "b", null as Socket?)
        trustManager.checkClientTrusted(emptyArray(), "c", null as SSLEngine?)
        assertEquals(listOf("a", "b", "c"), seen)
    }

    @Test
    fun nullHostServerTrustOverloadsSkipPinningButStillValidate() {
        // With no live socket/engine the peer host is null, so pinning is skipped (getServerTrust et
        // al. must NOT be touched — failingOsCalls would throw if they were), yet default handling
        // still runs.
        val seen = mutableListOf<String>()
        val trustManager = trustManagerWith { _, authType -> seen.add(authType) }
        trustManager.checkServerTrusted(emptyArray(), "x", null as Socket?)
        trustManager.checkServerTrusted(emptyArray(), "y", null as SSLEngine?)
        assertEquals(listOf("x", "y"), seen)
    }

    // --- Pinning-and-host path, driven offline via the SSLEngine overload. ---
    //
    // `createSSLEngine(peerHost, port)` gives us a live engine whose `peerHost` is set without any
    // network, so we can exercise `applyPinning` (the path the live test covers) entirely offline.
    // Default validation is stubbed to succeed; the chain is mocked, so only the pinning decision
    // varies between these tests.

    private val pinnedHost = "www.apple.com"

    // A peer chain (leaf-to-root) of self-signed mocks; only the commonName of each matters here.
    private val peerChain: Array<X509Certificate> = arrayOf(
        MockX509Certificate("CN=leaf"),
        MockX509Certificate("CN=intermediate"),
        MockX509Certificate("CN=root"),
    )

    /** Builds a trust manager pinning [pinnedHost] to [chainRootToLeaf], with default trust stubbed to pass. */
    private fun pinningTrustManager(chainRootToLeaf: List<CNChainLink>): CNPinningTrustManager {
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = mapOf(
                pinnedHost to CNConfiguration(includesSubdomains = false, chains = listOf(CNChain(chainRootToLeaf))),
            ),
            // Simulate a trusted chain and a matching hostname; these tests vary only the pin.
            osCalls = OsCalls(performDefaultTrust = { _, _ -> }, verifyHostname = { _, _ -> }),
        )
        return CNPinningTrustManager(manager)
    }

    private fun engineFor(host: String): SSLEngine = SSLContext.getDefault().createSSLEngine(host, 443)

    // A chain whose commonNames (leaf-to-root) are leaf / intermediate / root — declared root-to-leaf.
    private fun matchingChain() = listOf(
        CNChainLink(LinkType.EXACT, "root"),
        CNChainLink(LinkType.EXACT, "intermediate"),
        CNChainLink(LinkType.EXACT, "leaf"),
    )

    @Test
    fun engineServerTrustedPassesWhenPinMatches() {
        val trustManager = pinningTrustManager(matchingChain())
        assertDoesNotThrow { trustManager.checkServerTrusted(peerChain, "RSA", engineFor(pinnedHost)) }
    }

    @Test
    fun engineServerTrustedThrowsWhenPinRejects() {
        val rejectingChain = listOf(
            CNChainLink(LinkType.EXACT, "root"),
            CNChainLink(LinkType.EXACT, "intermediate"),
            CNChainLink(LinkType.EXACT, "WRONG"), // does not match the leaf's commonName
        )
        val trustManager = pinningTrustManager(rejectingChain)
        assertThrows<CertificateException> {
            trustManager.checkServerTrusted(peerChain, "RSA", engineFor(pinnedHost))
        }
    }

    @Test
    fun engineServerTrustedSkipsPinningForUnpinnedHost() {
        // The engine's peer host is not pinned, so applyPinning swallows NotPinned and returns;
        // default handling still ran (it would have thrown otherwise).
        val trustManager = pinningTrustManager(matchingChain())
        assertDoesNotThrow {
            trustManager.checkServerTrusted(peerChain, "RSA", engineFor("not-pinned.example.com"))
        }
    }

    @Test
    fun engineServerTrustedRunsHostnameVerificationAndAbortsOnMismatch() {
        // Hostname verification runs through the OsCalls seam for every connection with a peer host,
        // even an unpinned one, and a mismatch aborts the handshake.
        var seenHost: String? = null
        val manager = CNPinningManager(
            domainOrder = null,
            domainConfigurationMap = emptyMap(), // not pinned — hostname is still verified
            osCalls = OsCalls(
                performDefaultTrust = { _, _ -> },
                verifyHostname = { host, _ -> seenHost = host; throw CertificateException("wrong host") },
            ),
        )
        val trustManager = CNPinningTrustManager(manager)
        assertThrows<CertificateException> {
            trustManager.checkServerTrusted(peerChain, "RSA", engineFor("www.apple.com"))
        }
        assertEquals("www.apple.com", seenHost)
    }
}
