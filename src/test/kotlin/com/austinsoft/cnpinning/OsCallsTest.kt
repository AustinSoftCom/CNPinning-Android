// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.cert.CertificateException

/**
 * The Android counterpart to the Apple `OSCallsTests`.
 *
 * These drive the **default** (real) [OsCalls] implementations and the [RealCNSecTrust] /
 * [RealCNSecCertificate] wrappers offline, using [MockX509Certificate] in place of a real
 * certificate — so the seam's own logic (wrapper round-trip, chain completion, commonName
 * extraction) is covered without a live connection or any real certificates / trust chains. The
 * library's evaluation logic is covered separately in `CNPinningManagerTest` via the mockable
 * [CNSecTrust] / [CNSecCertificate] handles.
 */
class OsCallsTest {

    // --- Real wrappers carry their system value (mirrors Apple's osCallsRealCNSecTrust/Certificate). ---

    @Test
    fun realWrappersHoldTheirSystemValues() {
        val leaf = MockX509Certificate("CN=leaf")
        val root = MockX509Certificate("CN=root")
        assertEquals(listOf(leaf, root), RealCNSecTrust(listOf(leaf, root)).chain)
        assertSame(leaf, RealCNSecCertificate(leaf).certificate)
    }

    // --- Default performDefaultTrust: delegates to the JDK's system trust manager. ---

    @Test
    fun defaultPerformDefaultTrustRunsSystemValidation() {
        // The default implementation runs the platform's standard validation, which rejects an
        // untrusted (mock) certificate — exercising the real systemTrustManager path offline. The
        // exact exception is the platform's, a CertificateException subtype.
        assertThrows<CertificateException> {
            OsCalls().performDefaultTrust(listOf(MockX509Certificate("CN=untrusted")), "RSA")
        }
    }

    // --- Default getServerTrust: pulls the trust out of the challenge. ---

    @Test
    fun getServerTrustReturnsTheChallengeTrust() {
        val trust = TestServerTrust()
        assertSame(trust, OsCalls().getServerTrust(CNChallenge("host", trust)))
    }

    @Test
    fun getServerTrustIsNullWhenChallengeHasNoTrust() {
        assertNull(OsCalls().getServerTrust(CNChallenge("host")))
    }

    // --- Default getCertificateChain: reads the peer chain out of the RealCNSecTrust wrapper. ---

    @Test
    fun getCertificateChainIsNullForAForeignTrust() {
        // A trust handle that is not the library's RealCNSecTrust carries no chain.
        assertNull(OsCalls().getCertificateChain(TestServerTrust()))
    }

    @Test
    fun getCertificateChainWrapsThePresentedChain() {
        // A self-signed leaf (subject == issuer) needs no completion, so the wrapped chain comes back
        // one-for-one as RealCNSecCertificate handles, each with a readable commonName.
        val leaf = MockX509Certificate("CN=leaf.example.com")
        val chain = OsCalls().getCertificateChain(RealCNSecTrust(listOf(leaf)))
        assertNotNull(chain)
        assertEquals(1, chain!!.size)
        assertEquals("leaf.example.com", OsCalls().getCommonName(chain[0]))
    }

    // --- Default getCommonName: reads the X509Certificate out of the RealCNSecCertificate wrapper. ---

    @Test
    fun getCommonNameIsNullForAForeignCertificate() {
        assertNull(OsCalls().getCommonName(TestCertificate("ignored")))
    }

    @Test
    fun getCommonNameExtractsTheCommonName() {
        val certificate = RealCNSecCertificate(MockX509Certificate("CN=austinsoft.com, O=AustinSoft"))
        assertEquals("austinsoft.com", OsCalls().getCommonName(certificate))
    }

    // --- completeChain: appends the trusted root the server omitted (matching SecTrustCopyCertificateChain). ---

    @Test
    fun completeChainLeavesAnEmptyChainEmpty() {
        assertTrue(OsCalls.completeChain(emptyList(), emptyList()).isEmpty())
    }

    @Test
    fun completeChainLeavesASelfSignedChainUnchanged() {
        val root = MockX509Certificate("CN=Root CA") // self-signed: subject == issuer
        assertEquals(listOf(root), OsCalls.completeChain(listOf(root), listOf(root)))
    }

    @Test
    fun completeChainAppendsTheMissingRoot() {
        val rootDn = "CN=Root CA"
        val leaf = MockX509Certificate(subjectDn = "CN=leaf", issuerDn = "CN=Intermediate")
        val intermediate = MockX509Certificate(subjectDn = "CN=Intermediate", issuerDn = rootDn)
        val root = MockX509Certificate(subjectDn = rootDn, issuerDn = rootDn)
        // The server presents leaf + intermediate (root omitted); the anchor store holds the root.
        val completed = OsCalls.completeChain(listOf(leaf, intermediate), listOf(root))
        assertEquals(listOf(leaf, intermediate, root), completed)
    }

    @Test
    fun completeChainStopsWhenTheRootIsNotAnAnchor() {
        val leaf = MockX509Certificate(subjectDn = "CN=leaf", issuerDn = "CN=Intermediate")
        val intermediate = MockX509Certificate(subjectDn = "CN=Intermediate", issuerDn = "CN=Unknown Root")
        // No matching anchor, so the chain is returned exactly as presented.
        assertEquals(
            listOf(leaf, intermediate),
            OsCalls.completeChain(listOf(leaf, intermediate), emptyList()),
        )
    }

    // --- Default verifyHostname: the self-contained SAN/CN matcher (RFC 6125 / RFC 2818). ---

    private fun certWithSans(vararg sans: Pair<Int, String>, subject: String = "CN=ignored") =
        MockX509Certificate(subjectDn = subject, sans = sans.toList())

    @Test
    fun hostnameMatchesExactDnsSan() {
        val cert = certWithSans(SAN_DNS to "www.apple.com")
        assertTrue(OsCalls.hostnameMatches("www.apple.com", cert))
        assertTrue(OsCalls.hostnameMatches("WWW.Apple.COM", cert)) // case-insensitive
        assertTrue(OsCalls.hostnameMatches("www.apple.com.", cert)) // trailing dot
        assertFalse(OsCalls.hostnameMatches("evil.com", cert))
    }

    @Test
    fun hostnameMatchesWildcardDnsSanForExactlyOneLabel() {
        val cert = certWithSans(SAN_DNS to "*.apple.com")
        assertTrue(OsCalls.hostnameMatches("www.apple.com", cert))
        assertFalse(OsCalls.hostnameMatches("apple.com", cert)) // the star needs a label
        assertFalse(OsCalls.hostnameMatches("a.b.apple.com", cert)) // and only one
    }

    @Test
    fun hostnameRejectsTooBroadWildcard() {
        assertFalse(OsCalls.hostnameMatches("foo.com", certWithSans(SAN_DNS to "*.com")))
    }

    @Test
    fun hostnameIgnoresTheCommonName() {
        // commonName is deprecated for host validation, so a certificate whose only matching identity
        // is the CN does not match — a dNSName SAN is required.
        assertFalse(OsCalls.hostnameMatches("legacy.example", MockX509Certificate("CN=legacy.example")))
        // A matching dNSName SAN matches regardless of the CN.
        assertTrue(
            OsCalls.hostnameMatches(
                "legacy.example",
                MockX509Certificate(subjectDn = "CN=other", sans = listOf(SAN_DNS to "legacy.example")),
            ),
        )
    }

    @Test
    fun hostnameMatchesIpAddressSan() {
        val cert = certWithSans(SAN_IP to "192.168.0.1")
        assertTrue(OsCalls.hostnameMatches("192.168.0.1", cert))
        assertFalse(OsCalls.hostnameMatches("192.168.0.2", cert))
        // An IP host is matched only against iPAddress SANs, never DNS SANs or the CN.
        assertFalse(OsCalls.hostnameMatches("10.0.0.1", certWithSans(SAN_DNS to "10.0.0.1")))
    }

    @Test
    fun verifyHostnameThrowsOnMismatchAndPassesOnMatch() {
        val cert = certWithSans(SAN_DNS to "www.apple.com")
        assertThrows<CertificateException> { OsCalls().verifyHostname("evil.com", listOf(cert)) }
        assertDoesNotThrow { OsCalls().verifyHostname("www.apple.com", listOf(cert)) }
    }

    // --- Fail-secure on malformed / missing certificate data. ---

    @Test
    fun verifyHostnameRejectsAnEmptyChain() {
        assertThrows<CertificateException> { OsCalls().verifyHostname("www.apple.com", emptyList()) }
    }

    @Test
    fun hostnameTreatsAnUnparseableSanAsAbsent() {
        // A certificate whose SAN extension can't be parsed is treated as having no SAN — and since
        // the commonName isn't consulted, it simply fails to match (fail-secure), without throwing.
        val cert = MockX509Certificate(subjectDn = "CN=fallback.example", sanThrows = true)
        assertFalse(OsCalls.hostnameMatches("fallback.example", cert))
    }

    @Test
    fun ipAddressMatchSkipsMalformedIpSansWithoutThrowing() {
        // Malformed iPAddress SAN values (a non-literal and a bad IPv6) must neither match nor throw;
        // the one valid entry still matches. The valid entry is last so the bad ones are evaluated.
        val cert = certWithSans(SAN_IP to "not-an-ip", SAN_IP to ":::", SAN_IP to "192.168.0.1")
        assertTrue(OsCalls.hostnameMatches("192.168.0.1", cert))
        assertFalse(OsCalls.hostnameMatches("10.0.0.1", cert))
    }

    @Test
    fun hostnameRejectsEmptyHostOrEmptyPattern() {
        assertFalse(OsCalls.hostnameMatches("", certWithSans(SAN_DNS to "www.apple.com"))) // empty host
        assertFalse(OsCalls.hostnameMatches("www.apple.com", certWithSans(SAN_DNS to ""))) // empty SAN
    }

    @Test
    fun wildcardRejectsAHostWithNoLabelForTheStar() {
        // ".apple.com" ends with the suffix but leaves no label for `*`, so it must not match.
        assertFalse(OsCalls.hostnameMatches(".apple.com", certWithSans(SAN_DNS to "*.apple.com")))
    }

    @Test
    fun hostnameFailsWhenCertificateHasNeitherSanNorCommonName() {
        assertFalse(OsCalls.hostnameMatches("host.example", MockX509Certificate("O=NoCommonName")))
    }

    @Test
    fun malformedIpHostDoesNotMatch() {
        // A host that looks like an IP literal but doesn't parse yields no canonical form → no match.
        assertFalse(OsCalls.hostnameMatches(":::", certWithSans(SAN_IP to "192.168.0.1")))
    }

    @Test
    fun outOfRangeIpv4OctetIsTreatedAsAHostname() {
        // "999.1.1.1" matches the IPv4 shape but the octet is out of range, so it's not an IP literal;
        // it falls through to DNS matching instead.
        assertTrue(OsCalls.hostnameMatches("999.1.1.1", certWithSans(SAN_DNS to "999.1.1.1")))
    }

    @Test
    fun hostnameSkipsMalformedSanEntries() {
        // Entries the platform should never emit — an empty list, a non-Int tag, a non-String value —
        // are skipped without throwing; the one well-formed dNSName still matches.
        val cert = MockX509Certificate(
            subjectDn = "CN=ignored",
            rawSans = listOf(
                emptyList<Any?>(),
                listOf("not-an-int", "x"),
                listOf(SAN_DNS, byteArrayOf(1, 2)),
                listOf(SAN_DNS, "www.apple.com"),
            ),
        )
        assertTrue(OsCalls.hostnameMatches("www.apple.com", cert))
    }

    @Test
    fun completeChainBreaksOnCyclicAnchors() {
        val leaf = MockX509Certificate(subjectDn = "CN=leaf", issuerDn = "CN=X")
        val a = MockX509Certificate(subjectDn = "CN=X", issuerDn = "CN=Y")
        val b = MockX509Certificate(subjectDn = "CN=Y", issuerDn = "CN=X") // issuer points back to A's subject
        // leaf → A → B → A (already seen) → stops instead of looping forever.
        assertEquals(listOf(leaf, a, b), OsCalls.completeChain(listOf(leaf), listOf(a, b)))
    }

    private companion object {
        const val SAN_DNS = 2
        const val SAN_IP = 7
    }
}
