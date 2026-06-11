// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import javax.security.auth.x500.X500Principal

/**
 * Tests for the cross-platform commonName extraction (the analog of `SecCertificateCopyCommonName`).
 * These exercise the RFC 2253 parsing directly, without needing a real certificate.
 */
class CommonNameTest {

    @Test
    fun extractsCommonName() {
        val principal = X500Principal("CN=www.apple.com, O=Apple Inc., C=US")
        assertEquals("www.apple.com", OsCalls.commonName(principal))
    }

    @Test
    fun extractsCommonNameRegardlessOfPosition() {
        val principal = X500Principal("O=Apple Inc., C=US, CN=austinsoft.com")
        assertEquals("austinsoft.com", OsCalls.commonName(principal))
    }

    @Test
    fun unescapesCommaInCommonName() {
        // The comma in the CN value is escaped, so it must not be treated as an RDN separator.
        val principal = X500Principal("CN=Comma\\, Inc, O=Example")
        assertEquals("Comma, Inc", OsCalls.commonName(principal))
    }

    @Test
    fun returnsNullWhenNoCommonName() {
        val principal = X500Principal("O=Apple Inc., C=US")
        assertNull(OsCalls.commonName(principal))
    }

    // The raw-string overload exercises RFC 2253 edge forms directly — including ones a real
    // X500Principal never emits — so the parser's branches can all be driven.

    @Test
    fun stopsAtAMultiValuedRdnSeparator() {
        // '+' joins attributes of one RDN; the CN value ends there, just like at a ','.
        assertEquals("a", OsCalls.commonName("CN=a+OU=b"))
    }

    @Test
    fun returnsNullForAnAttributeWithNoEquals() {
        assertNull(OsCalls.commonName("novalue"))
    }

    @Test
    fun keepsATrailingBackslash() {
        // A backslash with no following character is not an escape, so it is kept verbatim.
        assertEquals("ab\\", OsCalls.commonName("CN=ab\\"))
    }
}
