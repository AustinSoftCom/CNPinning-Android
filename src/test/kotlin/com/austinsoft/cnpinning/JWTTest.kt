// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * Ports the Apple `JWTTests`. Where the Swift suite checks the mapping to `SecKeyAlgorithm`, this
 * checks the JCA `Signature` algorithm name; everything else is a faithful translation.
 */
class JWTTest {

    @Test
    fun jwtAlgorithmInfo() {
        for (alg in JWTAlgorithm.entries) {
            // The raw values round-trip through fromRawValue.
            assertEquals(alg, JWTAlgorithm.fromRawValue(alg.raw))
        }

        assertEquals("SHA256withRSA", JWTAlgorithm.RS256.jcaSignatureAlgorithm)
        assertEquals("SHA384withRSA", JWTAlgorithm.RS384.jcaSignatureAlgorithm)
        assertEquals("SHA512withRSA", JWTAlgorithm.RS512.jcaSignatureAlgorithm)
        assertEquals("SHA256withECDSA", JWTAlgorithm.ES256.jcaSignatureAlgorithm)
        assertEquals("SHA384withECDSA", JWTAlgorithm.ES384.jcaSignatureAlgorithm)
        assertEquals("SHA512withECDSA", JWTAlgorithm.ES512.jcaSignatureAlgorithm)
        assertEquals("RSASSA-PSS", JWTAlgorithm.PS256.jcaSignatureAlgorithm)
        assertEquals("RSASSA-PSS", JWTAlgorithm.PS384.jcaSignatureAlgorithm)
        assertEquals("RSASSA-PSS", JWTAlgorithm.PS512.jcaSignatureAlgorithm)

        // The PS family carries PSS parameters; the others do not.
        for (alg in listOf(JWTAlgorithm.PS256, JWTAlgorithm.PS384, JWTAlgorithm.PS512)) {
            assertNotNull(alg.pssParameterSpec)
        }
        for (alg in listOf(JWTAlgorithm.RS256, JWTAlgorithm.ES256)) {
            assertNull(alg.pssParameterSpec)
        }

        assertEquals("RSA", JWTAlgorithm.RS256.secKeyType)
        assertEquals("RSA", JWTAlgorithm.PS512.secKeyType)
        assertEquals("EC", JWTAlgorithm.ES256.secKeyType)
        assertEquals("EC", JWTAlgorithm.ES512.secKeyType)

        assertEquals(2048, JWTAlgorithm.RS256.secKeyLen)
        assertEquals(3072, JWTAlgorithm.RS384.secKeyLen)
        assertEquals(4096, JWTAlgorithm.RS512.secKeyLen)
        assertEquals(256, JWTAlgorithm.ES256.secKeyLen)
        assertEquals(384, JWTAlgorithm.ES384.secKeyLen)
        assertEquals(521, JWTAlgorithm.ES512.secKeyLen)
        assertEquals(2048, JWTAlgorithm.PS256.secKeyLen)
        assertEquals(3072, JWTAlgorithm.PS384.secKeyLen)
        assertEquals(4096, JWTAlgorithm.PS512.secKeyLen)
    }

    @Test
    fun jwtDecodingOutgoing() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val jwt = JWT.signing(JWTAlgorithm.RS256, "Hello, world!".toByteArray(), keypair.private)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtDecodingNonAscii() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val jwt = JWT.from("🤞.2.3".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtDecodingNotEnoughParts() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val jwt = JWT.from("1.2".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtDecodingTooManyParts() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val jwt = JWT.from("1.2.3.4".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtDecodingNotJwtHeader() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val part1 = base64UrlEncode("1".toByteArray())
        val part3 = base64UrlEncode("3".toByteArray())
        val jwt = JWT.from("$part1..$part3".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtDecodingOnlyJwtHeader() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val part1 = base64UrlEncode(Json.stringify(JWTHeader(JWTAlgorithm.RS256).toJson()).toByteArray())
        val part3 = base64UrlEncode("3".toByteArray())
        val jwt = JWT.from("$part1..$part3".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.validatedPayload)
    }

    @Test
    fun jwtRoundTrip() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val data = "Hello, world!".toByteArray()
        val encoded = JWT.signing(JWTAlgorithm.RS256, data, keypair.private).encoded
        assertNotNull(encoded)

        val outData = JWT.from(encoded!!, verifiedWith = keypair.public).validatedPayload
        assertNotNull(outData)
        assertArrayEquals(data, outData)
    }

    @Test
    fun jwtRoundTripEcdsa() {
        // ES256 uses the DER/X9.62 signature encoding on both platforms, so a round trip succeeds.
        val keypair = generateTestKeypair(JWTAlgorithm.ES256)
        val data = "Hello, world!".toByteArray()
        val encoded = JWT.signing(JWTAlgorithm.ES256, data, keypair.private).encoded
        assertNotNull(encoded)
        assertArrayEquals(data, JWT.from(encoded!!, verifiedWith = keypair.public).validatedPayload)
    }

    @Test
    fun jwtEncodingIncoming() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val jwt = JWT.from("Hello, world!".toByteArray(), verifiedWith = keypair.public)
        assertNull(jwt.encoded)
    }

    @Test
    fun jwtDecodingBadIncoming() {
        val keypair = generateTestKeypair(JWTAlgorithm.RS256)
        val encoded = JWT.signing(JWTAlgorithm.RS256, "Hello, world!".toByteArray(), keypair.private).encoded!!
        val parts = String(encoded, Charsets.UTF_8).split(".").toMutableList()
        parts[2] = "notbase64"
        val bad = parts.joinToString(".").toByteArray()
        assertNull(JWT.from(bad, verifiedWith = keypair.public).validatedPayload)
    }

    @Test
    fun jwtEncodingBadKey() {
        // Signing under RS256 with an EC private key fails, so encoded is null (mirrors the Swift
        // test that hands the RSA algorithm a mismatched key).
        val ecKeypair = generateTestKeypair(JWTAlgorithm.ES256)
        val jwt = JWT.signing(JWTAlgorithm.RS256, "Hello, world!".toByteArray(), ecKeypair.private)
        assertNull(jwt.encoded)
    }

    @Test
    fun invalidJwtAlgorithm() {
        assertThrows<JWTError.InvalidAlgorithm> { JWTAlgorithm.fromRawValue("badAlgorithnValue") }
    }

    @Test
    fun validJwtAlgorithms() {
        for (name in listOf("rs256", "rs384", "rs512", "es256", "es384", "es512", "ps256", "ps384", "ps512")) {
            JWTAlgorithm.fromRawValue(name)
        }
    }

    @Test
    fun invalidJwtHeader() {
        val badHeader = linkedMapOf<String, Any?>("alg" to "rs256", "typ" to "BAD!")
        assertThrows<JWTError.InvalidType> { JWTHeader.fromJson(badHeader) }
    }

    @Test
    fun jwtHeaderFromJsonRejectsMalformed() {
        // A non-object header is not a valid JWT header.
        assertThrows<JWTError.InvalidType> { JWTHeader.fromJson("not a map") }
        // Missing alg / typ.
        assertThrows<JWTError.InvalidAlgorithm> { JWTHeader.fromJson(mapOf("typ" to "JWT")) }
        assertThrows<JWTError.InvalidType> { JWTHeader.fromJson(mapOf("alg" to "rs256")) }
        // Unknown algorithm.
        assertThrows<JWTError.InvalidAlgorithm> {
            JWTHeader.fromJson(mapOf("alg" to "none", "typ" to "JWT"))
        }
    }

    @Test
    fun jwtHeaderRoundTrip() {
        val header = JWTHeader(JWTAlgorithm.RS256)
        assertEquals(header, JWTHeader.fromJson(header.toJson()))
    }
}
