// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Principal
import java.security.PublicKey
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Generates an ephemeral keypair suitable for signing/verifying a JWS with [alg], mirroring the
 * Apple tests' `generateTestKeypair(alg:)`. The key algorithm and size come from [JWTAlgorithm]
 * (`RSA` for the `RS*`/`PS*` families, `EC` on the matching NIST curve for the `ES*` family).
 */
internal fun generateTestKeypair(alg: JWTAlgorithm): KeyPair {
    val generator = KeyPairGenerator.getInstance(alg.secKeyType)
    if (alg.secKeyType == "EC") {
        val curve = when (alg.secKeyLen) {
            256 -> "secp256r1"
            384 -> "secp384r1"
            else -> "secp521r1"
        }
        generator.initialize(ECGenParameterSpec(curve))
    } else {
        generator.initialize(alg.secKeyLen)
    }
    return generator.generateKeyPair()
}

/**
 * Mirrors the Apple tests' convention of constructing an [OsCalls] where every seam that the
 * test does **not** expect to be touched is wired to fail (the Swift tests use `#expect(Bool(false))`
 * inside those closures). Any seam left as `null` defaults to one that fails if invoked.
 */
internal fun failingOsCalls(
    performDefaultTrust: ((List<X509Certificate>, String) -> Unit)? = null,
    verifyHostname: ((String, List<X509Certificate>) -> Unit)? = null,
    getServerTrust: ((CNChallenge) -> CNSecTrust?)? = null,
    getCertificateChain: ((CNSecTrust) -> List<CNSecCertificate>?)? = null,
    getCommonName: ((CNSecCertificate) -> String?)? = null,
): OsCalls = OsCalls(
    performDefaultTrust = performDefaultTrust ?: { _, _ -> failNotCalled("performDefaultTrust") },
    verifyHostname = verifyHostname ?: { _, _ -> failNotCalled("verifyHostname") },
    getServerTrust = getServerTrust ?: { failNotCalled("getServerTrust") },
    getCertificateChain = getCertificateChain ?: { failNotCalled("getCertificateChain") },
    getCommonName = getCommonName ?: { failNotCalled("getCommonName") },
)

private fun failNotCalled(name: String): Nothing =
    throw AssertionError("$name should not have been called")

/** Builds a host-only challenge; the server trust is supplied via the injected [OsCalls] in tests. */
fun buildChallenge(host: String): CNChallenge = CNChallenge(host)

/** A mock server trust, mirroring the Swift `TestServerTrust`. */
internal class TestServerTrust : CNSecTrust()

/** A mock certificate carrying a commonName, mirroring the Swift `TestCertificate`. */
internal class TestCertificate(val name: String) : CNSecCertificate()

/**
 * A mock [X509Certificate] that exposes only the two fields the library actually reads — the subject
 * and issuer principals — so the *default* [OsCalls] path (chain completion and commonName
 * extraction) can be exercised offline, without generating real certificates or trust chains.
 *
 * Every other method is an inert stub; the library never calls them. A certificate defaults to being
 * self-signed (issuer == subject).
 */
class MockX509Certificate(
    private val subject: X500Principal,
    private val issuer: X500Principal = subject,
    private val sans: List<Pair<Int, String>> = emptyList(),
    private val sanThrows: Boolean = false,
    // Raw SAN entries for driving the malformed-data paths (a non-Int tag, a non-String value, an
    // empty entry) that well-formed [sans] can't produce. Takes precedence over [sans] when set.
    private val rawSans: Collection<List<*>>? = null,
) : X509Certificate() {
    constructor(
        subjectDn: String,
        issuerDn: String = subjectDn,
        sans: List<Pair<Int, String>> = emptyList(),
        sanThrows: Boolean = false,
        rawSans: Collection<List<*>>? = null,
    ) : this(X500Principal(subjectDn), X500Principal(issuerDn), sans, sanThrows, rawSans)

    override fun getSubjectX500Principal(): X500Principal = subject
    override fun getIssuerX500Principal(): X500Principal = issuer

    // SubjectAltName entries as the platform exposes them: [Int tag, String value], tag 2 = dNSName,
    // 7 = iPAddress. Returns null (not empty) when there are none, matching a SAN-less certificate.
    // With [sanThrows] it raises CertificateParsingException, modeling a malformed SAN extension.
    override fun getSubjectAlternativeNames(): Collection<List<*>>? {
        if (sanThrows) throw CertificateParsingException("malformed subjectAltName")
        rawSans?.let { return it }
        return sans.takeIf { it.isNotEmpty() }?.map { listOf(it.first, it.second) }
    }

    // `java.security.cert.Certificate.equals`/`hashCode` are defined on the *encoded* form, and
    // `OsCalls.completeChain` relies on that (its `seen` set dedupes by certificate identity-via-
    // encoding). Real certificates have distinct encodings; a mock must too, or distinct mocks would
    // collapse into one. Derive a distinct, stable encoding from the subject + issuer.
    override fun getEncoded(): ByteArray = "$subject|$issuer".toByteArray()

    // --- Inert stubs (never exercised by the library). ---
    override fun getSubjectDN(): Principal = subject
    override fun getIssuerDN(): Principal = issuer
    // A harmless dummy so platform trust evaluation (which reads the public key) doesn't blow up with
    // an unexpected exception type while exercising the default OsCalls path.
    override fun getPublicKey(): PublicKey = object : PublicKey {
        override fun getAlgorithm(): String = "RSA"
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = ByteArray(0)
    }
    override fun toString(): String = "MockX509Certificate(subject=$subject, issuer=$issuer)"
    override fun verify(key: PublicKey?) {}
    override fun verify(key: PublicKey?, sigProvider: String?) {}
    override fun checkValidity() {}
    override fun checkValidity(date: Date?) {}
    override fun getVersion(): Int = 3
    override fun getSerialNumber(): BigInteger = BigInteger.ONE
    override fun getNotBefore(): Date = Date(0)
    override fun getNotAfter(): Date = Date(Long.MAX_VALUE)
    override fun getTBSCertificate(): ByteArray = ByteArray(0)
    override fun getSignature(): ByteArray = ByteArray(0)
    override fun getSigAlgName(): String = "none"
    override fun getSigAlgOID(): String = "0.0"
    override fun getSigAlgParams(): ByteArray? = null
    override fun getIssuerUniqueID(): BooleanArray? = null
    override fun getSubjectUniqueID(): BooleanArray? = null
    override fun getKeyUsage(): BooleanArray? = null
    override fun getBasicConstraints(): Int = -1
    override fun hasUnsupportedCriticalExtension(): Boolean = false
    override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getExtensionValue(oid: String?): ByteArray? = null
}
