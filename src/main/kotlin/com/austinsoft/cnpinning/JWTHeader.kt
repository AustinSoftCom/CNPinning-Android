// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/**
 * Errors raised while parsing or validating a JWT/JWS header.
 *
 * Mirrors the Swift `JWTError` enum.
 */
sealed class JWTError(message: String) : Exception(message) {
    /** The `alg` header value is not one of the supported [JWTAlgorithm] values. */
    data object InvalidAlgorithm : JWTError("Invalid JWT algorithm")

    /** The `typ` header value is not `"JWT"`. */
    data object InvalidType : JWTError("Invalid JWT type")
}

/**
 * The set of JWS signature algorithms this library supports, mirroring the Swift `JWTAlgorithm`.
 *
 * As on Apple, the symmetric `HS*` family and the `none` algorithm are deliberately unsupported:
 * an enterprise pinning policy is only meaningful when signed with a key the client cannot forge.
 *
 * Where the Apple side maps each algorithm to a `SecKeyAlgorithm`, the Kotlin port maps it to the
 * equivalent JCA `Signature` algorithm name (and, for the PSS family, the matching
 * [PSSParameterSpec]). The ECDSA algorithms use the ASN.1/DER (X9.62) signature encoding — which is
 * what both Apple's `ecdsaSignatureMessageX962SHA*` and Java's `SHA*withECDSA` produce and expect —
 * so a policy signed for one platform verifies on the other.
 *
 * [secKeyType] and [secKeyLen] mirror the Apple `secKeyType`/`secKeyLen`: the JCA key-algorithm
 * name (`"RSA"` / `"EC"`) and the key size in bits, used by the test helpers to generate keypairs.
 */
enum class JWTAlgorithm(val raw: String) {
    RS256("rs256"),
    RS384("rs384"),
    RS512("rs512"),
    ES256("es256"),
    ES384("es384"),
    ES512("es512"),
    PS256("ps256"),
    PS384("ps384"),
    PS512("ps512");

    /** The JCA `Signature` algorithm name used to sign/verify with this algorithm. */
    val jcaSignatureAlgorithm: String
        get() = when (this) {
            RS256 -> "SHA256withRSA"
            RS384 -> "SHA384withRSA"
            RS512 -> "SHA512withRSA"
            ES256 -> "SHA256withECDSA"
            ES384 -> "SHA384withECDSA"
            ES512 -> "SHA512withECDSA"
            PS256, PS384, PS512 -> "RSASSA-PSS"
        }

    /**
     * The PSS parameters to apply to the `Signature` for the `PS*` family, or `null` for the
     * RSA-PKCS1 and ECDSA families (whose algorithm name fully specifies the scheme). The salt
     * length equals the digest length, matching the JWS PSS convention (and Apple's
     * `rsaSignatureMessagePSSSHA*`).
     */
    val pssParameterSpec: PSSParameterSpec?
        get() = when (this) {
            PS256 -> PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
            PS384 -> PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1)
            PS512 -> PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)
            else -> null
        }

    /** The JCA key-algorithm name for keys used with this signature algorithm. */
    val secKeyType: String
        get() = when (this) {
            RS256, RS384, RS512, PS256, PS384, PS512 -> "RSA"
            ES256, ES384, ES512 -> "EC"
        }

    /** The key size in bits for this algorithm. */
    val secKeyLen: Int
        get() = when (this) {
            RS256, PS256 -> 2048
            RS384, PS384 -> 3072
            RS512, PS512 -> 4096
            ES256 -> 256
            ES384 -> 384
            ES512 -> 521 // Yes, this is not a typo.
        }

    companion object {
        /**
         * Returns the [JWTAlgorithm] whose [raw] value equals [rawValue], throwing
         * [JWTError.InvalidAlgorithm] when none match. Mirrors Swift's `init(fromRawValue:)`.
         */
        @Throws(JWTError::class)
        fun fromRawValue(rawValue: String): JWTAlgorithm =
            entries.firstOrNull { it.raw == rawValue.lowercase() } ?: throw JWTError.InvalidAlgorithm
    }
}

/**
 * A JWS protected header: the signing algorithm and the token type.
 *
 * Mirrors the Swift `JWTHeader` struct. Construction always sets [typ] to `"JWT"`, and decoding
 * rejects any other type with [JWTError.InvalidType].
 */
data class JWTHeader(val alg: JWTAlgorithm, val typ: String = "JWT") {

    /** Encodes this header to the untyped JSON object model used by [Json]. */
    fun toJson(): Map<String, Any?> = linkedMapOf("alg" to alg.raw, "typ" to typ)

    companion object {
        /**
         * Decodes a [JWTHeader] from the untyped JSON object model produced by [Json.parse].
         *
         * Mirrors the Swift `init(from:)`: the `alg` must name a supported [JWTAlgorithm]
         * ([JWTError.InvalidAlgorithm]) and `typ` must be exactly `"JWT"` ([JWTError.InvalidType]).
         *
         * @throws JWTError if the header is malformed.
         */
        @Throws(JWTError::class)
        fun fromJson(value: Any?): JWTHeader {
            val map = value as? Map<*, *> ?: throw JWTError.InvalidType
            val algString = map["alg"] as? String ?: throw JWTError.InvalidAlgorithm
            val typ = map["typ"] as? String ?: throw JWTError.InvalidType
            val alg = JWTAlgorithm.fromRawValue(algString)
            if (typ != "JWT") throw JWTError.InvalidType
            return JWTHeader(alg, typ)
        }
    }
}
