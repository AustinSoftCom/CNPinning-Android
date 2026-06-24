// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.Base64

/**
 * A minimal JWS (JSON Web Signature) implementation, mirroring the Swift `JWT` enum.
 *
 * It models the two directions the library needs:
 *  - [Incoming] — a received, compact-serialized JWS whose signature is verified against a public
 *    key ([validatedPayload]); used by [CNPinningManager.applyEnterprisePolicy].
 *  - [Outgoing] — a payload to be signed with a private key into a compact JWS ([encoded]); used by
 *    the tests to produce signed enterprise policies, mirroring the Apple tests.
 *
 * The verifier reads the algorithm from the JWS header (not from the construction site), exactly as
 * the Apple implementation does. Both directions are total: any failure (non-ASCII input, wrong
 * number of segments, bad base64url, an unparseable/incorrectly-typed header, a key that does not
 * match the algorithm, or a failed signature check) yields `null` rather than throwing.
 */
internal sealed class JWT {
    /** A received JWS to be verified against [publicKey]. */
    class Incoming(val data: ByteArray, val publicKey: PublicKey) : JWT()

    /** A [payload] to be signed with [privateKey] under [alg]. */
    class Outgoing(val alg: JWTAlgorithm, val payload: ByteArray, val privateKey: PrivateKey) : JWT()

    /**
     * The verified payload bytes for an [Incoming] JWS, or `null` when verification fails (or this
     * is an [Outgoing] JWT). Mirrors the Swift `validatedPayload`.
     */
    val validatedPayload: ByteArray?
        get() {
            val incoming = this as? Incoming ?: return null

            // JWS is ASCII-safe by definition; reject anything that isn't pure ASCII.
            if (incoming.data.any { it < 0 }) return null
            val jwsString = String(incoming.data, Charsets.US_ASCII)

            val parts = jwsString.split(".")
            if (parts.size != 3) return null

            val (headerB64, payloadB64, signatureB64) = parts

            val headerData = base64UrlDecode(headerB64) ?: return null
            val payloadData = base64UrlDecode(payloadB64) ?: return null
            val signatureData = base64UrlDecode(signatureB64) ?: return null

            val header = try {
                JWTHeader.fromJson(Json.parse(String(headerData, Charsets.UTF_8)))
            } catch (_: Exception) {
                return null
            }

            val message = "$headerB64.$payloadB64".toByteArray(Charsets.UTF_8)
            val isValid = verify(header.alg, incoming.publicKey, message, signatureData)
            return if (isValid) payloadData else null
        }

    /**
     * The compact-serialized, signed JWS bytes for an [Outgoing] JWT, or `null` when signing fails
     * (or this is an [Incoming] JWT). Mirrors the Swift `encoded`.
     */
    val encoded: ByteArray?
        get() {
            val outgoing = this as? Outgoing ?: return null

            val payloadB64 = base64UrlEncode(outgoing.payload)
            val header = JWTHeader(outgoing.alg)
            val headerB64 = base64UrlEncode(Json.stringify(header.toJson()).toByteArray(Charsets.UTF_8))
            val message = "$headerB64.$payloadB64".toByteArray(Charsets.UTF_8)

            val signature = sign(outgoing.alg, outgoing.privateKey, message) ?: return null
            return "$headerB64.$payloadB64.${base64UrlEncode(signature)}".toByteArray(Charsets.UTF_8)
        }

    companion object {
        /** Builds an [Incoming] JWS to be verified with [verifiedWith]. Mirrors `init(from:verifiedWith:)`. */
        fun from(data: ByteArray, verifiedWith: PublicKey): JWT = Incoming(data, verifiedWith)

        /** Builds an [Outgoing] JWT to be signed with [signedWith]. Mirrors `init(alg:payload:signedWith:)`. */
        fun signing(alg: JWTAlgorithm, payload: ByteArray, signedWith: PrivateKey): JWT =
            Outgoing(alg, payload, signedWith)

        private fun signatureInstance(alg: JWTAlgorithm): Signature {
            val signature = Signature.getInstance(alg.jcaSignatureAlgorithm)
            alg.pssParameterSpec?.let { signature.setParameter(it) }
            return signature
        }

        private fun verify(alg: JWTAlgorithm, key: PublicKey, message: ByteArray, signature: ByteArray): Boolean =
            try {
                signatureInstance(alg).run {
                    initVerify(key)
                    update(message)
                    verify(signature)
                }
            } catch (_: Exception) {
                false
            }

        private fun sign(alg: JWTAlgorithm, key: PrivateKey, message: ByteArray): ByteArray? =
            try {
                signatureInstance(alg).run {
                    initSign(key)
                    update(message)
                    sign()
                }
            } catch (_: Exception) {
                null
            }
    }
}

/**
 * Decodes a base64url string (RFC 7515 §2: `-`/`_` alphabet, padding omitted) into bytes, or `null`
 * when the input is not valid base64url. Mirrors the Swift `Data(base64URLEncoded:)`.
 */
internal fun base64UrlDecode(string: String): ByteArray? {
    val base64 = StringBuilder(string.replace('-', '+').replace('_', '/'))
    while (base64.length % 4 != 0) base64.append('=')
    return try {
        Base64.getDecoder().decode(base64.toString())
    } catch (_: IllegalArgumentException) {
        null
    }
}

/**
 * Encodes [data] as a base64url string (RFC 7515 §2: `-`/`_` alphabet, padding omitted). Mirrors the
 * Swift `base64URLEncodedString`.
 */
internal fun base64UrlEncode(data: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(data)
