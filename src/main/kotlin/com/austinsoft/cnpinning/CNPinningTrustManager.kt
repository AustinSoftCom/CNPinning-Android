// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager

/**
 * The platform integration point for commonName pinning.
 *
 * On Apple the [CNPinningManager] is attached to a `URLSession` (via an associated object) and a
 * `URLSessionDelegate` forwards each `URLAuthenticationChallenge` to it. Android/OkHttp/`HttpsURLConnection`
 * instead validate trust through an [X509TrustManager], so the idiomatic analog is this
 * [X509ExtendedTrustManager]:
 *
 *  1. it first runs the platform's standard trust evaluation (the equivalent of
 *     `performDefaultHandling` — chain/expiry validation) via [OsCalls.performDefaultTrust], then
 *  2. it applies commonName pinning for the connection's host, throwing a [CertificateException]
 *     (which aborts the TLS handshake) when the pin is rejected.
 *
 * Every platform-security operation is routed through the [pinningManager]'s [OsCalls] seam, so the
 * manager itself is thin glue: standard validation, chain completion, trust/certificate/commonName
 * extraction are all injectable and mockable. The only inherently un-mockable step is reading the
 * peer host off the live [SSLSocket]/[SSLEngine], which the HTTP client provides at handshake time.
 *
 * Hostname identity is verified by the HTTP client layer (OkHttp's `OkHostnameVerifier`,
 * `HttpsURLConnection`'s `HostnameVerifier`), exactly as Apple relies on `URLSession` to do under
 * `.performDefaultHandling`.
 *
 * Wire it into OkHttp with:
 * ```
 * val tm = CNPinningTrustManager(pinningManager)
 * val client = OkHttpClient.Builder()
 *     .sslSocketFactory(CNPinningTrustManager.sslContext(tm).socketFactory, tm)
 *     .build()
 * ```
 */
class CNPinningTrustManager(
    val pinningManager: CNPinningManager,
) : X509ExtendedTrustManager() {

    private val osCalls: OsCalls get() = pinningManager.osCalls

    // --- Client trust: standard handling only (commonName pinning is a client-side, server-trust
    // concern, so this library never pins client certificates). Routed through the seam so it is
    // injectable and testable. ---

    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) =
        osCalls.performDefaultTrust(chain.toList(), authType)

    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) =
        osCalls.performDefaultTrust(chain.toList(), authType)

    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) =
        osCalls.performDefaultTrust(chain.toList(), authType)

    // --- Server trust: standard validation first, then commonName pinning. ---
    //
    // SECURITY: this trust manager validates the certificate chain and applies commonName pinning,
    // but it does NOT verify that the certificate matches the connection's hostname. A TrustManager
    // cannot reliably do so — the major clients verify the hostname *outside* it: OkHttp via
    // `OkHostnameVerifier` and `HttpsURLConnection` via its `HostnameVerifier`, both after the
    // handshake. Using this trust manager on a bare `SSLSocket`/`SSLEngine` that has NOT enabled
    // hostname verification (`SSLParameters.endpointIdentificationAlgorithm = "HTTPS"`) leaves the
    // connection open to a MITM presenting any chain that is valid and happens to satisfy the pin.
    // See the README "Security" section. (We can't enforce it here without breaking OkHttp /
    // HttpsURLConnection, which deliberately leave endpoint identification off and verify separately.)

    /**
     * Host-less variant: standard validation only. Without a host we cannot look up a pinning
     * configuration, which is equivalent to the host being "not pinned".
     */
    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
        osCalls.performDefaultTrust(chain.toList(), authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) {
        evaluateServerTrust(chain, authType, (socket as? SSLSocket)?.handshakeSession?.peerHost)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) {
        evaluateServerTrust(chain, authType, engine?.peerHost)
    }

    /**
     * Standard validation, then hostname verification, then commonName pinning — the full server-trust
     * evaluation for one connection.
     *
     * Hostname verification runs through the [OsCalls] seam (its `verifyHostname`) because Android
     * delegates it to the client and our custom trust manager must own it. Both it and pinning are
     * skipped when no peer [host] is available: without the host we cannot look up a pin (so pinning
     * is impossible) and we have nothing to check the certificate against, so the connection falls back
     * to the standard validation already performed above. On a real handshake the host is present, so
     * this only affects unusual host-less setups — a reasonable trade-off.
     */
    private fun evaluateServerTrust(chain: Array<out X509Certificate>, authType: String, host: String?) {
        osCalls.performDefaultTrust(chain.toList(), authType)
        if (host != null) osCalls.verifyHostname(host, chain.toList())
        applyPinning(host, chain)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> =
        OsCalls.systemAcceptedIssuers.toTypedArray()

    /**
     * Applies commonName pinning for [host] against the peer [chain] (delivered leaf-to-root).
     * Returns normally when the host is not pinned or the pin succeeds; throws a
     * [CertificateException] to abort the handshake when the pin is rejected.
     *
     * The peer chain is passed through unchanged; completing it with the trusted root anchor is the
     * job of [OsCalls.getCertificateChain], mirroring Apple's `SecTrustCopyCertificateChain`.
     */
    @Throws(CertificateException::class)
    private fun applyPinning(host: String?, chain: Array<out X509Certificate>) {
        if (host == null) return
        val challenge = CNChallenge(host, chain.toList())
        val disposition = try {
            pinningManager.validate(challenge)
        } catch (_: CNPinningError.NotPinned) {
            return
        }
        if (disposition == AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE) {
            throw CertificateException("CN pinning rejected the certificate chain for host \"$host\"")
        }
    }

    companion object {
        /** Builds a TLS [SSLContext] that uses [trustManager] for server trust evaluation. */
        fun sslContext(trustManager: CNPinningTrustManager): SSLContext =
            SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(trustManager), null)
            }
    }
}
