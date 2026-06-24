// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.net.InetAddress
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.time.Instant
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.security.auth.x500.X500Principal

/**
 * Abstraction over a server trust object, used in place of a concrete TLS trust handle when
 * passing values through the library. The real implementation ([RealCNSecTrust]) wraps the
 * peer certificate chain; tests subclass this directly to inject mock data.
 *
 * Mirrors the Swift `CNSecTrust` base class (which stands in for `SecTrust`). Like the Swift seam,
 * this is part of the internal, test-only plumbing — it is not public API.
 */
internal open class CNSecTrust

/**
 * Abstraction over a single certificate. The real implementation ([RealCNSecCertificate])
 * wraps an [X509Certificate]; tests subclass this directly to inject mock data.
 *
 * Mirrors the Swift `CNSecCertificate` base class (which stands in for `SecCertificate`). Like the
 * Swift seam, this is part of the internal, test-only plumbing — it is not public API.
 */
internal open class CNSecCertificate

/**
 * The real trust wrapper used by the default [OsCalls].
 *
 * Carries the **peer-presented** chain (leaf-to-root) exactly as the TLS stack delivered it —
 * usually leaf + intermediates, with the root omitted. The default [OsCalls.getCertificateChain]
 * is what completes this chain with the trusted anchor, mirroring how Apple's
 * `SecTrustCopyCertificateChain` returns the full built chain including the root.
 */
internal class RealCNSecTrust(val chain: List<X509Certificate>) : CNSecTrust()

/** The real certificate wrapper used by the default [OsCalls]. */
internal class RealCNSecCertificate(val certificate: X509Certificate) : CNSecCertificate()

/**
 * A TLS authentication challenge to evaluate, passed to [CNPinningManager.validate]. Mirrors the
 * relevant surface of Apple's `URLAuthenticationChallenge`: the host being connected to and the
 * server trust to inspect.
 *
 * The server trust is held as the internal [CNSecTrust] seam handle (so tests can inject mock data),
 * so callers build a challenge through the public secondary constructor that takes the real peer
 * certificate chain.
 */
class CNChallenge internal constructor(val host: String, internal val serverTrust: CNSecTrust? = null) {
    /**
     * Builds a challenge from the peer certificate chain the client received (leaf-to-root) — the
     * public entry point. It wraps the chain with the default system trust handling, so callers
     * never touch the internal [OsCalls] seam.
     */
    public constructor(host: String, serverCertificates: List<X509Certificate>) :
        this(host, RealCNSecTrust(serverCertificates))
}

/**
 * The decision returned to the TLS stack for a challenge. Mirrors Apple's
 * `URLSession.AuthChallengeDisposition`. (The Apple API also returns an optional
 * `URLCredential`, but it is always `nil` in this library, so it is omitted here.)
 */
enum class AuthChallengeDisposition {
    /** Continue with the platform's default trust evaluation. */
    PERFORM_DEFAULT_HANDLING,

    /** Cancel the challenge / fail the connection. */
    CANCEL_AUTHENTICATION_CHALLENGE,
}

/**
 * Seam over the platform calls the library makes, so behavior can be injected and the library
 * can be driven through every blue-sky and error path in tests. By default it uses real
 * platform APIs.
 *
 * The calls accept and return the mockable [CNSecTrust] / [CNSecCertificate] handles rather than
 * concrete platform types. The default implementations wrap the real system objects in
 * [RealCNSecTrust] / [RealCNSecCertificate] and pull them back out when needed (e.g.
 * [getCertificateChain] reads the peer chain out of a [RealCNSecTrust]; [getCommonName] reads the
 * `X509Certificate` out of a [RealCNSecCertificate]). Tests instead subclass the open base handles
 * (`TestServerTrust`, `TestCertificate`) to drive the logic without any real certificates or trust
 * chains.
 *
 * Mirrors the Swift `OSCalls` struct-of-closures. In idiomatic Kotlin the closures become
 * constructor-injected function properties, each defaulting to the real implementation. (The Swift
 * `Real…` wrappers are generic over the opaque platform handle `T`; the Android system types are
 * fixed — a `List<X509Certificate>` peer chain and an `X509Certificate` — so the wrappers are
 * concrete, which also keeps their `as?` casts checked rather than erased.)
 *
 * The Android edge needs one seam Apple's does not: [performDefaultTrust], the analog of
 * returning `.performDefaultHandling` from a `URLSessionDelegate`. On Apple, `URLSession` runs
 * default trust evaluation *outside* the library; on Android the library's own
 * [CNPinningTrustManager] must invoke it, so it is abstracted here to stay mockable.
 *
 * (There is no `getInfoDictionary` seam: Apple's analog defaults to `Bundle.main.infoDictionary`,
 * but Android has no process-global, `Context`-free way to read app metadata, so the configuration
 * source is always supplied explicitly — see [CNPinningManager.fromConfiguration].)
 */
internal class OsCalls(
    /**
     * Performs the platform's standard trust evaluation for a certificate [chain] and key-exchange
     * `authType`, throwing a [CertificateException] when the chain is not trusted. This is the
     * Android analog of returning `.performDefaultHandling` to `URLSession`; the default delegates
     * to the system default [X509ExtendedTrustManager].
     */
    val performDefaultTrust: (chain: List<X509Certificate>, authType: String) -> Unit =
        { chain, authType -> defaultPerformDefaultTrust(chain, authType) },

    /**
     * Verifies that the leaf certificate of [chain] identifies [host], throwing a
     * [CertificateException] when it does not. This closes the gap left by Android delegating
     * hostname verification to the client: a custom [X509ExtendedTrustManager] is responsible for it,
     * and the platform won't do it for us. The default is a self-contained RFC 6125 / RFC 2818 match
     * (SAN `dNSName` with wildcard rules and `iPAddress` for IP literals; commonName has been
     * deprecated for host validation and is not consulted) — we can't defer to
     * `HttpsURLConnection.getDefaultHostnameVerifier()`
     * because the JVM's default verifier is a no-op (it rejects everything), and the suite runs on the
     * JVM (see the matcher's `defaultVerifyHostname` for the full rationale).
     *
     * Like the rest of [OsCalls] this is an internal seam — production always runs the default matcher
     * (there is no public opt-out); tests replace it to drive the pinning paths without supplying a
     * matching hostname. Running alongside a client that also verifies the hostname (OkHttp,
     * `HttpsURLConnection`) is a harmless, redundant check.
     */
    val verifyHostname: (host: String, chain: List<X509Certificate>) -> Unit =
        { host, chain -> defaultVerifyHostname(host, chain) },

    /** Extracts the server trust from a challenge. */
    val getServerTrust: (CNChallenge) -> CNSecTrust? = { defaultGetServerTrust(it) },

    /**
     * Extracts the certificate chain (leaf-to-root) from a server trust, **completing it** with the
     * trusted anchor the server omitted so it matches what Apple's `SecTrustCopyCertificateChain`
     * returns. Mirrors the Apple default, which yields the full built chain including the root.
     */
    val getCertificateChain: (CNSecTrust) -> List<CNSecCertificate>? = { defaultGetCertificateChain(it) },

    /** Extracts the commonName from a certificate. */
    val getCommonName: (CNSecCertificate) -> String? = { defaultGetCommonName(it) },

    /**
     * The current wall-clock time, used to enforce an enterprise policy's validity window
     * (`iat`/`exp`) when retrieving its mappings. Defaults to [Instant.now]; tests inject a fixed
     * instant to drive the expired / not-yet-valid paths deterministically.
     */
    val now: () -> Instant = { Instant.now() },
) {
    companion object {
        private fun defaultPerformDefaultTrust(chain: List<X509Certificate>, authType: String) {
            systemTrustManager.checkServerTrusted(chain.toTypedArray(), authType)
        }

        private fun defaultGetServerTrust(challenge: CNChallenge): CNSecTrust? = challenge.serverTrust

        private fun defaultGetCertificateChain(trust: CNSecTrust): List<CNSecCertificate>? {
            val real = trust as? RealCNSecTrust ?: return null
            return completeChain(real.chain, systemAcceptedIssuers).map(::RealCNSecCertificate)
        }

        private fun defaultGetCommonName(certificate: CNSecCertificate): String? {
            val real = certificate as? RealCNSecCertificate ?: return null
            return commonName(real.certificate.subjectX500Principal)
        }

        private fun defaultVerifyHostname(host: String, chain: List<X509Certificate>) {
            val leaf = chain.firstOrNull()
                ?: throw CertificateException("No leaf certificate to verify the hostname against")
            if (!hostnameMatches(host, leaf)) {
                throw CertificateException("Hostname \"$host\" does not match the certificate")
            }
        }

        // --- Hostname verification (RFC 6125 / RFC 2818). ---
        //
        // WHY WE MATCH OURSELVES INSTEAD OF DEFERRING TO THE OS:
        //
        // The only portable, public hook for OS hostname verification is
        // `HttpsURLConnection.getDefaultHostnameVerifier()`. On Android that is a real verifier
        // (Conscrypt/OkHostnameVerifier), but on the desktop JVM the default verifier is a *no-op*
        // that returns false for every host (it exists only as a fallback consulted after the
        // stack's own check). This library's entire suite — unit AND live — runs on the JVM, so
        // deferring would reject every connection there.
        //
        // Splitting the behavior (defer to the platform verifier on Android, match ourselves on the
        // JVM) was considered and rejected: because all tests run on the JVM, the Android branch —
        // the one real users hit — would be exercised by neither the unit nor the live tests, i.e.
        // we'd ship the production path untested. A single matcher behaves identically on both
        // platforms and is fully covered by the JVM suite (including the live cert).
        //
        // There is no public, portable API that matches a hostname against an `X509Certificate`
        // directly (the platform's matcher takes an `SSLSession`, whose peer certificates aren't
        // available mid-handshake), so a small standards-based matcher is the correct trade-off. It
        // mirrors `OkHostnameVerifier`'s rules.

        private const val ALT_NAME_DNS = 2
        private const val ALT_NAME_IP = 7

        /** Returns whether [host] matches the leaf [certificate]'s identity. */
        internal fun hostnameMatches(host: String, certificate: X509Certificate): Boolean {
            val cleaned = host.removePrefix("[").removeSuffix("]")
            return if (isIpAddress(cleaned)) {
                matchesIpAddress(cleaned, certificate)
            } else {
                matchesDnsName(cleaned, certificate)
            }
        }

        private fun matchesDnsName(host: String, certificate: X509Certificate): Boolean {
            val needle = host.lowercase().trimEnd('.')
            // Hostname identity is taken only from dNSName SANs. commonName has been deprecated for
            // host validation (RFC 6125 §6.4.4 / RFC 2818), so it is not consulted here, matching
            // modern verifiers — a certificate without a matching dNSName SAN does not match, even if
            // its CN would have. (commonName is still used elsewhere, for the actual CN pinning.)
            return subjectAltNames(certificate, ALT_NAME_DNS)
                .any { matchesDnsPattern(needle, it.lowercase().trimEnd('.')) }
        }

        private fun matchesIpAddress(host: String, certificate: X509Certificate): Boolean {
            val needle = canonicalIp(host) ?: return false
            return subjectAltNames(certificate, ALT_NAME_IP).any { canonicalIp(it) == needle }
        }

        /** Matches [host] against one DNS [pattern], honoring a single left-most `*` wildcard label. */
        private fun matchesDnsPattern(host: String, pattern: String): Boolean {
            if (host.isEmpty() || pattern.isEmpty()) return false
            if (!pattern.startsWith("*.")) return host == pattern
            // Wildcard "*.suffix": require a real multi-label domain after the star (reject "*.com").
            val suffix = pattern.substring(1) // ".suffix"
            if (!suffix.substring(1).contains('.')) return false
            if (!host.endsWith(suffix)) return false
            // The star stands for exactly one non-empty label, so it must not span a dot.
            val labelLength = host.length - suffix.length
            return labelLength > 0 && !host.substring(0, labelLength).contains('.')
        }

        /** The string SAN values of the given [type] (2 = dNSName, 7 = iPAddress). */
        private fun subjectAltNames(certificate: X509Certificate, type: Int): List<String> = try {
            certificate.subjectAlternativeNames
                ?.filter { (it.getOrNull(0) as? Int) == type }
                ?.mapNotNull { it.getOrNull(1) as? String }
                ?: emptyList()
        } catch (_: CertificateParsingException) {
            emptyList()
        }

        private val IPV4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")

        private fun isIpAddress(host: String): Boolean = when {
            host.contains(':') -> true // IPv6 literal
            // The regex already guarantees 1–3 digits per octet (so each is >= 0); only the upper
            // bound needs checking.
            IPV4.matches(host) -> host.split('.').all { it.toInt() <= 255 }
            else -> false
        }

        /** Canonical byte form of an IP literal (never does DNS), or null if [value] isn't a literal. */
        private fun canonicalIp(value: String): String? = try {
            val literal = value.removePrefix("[").removeSuffix("]")
            if (isIpAddress(literal)) {
                InetAddress.getByName(literal).address.joinToString(".") { (it.toInt() and 0xff).toString() }
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }

        /** Returns the platform's default [X509ExtendedTrustManager]. */
        internal fun systemDefaultTrustManager(): X509ExtendedTrustManager {
            val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            factory.init(null as KeyStore?)
            return factory.trustManagers.filterIsInstance<X509ExtendedTrustManager>().first()
        }

        /** The system default trust manager, built once for the process. */
        private val systemTrustManager: X509ExtendedTrustManager by lazy { systemDefaultTrustManager() }

        /** The platform's trusted root anchors, used for chain completion and accepted-issuer reporting. */
        internal val systemAcceptedIssuers: List<X509Certificate> by lazy {
            systemTrustManager.acceptedIssuers.toList()
        }

        /**
         * Completes the peer-presented [presented] chain (leaf-to-root) by appending the trusted
         * [anchors] root that the server omitted.
         *
         * We append the root because the platform already did: Android's standard chain validation
         * (run via [performDefaultTrust] immediately before pinning) builds and trusts the full path
         * up to and including the root anchor. Pinning then evaluates the *same* chain the OS actually
         * validated — which is what lets a configuration pin the root's commonName. This also matches
         * Apple's `SecTrustCopyCertificateChain`, which returns the full built chain including the root.
         *
         * TLS servers normally send only the leaf and intermediate certificates; the root lives in
         * the client trust store and is not transmitted. We look the missing root up among the
         * trusted anchors by subject, the same technique OkHttp's `CertificateChainCleaner` uses.
         */
        internal fun completeChain(
            presented: List<X509Certificate>,
            anchors: List<X509Certificate>,
        ): List<X509Certificate> {
            if (presented.isEmpty()) return presented

            val rootsBySubject = anchors.associateBy { it.subjectX500Principal }
            val result = presented.toMutableList()
            val seen = HashSet(presented)
            var current = presented.last()
            while (current.subjectX500Principal != current.issuerX500Principal) {
                val anchor = rootsBySubject[current.issuerX500Principal] ?: break
                if (!seen.add(anchor)) break
                result.add(anchor)
                current = anchor
            }
            return result
        }

        /**
         * Extracts the commonName (CN) relative distinguished name from a subject principal.
         *
         * This is the cross-platform analog of `SecCertificateCopyCommonName`. It deliberately
         * avoids `javax.naming.ldap.LdapName` (which is unavailable on Android) and instead
         * parses the RFC 2253 string form of the principal, honoring backslash escapes.
         */
        internal fun commonName(principal: X500Principal): String? =
            commonName(principal.getName(X500Principal.RFC2253))

        /** Parses the first commonName (CN) out of an RFC 2253 distinguished-name string. */
        internal fun commonName(dn: String): String? {
            var i = 0
            val n = dn.length
            while (i < n) {
                // Read the attribute type up to the first unescaped '='.
                val typeStart = i
                while (i < n && dn[i] != '=') i++
                if (i >= n) break
                val type = dn.substring(typeStart, i).trim()
                i++ // consume '='

                // Read the value up to the first unescaped ',' or '+', un-escaping as we go.
                val value = StringBuilder()
                while (i < n) {
                    val c = dn[i]
                    if (c == '\\' && i + 1 < n) {
                        value.append(dn[i + 1])
                        i += 2
                    } else if (c == ',' || c == '+') {
                        break
                    } else {
                        value.append(c)
                        i++
                    }
                }
                if (i < n) i++ // consume the ',' or '+' separator

                if (type.equals("CN", ignoreCase = true)) {
                    return value.toString()
                }
            }
            return null
        }
    }
}
