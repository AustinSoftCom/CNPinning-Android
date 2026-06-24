// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import java.security.PublicKey
import java.time.Instant

/**
 * Evaluates TLS challenges against a set of per-domain commonName pinning configurations.
 *
 * Mirrors the Swift `CNPinningManager` final class. The library is "fail-secure": once a host
 * is known to be pinned, anything that prevents a positive match (missing trust, missing chain,
 * un-readable commonNames, or a non-matching chain) results in the connection being rejected.
 *
 * ## Enterprise pinning
 *
 * When constructed with an [authenticationHost] and a [policySigningKey], the manager additionally
 * accepts a signed enterprise pinning policy at runtime (after a successful login). Call
 * [applyEnterprisePolicy] with the JWS-signed policy to layer the enterprise-supplied chains on top
 * of the app-baked ones, [refreshEnterprisePolicy] to replace it, and [signOut] to drop it. The
 * [authenticationHost] is exempt from enterprise overrides so the login host itself can never be
 * re-pinned by a policy fetched from it. Mirrors the Apple 1.2 enterprise support.
 *
 * @property domainOrder optional declared ordering of domains; when present it is the order
 *   produced while parsing a configuration source, and is used only to make [toString]
 *   deterministic. When `null`, [toString] falls back to sorting domains by name.
 * @property authenticationHost the login host exempt from enterprise overrides, or `null` when the
 *   manager is not configured for enterprise use.
 * @property policySigningKey the public key that signed policies must verify against, or `null` when
 *   the manager is not configured for enterprise use.
 */
class CNPinningManager internal constructor(
    internal val domainOrder: List<String>?,
    internal val domainConfigurationMap: Map<String, CNConfiguration>,
    internal val osCalls: OsCalls,
    internal val authenticationHost: String? = null,
    internal val policySigningKey: PublicKey? = null,
) {
    // The active enterprise policy, guarded by [enterpriseLock]. Mirrors the Apple `Mutex` so that
    // the check-then-set in apply/refresh and the read in evaluation are race-free.
    private val enterpriseLock = Any()
    private var enterprisePolicy: CNEnterprisePolicy? = null

    /**
     * Builds a manager from explicit configurations. Mirrors the Swift
     * `init(_:_:)` convenience initializer.
     */
    constructor(
        domainConfigurationMap: Map<String, CNConfiguration>,
        domainOrder: List<String>? = null,
        authenticationHost: String? = null,
        policySigningKey: PublicKey? = null,
    ) : this(domainOrder, domainConfigurationMap, OsCalls(), authenticationHost, policySigningKey)

    /** The active enterprise policy, or `null` when none has been applied. */
    internal fun currentEnterprisePolicy(): CNEnterprisePolicy? =
        synchronized(enterpriseLock) { enterprisePolicy }

    /**
     * Configures enterprise pinning from a signed policy, layering the enterprise-supplied chains on
     * top of the app-baked ones. Only call this after a successful login.
     *
     * Mirrors the Swift `applyEnterprisePolicy(with:)`.
     *
     * @param signedPolicy the JWS-signed enterprise pinning policy.
     * @throws CNPinningError.ExistingEnterpriseConfiguration if a policy is already active (call
     *   [signOut] first).
     * @throws CNPinningError.EnterpriseNotConfigured if the manager was not built for enterprise use.
     * @throws CNPinningError.InvalidJWSFormat if [signedPolicy] is not a valid, correctly-signed JWS.
     */
    @Throws(CNPinningError::class)
    fun applyEnterprisePolicy(signedPolicy: ByteArray) {
        synchronized(enterpriseLock) {
            if (enterprisePolicy != null) throw CNPinningError.ExistingEnterpriseConfiguration
        }
        applyPolicy(signedPolicy)
    }

    /**
     * Replaces the active enterprise pinning policy with a freshly-signed one.
     *
     * Mirrors the Swift `refreshEnterprisePolicy(with:)`.
     *
     * @param signedPolicy the JWS-signed enterprise pinning policy.
     * @throws CNPinningError.MissingEnterpriseConfiguration if no policy is active yet (call
     *   [applyEnterprisePolicy] first).
     * @throws CNPinningError.EnterpriseNotConfigured if the manager was not built for enterprise use.
     * @throws CNPinningError.InvalidJWSFormat if [signedPolicy] is not a valid, correctly-signed JWS.
     */
    @Throws(CNPinningError::class)
    fun refreshEnterprisePolicy(signedPolicy: ByteArray) {
        synchronized(enterpriseLock) {
            if (enterprisePolicy == null) throw CNPinningError.MissingEnterpriseConfiguration
        }
        applyPolicy(signedPolicy)
    }

    /** Drops any active enterprise policy. Mirrors the Swift `signOut()`. */
    fun signOut() {
        synchronized(enterpriseLock) { enterprisePolicy = null }
    }

    /**
     * The issue time (the JWT `iat` claim) of the currently-active enterprise policy, or `null` when
     * no policy has been applied. Mirrors the Swift `enterprisePolicyIssuedAt`.
     */
    val enterprisePolicyIssuedAt: Instant?
        get() = currentEnterprisePolicy()?.issuedAt

    /**
     * The expiration time (the JWT `exp` claim) of the currently-active enterprise policy, or `null`
     * when no policy has been applied. Mirrors the Swift `enterprisePolicyExpiry`.
     */
    val enterprisePolicyExpiry: Instant?
        get() = currentEnterprisePolicy()?.expirationDate

    /**
     * Verifies and installs a signed enterprise [signedPolicy]. Mirrors the Swift `applyPolicy(with:)`.
     */
    @Throws(CNPinningError::class)
    internal fun applyPolicy(signedPolicy: ByteArray) {
        val signingKey = policySigningKey
        if (authenticationHost == null || signingKey == null) {
            throw CNPinningError.EnterpriseNotConfigured
        }

        val jwt = JWT.from(signedPolicy, verifiedWith = signingKey)
        val payloadData = jwt.validatedPayload ?: throw CNPinningError.InvalidJWSFormat

        val policy = CNEnterprisePolicy.fromJson(Json.parse(String(payloadData, Charsets.UTF_8)))
        synchronized(enterpriseLock) { enterprisePolicy = policy }
    }

    /**
     * Returns the ordered list of pinning rules that apply to [host], to be tried in turn:
     *  1. the app-baked [CNConfiguration] — an exact host match, otherwise the longest pinned domain
     *     declaring `includesSubdomains` of which [host] is a subdomain — and, when present,
     *  2. an enterprise-supplied [CNEnterpriseConfiguration] for the host (or the `"*"` wildcard),
     *     placed **before** the app configuration so it is tried first.
     *
     * Returns an empty list when [host] is not pinned. The [authenticationHost] is never augmented
     * with an enterprise configuration, and an enterprise policy contributes only while it is within
     * its `[iat, exp)` validity window (an expired or not-yet-valid policy is ignored). Mirrors the
     * Swift `getConfiguration(for:)`.
     */
    fun getConfiguration(host: String): List<CNPinningMatches> {
        val baseMatch: CNConfiguration = domainConfigurationMap[host]
            ?: domainConfigurationMap
                .filter { (domain, config) -> config.includesSubdomains && host.endsWith(".$domain") }
                .maxByOrNull { (domain, _) -> domain.length }
                ?.value
            // If we don't have a base match for the host, the host is not pinned.
            ?: return emptyList()

        // The authentication host is exempt from enterprise overrides.
        if (authenticationHost != null && host == authenticationHost) {
            return listOf(baseMatch)
        }

        // We have a base match; layer an enterprise match in front of it if the active policy has one
        // for this host and is currently valid (the policy enforces its own [iat, exp) window).
        val enterpriseMatch = currentEnterprisePolicy()?.getConfiguration(host, osCalls.now())
            ?: return listOf(baseMatch)

        return listOf(enterpriseMatch.configuration, baseMatch)
    }

    /** The outcome of evaluating a challenge. Mirrors the Swift private `EvaluationResult` enum. */
    internal enum class EvaluationResult { NOT_PINNED, PROCEED, REJECT }

    internal fun evaluate(challenge: CNChallenge): EvaluationResult {
        // Get the configurations for this host. If there are none, the host isn't pinned.
        val configurations = getConfiguration(challenge.host)
        if (configurations.isEmpty()) return EvaluationResult.NOT_PINNED

        // If we can't even obtain the trust or its certificate chain, fail secure.
        val trust = osCalls.getServerTrust(challenge) ?: return EvaluationResult.REJECT
        val certChain = osCalls.getCertificateChain(trust) ?: return EvaluationResult.REJECT

        // Build the list of commonNames of the certificates.
        val commonNames = certChain.mapNotNull(osCalls.getCommonName)

        // If we couldn't read a commonName for every certificate, fail secure.
        if (commonNames.size != certChain.size) return EvaluationResult.REJECT

        // Proceed if any configured chain (enterprise first, then app-baked) matches.
        for (configuration in configurations) {
            if (configuration.matches(commonNames)) return EvaluationResult.PROCEED
        }

        // The pin didn't match, so we need to fail the connection.
        return EvaluationResult.REJECT
    }

    /**
     * Evaluates [challenge] and reports the disposition via [completionHandler].
     *
     * Mirrors the Swift completion-handler `validate(challenge:completionHandler:)`:
     *  - returns `false` and does **not** invoke [completionHandler] when the host is not pinned
     *    (the caller should perform default handling),
     *  - returns `true` and invokes [completionHandler] with the disposition otherwise.
     */
    fun validate(challenge: CNChallenge, completionHandler: (AuthChallengeDisposition) -> Unit): Boolean =
        when (evaluate(challenge)) {
            EvaluationResult.NOT_PINNED -> false
            EvaluationResult.PROCEED -> {
                completionHandler(AuthChallengeDisposition.PERFORM_DEFAULT_HANDLING)
                true
            }
            EvaluationResult.REJECT -> {
                completionHandler(AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE)
                true
            }
        }

    /**
     * Evaluates [challenge] and returns the disposition directly.
     *
     * Mirrors the Swift `async`/throwing `validate(challenge:)`: throws
     * [CNPinningError.NotPinned] when the host is not pinned.
     */
    @Throws(CNPinningError::class)
    fun validate(challenge: CNChallenge): AuthChallengeDisposition =
        when (evaluate(challenge)) {
            EvaluationResult.NOT_PINNED -> throw CNPinningError.NotPinned
            EvaluationResult.PROCEED -> AuthChallengeDisposition.PERFORM_DEFAULT_HANDLING
            EvaluationResult.REJECT -> AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE
        }

    // Emits a Kotlin construction expression so configurations can be logged/diffed and round-tripped.
    // When a domain order is present it both drives the map ordering and is emitted as the second
    // constructor argument, so the output matches the source JSON ordering (mirroring the Apple side,
    // where the dictionary is unordered and the order array makes the description deterministic).
    override fun toString(): String {
        val order = domainOrder
        return if (order != null) {
            // Generated from a configuration source, or the developer declared an explicit order.
            val orderString = order.joinToString(", ") { "\"$it\"" }
            val entries = order.mapNotNull { domain ->
                domainConfigurationMap[domain]?.let { "\"$domain\" to $it" }
            }
            "CNPinningManager(mapOf(${entries.joinToString(", ")}), listOf($orderString))"
        } else {
            val entries = domainConfigurationMap.entries
                .sortedBy { it.key }
                .map { "\"${it.key}\" to ${it.value}" }
            "CNPinningManager(mapOf(${entries.joinToString(", ")}))"
        }
    }

    companion object {
        /**
         * Builds a manager from an explicitly-provided configuration map.
         *
         * This is the entry point for source-driven configuration on Android: unlike Apple's
         * `Bundle.main.infoDictionary`, there is no `Context`-free way to read app metadata, so the
         * caller reads the source itself (e.g. JSON from `assets/` or `<meta-data>` from the
         * manifest, which require a `Context`) and passes the parsed map here. The `cnpinning-android`
         * artifact provides `Context`-based loaders that do this for you.
         *
         * Mirroring Apple's `init()`, which rejects an App Transport Security pinning conflict, the
         * caller may report whether the app's Network Security Configuration already overrides trust
         * evaluation (a `<pin-set>` and/or a custom `<trust-anchors>`) via
         * [hasNetworkSecurityConfigConflict]; when `true` the manager fails fast with
         * [CNParseError.NscConflict] rather than running two competing trust mechanisms. The
         * `cnpinning-android` loaders compute this from the NSC resource id you hand them (Android does
         * not expose the app's NSC resource through the public SDK, so it can't be discovered
         * automatically); a bare configuration map cannot, so it defaults to `false`.
         *
         * Pass [authenticationHost] and [policySigningKey] to additionally enable enterprise pinning
         * (see [applyEnterprisePolicy]); both must be supplied together.
         *
         * @throws CNParseError if the configuration is malformed, or [CNParseError.NscConflict] if
         *   [hasNetworkSecurityConfigConflict] is `true`.
         */
        @Throws(CNParseError::class)
        fun fromConfiguration(
            configuration: Map<String, Any?>,
            hasNetworkSecurityConfigConflict: Boolean = false,
            authenticationHost: String? = null,
            policySigningKey: PublicKey? = null,
        ): CNPinningManager {
            val (order, configurations) = parseConfiguration(configuration, hasNetworkSecurityConfigConflict)
            return CNPinningManager(order, configurations, OsCalls(), authenticationHost, policySigningKey)
        }

        /**
         * Parses the `CNPinningManager` -> `PinnedDomains` structure into an ordered list of
         * domains and their configurations.
         *
         * Like Apple's `parseConfigurationDict`, a conflicting platform trust configuration is
         * rejected *before* the CNPinning structure is read: when [hasNetworkSecurityConfigConflict]
         * is `true` this throws [CNParseError.NscConflict] (the analog of Apple's `atsConflict`).
         */
        internal fun parseConfiguration(
            configuration: Map<String, Any?>,
            hasNetworkSecurityConfigConflict: Boolean,
        ): Pair<List<String>, Map<String, CNConfiguration>> {
            if (hasNetworkSecurityConfigConflict) throw CNParseError.NscConflict

            val root = configuration["CNPinningManager"] as? Map<*, *>
                ?: throw CNParseError.MissingValue("CNPinningManager")
            val pinnedDomains = root["PinnedDomains"] as? Map<*, *>
                ?: throw CNParseError.MissingValue("PinnedDomains")

            val domainOrder = mutableListOf<String>()
            val domainConfigurations = LinkedHashMap<String, CNConfiguration>()
            for ((domainKey, value) in pinnedDomains) {
                val domain = domainKey as String
                @Suppress("UNCHECKED_CAST")
                val entry = value as? Map<String, Any?> ?: throw CNParseError.InvalidType(domain)
                domainConfigurations[domain] = CNConfiguration.fromEntry(entry)
                domainOrder.add(domain)
            }
            return domainOrder to domainConfigurations
        }
    }
}
