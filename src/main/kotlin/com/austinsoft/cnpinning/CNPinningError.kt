// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * Errors thrown while evaluating a TLS challenge.
 *
 * Mirrors the Swift `CNPinningError` enum.
 */
sealed class CNPinningError(message: String) : Exception(message) {
    /**
     * Thrown by the throwing [CNPinningManager.validate] overload when the host is not
     * configured for pinning. Callers should fall back to default trust evaluation.
     */
    data object NotPinned : CNPinningError("The host is not pinned")

    /**
     * The manager was not configured for enterprise use. Initialize it with an `authenticationHost`
     * and `policySigningKey` to enable enterprise policy support.
     */
    data object EnterpriseNotConfigured : CNPinningError(
        "The manager was not configured for enterprise use",
    )

    /**
     * An enterprise configuration is already active. Call [CNPinningManager.signOut] before calling
     * [CNPinningManager.applyEnterprisePolicy] again.
     */
    data object ExistingEnterpriseConfiguration : CNPinningError(
        "An enterprise configuration is already active",
    )

    /**
     * No enterprise configuration is active. Call [CNPinningManager.applyEnterprisePolicy] before
     * calling [CNPinningManager.refreshEnterprisePolicy].
     */
    data object MissingEnterpriseConfiguration : CNPinningError(
        "No enterprise configuration is active",
    )

    /**
     * The signed policy data is not a valid JWS. Ensure the policy is a properly encoded JWS with a
     * header, payload, and signature separated by periods, and signed with the expected key.
     */
    data object InvalidJWSFormat : CNPinningError("The signed policy is not a valid JWS")
}
