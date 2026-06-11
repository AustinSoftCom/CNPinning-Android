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
}
