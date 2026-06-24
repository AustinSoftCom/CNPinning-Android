// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * A pinning rule that can decide whether a chain of certificate commonNames satisfies it.
 *
 * Mirrors the Swift `CNPinningMatches` protocol. Both the app-supplied [CNConfiguration] and an
 * enterprise-supplied [CNEnterpriseConfiguration] conform, so [CNPinningManager.getConfiguration]
 * can return a heterogeneous, ordered list of matchers and evaluation can try each in turn.
 *
 * (Swift refines this protocol with `Equatable`; in Kotlin value equality is supplied by the
 * implementing `data class`es, so the interface itself only needs the matching primitive.)
 */
interface CNPinningMatches {
    /** Returns whether [commonNames] (leaf-to-root, as delivered by the TLS stack) satisfies this rule. */
    fun matches(commonNames: List<String>): Boolean
}
