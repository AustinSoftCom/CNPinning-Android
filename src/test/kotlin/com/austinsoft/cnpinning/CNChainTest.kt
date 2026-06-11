// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CNChainTest {

    @Test
    fun decode() {
        val chain = CNChain.fromEntry(
            listOf(
                mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"),
                mapOf("type" to "exact", "value" to "www.apple.com"),
            )
        )
        // Stored leaf-to-root (reversed from how it was declared).
        assertEquals(
            listOf(
                CNChainLink(LinkType.EXACT, "www.apple.com"),
                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
            ),
            chain.links,
        )
    }

    @Test
    fun init() {
        val chain = CNChain(
            listOf(
                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
                CNChainLink(LinkType.EXACT, "www.apple.com"),
            )
        )
        assertEquals(
            listOf(
                CNChainLink(LinkType.EXACT, "www.apple.com"),
                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C"),
            ),
            chain.links,
        )
    }

    @Test
    fun matches() {
        val chain = CNChain(
            listOf(
                CNChainLink(LinkType.EXACT, "a"),
                CNChainLink(LinkType.PREFIX, "b"),
            )
        )
        assertTrue(chain.matches(listOf("b", "a")))
    }

    @Test
    fun doesntMatchByCount() {
        val chain = CNChain(
            listOf(
                CNChainLink(LinkType.EXACT, "a"),
                CNChainLink(LinkType.PREFIX, "b"),
            )
        )
        assertFalse(chain.matches(listOf("b")))
    }

    @Test
    fun equality() {
        // CNChain has hand-written equals/hashCode (relied on by CNConfiguration's Set-based dedup).
        val chain = CNChain(listOf(CNChainLink(LinkType.EXACT, "x")))
        val sameLinks = CNChain(listOf(CNChainLink(LinkType.EXACT, "x")))
        val differentLinks = CNChain(listOf(CNChainLink(LinkType.PREFIX, "y")))
        assertEquals(chain, chain)                       // identity short-circuit
        assertEquals(chain, sameLinks)                   // equal by links
        assertEquals(chain.hashCode(), sameLinks.hashCode())
        assertNotEquals(chain, differentLinks)           // different links
        assertNotEquals(chain, "not a chain")            // different type
    }

    @Test
    fun description() {
        val chain = CNChain(
            listOf(
                CNChainLink(LinkType.EXACT, "a"),
                CNChainLink(LinkType.PREFIX, "b"),
            )
        )
        assertEquals(
            "CNChain(listOf(CNChainLink(LinkType.EXACT, \"a\"), CNChainLink(LinkType.PREFIX, \"b\")))",
            chain.toString(),
        )
    }
}
