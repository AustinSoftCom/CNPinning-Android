// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class CNChainLinkTest {

    @Test
    fun decodeExact() {
        val link = CNChainLink.fromEntry(mapOf("type" to "exact", "value" to "example.com"))
        assertEquals(LinkType.EXACT, link.linkType)
        assertEquals("example.com", link.value)
    }

    @Test
    fun decodePrefix() {
        val link = CNChainLink.fromEntry(mapOf("type" to "prefix", "value" to "DigiCert "))
        assertEquals(LinkType.PREFIX, link.linkType)
        assertEquals("DigiCert ", link.value)
    }

    @Test
    fun decodePrefixNumber() {
        val link = CNChainLink.fromEntry(mapOf("type" to "prefixWithNumber", "value" to "DigiCert C"))
        assertEquals(LinkType.PREFIX_WITH_NUMBER, link.linkType)
        assertEquals("DigiCert C", link.value)
    }

    @Test
    fun decodeSuffix() {
        val link = CNChainLink.fromEntry(mapOf("type" to "suffix", "value" to " TLS"))
        assertEquals(LinkType.SUFFIX, link.linkType)
        assertEquals(" TLS", link.value)
    }

    @Test
    fun decodeMissingType() {
        val link = CNChainLink.fromEntry(mapOf("value" to "example.com"))
        assertEquals(LinkType.EXACT, link.linkType)
        assertEquals("example.com", link.value)
    }

    @Test
    fun decodeMissingValue() {
        val error = assertThrows<CNParseError.MissingValue> {
            CNChainLink.fromEntry(mapOf("type" to "exact"))
        }
        assertEquals(CNParseError.MissingValue("value"), error)
    }

    @Test
    fun decodeBadType() {
        val error = assertThrows<CNParseError.InvalidLinkType> {
            CNChainLink.fromEntry(mapOf("type" to "notAValidType", "value" to "example.com"))
        }
        assertEquals(CNParseError.InvalidLinkType("notAValidType"), error)
    }

    @Test
    fun directConstructionRejectsAnEmptyValue() {
        for (type in LinkType.entries) {
            val error = assertThrows<CNParseError.MissingValue> { CNChainLink(type, "") }
            assertEquals(CNParseError.MissingValue("${type.raw} value"), error)
        }
    }

    @Test
    fun decodeRejectsAnEmptyValue() {
        // A present-but-empty value is rejected through the same constructor, naming the link type.
        for (type in LinkType.entries) {
            val error = assertThrows<CNParseError.MissingValue> {
                CNChainLink.fromEntry(mapOf("type" to type.raw, "value" to ""))
            }
            assertEquals(CNParseError.MissingValue("${type.raw} value"), error)
        }
    }

    @Test
    fun exact() {
        val link = CNChainLink(LinkType.EXACT, "example.com")
        assertTrue(link.matches("example.com"))
        assertFalse(link.matches("not example.com"))
    }

    @Test
    fun prefix() {
        val link = CNChainLink(LinkType.PREFIX, "DigiCert C")
        assertTrue(link.matches("DigiCert C4"))
        assertFalse(link.matches("DigiCert "))
    }

    @Test
    fun prefixWithNumber() {
        val link = CNChainLink(LinkType.PREFIX_WITH_NUMBER, "DigiCert C")
        assertTrue(link.matches("DigiCert C4"))
        assertFalse(link.matches("DigiCert CA"))
        assertFalse(link.matches("DigiCert"))
    }

    @Test
    fun suffix() {
        val link = CNChainLink(LinkType.SUFFIX, ".example.com")
        assertTrue(link.matches("www.example.com"))
        assertFalse(link.matches("example.com"))
    }

    @Test
    fun prefixWithNumberAcceptsBroadUnicodeNumbers() {
        // `Character.isNumber` (which we mirror) is true for more than ASCII digits: also letter
        // numbers (e.g. Roman numerals) and other numbers (e.g. superscripts).
        val link = CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R")
        assertTrue(link.matches("RⅬ")) // Ⅼ ROMAN NUMERAL FIFTY — LETTER_NUMBER
        assertTrue(link.matches("R²")) // ² SUPERSCRIPT TWO — OTHER_NUMBER
        assertTrue(link.matches("R42")) // multi-digit suffix — every trailing char must be a number
        assertFalse(link.matches("R4A")) // ...so a non-number after a digit still fails
    }

    @Test
    fun equality() {
        val link = CNChainLink(LinkType.EXACT, "x")
        assertEquals(link, CNChainLink(LinkType.EXACT, "x"))
        assertEquals(link.hashCode(), CNChainLink(LinkType.EXACT, "x").hashCode())
        assertNotEquals(link, CNChainLink(LinkType.PREFIX, "x"))  // differs by linkType
        assertNotEquals(link, CNChainLink(LinkType.EXACT, "y"))   // differs by value
    }

    @Test
    fun description() {
        val link = CNChainLink(LinkType.EXACT, "example.com")
        assertEquals("CNChainLink(LinkType.EXACT, \"example.com\")", link.toString())
    }
}
