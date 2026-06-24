// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** Exercises the internal [Json] reader/writer used to (de)serialize enterprise policies. */
class JsonTest {

    @Test
    fun parsesScalars() {
        assertEquals("hello", Json.parse("\"hello\""))
        assertEquals(42L, Json.parse("42"))
        assertEquals(-7L, Json.parse("-7"))
        assertEquals(3.5, Json.parse("3.5"))
        assertEquals(1.0e3, Json.parse("1e3"))
        assertEquals(true, Json.parse("true"))
        assertEquals(false, Json.parse("false"))
        assertNull(Json.parse("null"))
    }

    @Test
    fun parsesNestedStructures() {
        val value = Json.parse(
            """
            { "iat": 1000000, "exp": 2000000, "items": ["a", 2, true, null], "nested": { "k": "v" } }
            """.trimIndent(),
        )
        @Suppress("UNCHECKED_CAST")
        val map = value as Map<String, Any?>
        assertEquals(1_000_000L, map["iat"])
        assertEquals(2_000_000L, map["exp"])
        assertEquals(listOf("a", 2L, true, null), map["items"])
        assertEquals(mapOf("k" to "v"), map["nested"])
    }

    @Test
    fun parsesEmptyContainers() {
        assertEquals(emptyList<Any?>(), Json.parse("[]"))
        assertEquals(emptyMap<String, Any?>(), Json.parse("{}"))
    }

    @Test
    fun handlesStringEscapes() {
        assertEquals("a\"b\\c\n\t/", Json.parse(""""a\"b\\c\n\t\/""""))
        assertEquals("é", Json.parse(""""é""""))
    }

    @Test
    fun ignoresSurroundingWhitespace() {
        assertEquals(1L, Json.parse("   1   "))
    }

    @Test
    fun roundTripsThroughStringify() {
        val original = linkedMapOf<String, Any?>(
            "iat" to 1_000_000L,
            "exp" to 2_000_000L,
            "list" to listOf(1L, "two", false, null),
            "obj" to mapOf("nested" to true),
        )
        assertEquals(original, Json.parse(Json.stringify(original)))
    }

    @Test
    fun stringifyEmitsIntegralDoublesWithoutFraction() {
        assertEquals("5", Json.stringify(5.0))
        assertEquals("2.5", Json.stringify(2.5))
        assertEquals("7", Json.stringify(7))
    }

    @Test
    fun stringifyEscapesControlCharacters() {
        // The escaped JSON text: quote, a, backslash, n, b, quote.
        assertEquals("\"a\\nb\"", Json.stringify("a\nb"))
        // A control character with no short escape becomes a \uXXXX sequence.
        assertEquals("\"\\u0001\"", Json.stringify("\u0001"))
    }

    @Test
    fun rejectsMalformedInput() {
        assertThrows<Json.ParseException> { Json.parse("") }
        assertThrows<Json.ParseException> { Json.parse("   ") }
        assertThrows<Json.ParseException> { Json.parse("{ \"k\": }") }
        assertThrows<Json.ParseException> { Json.parse("[1, 2") }
        assertThrows<Json.ParseException> { Json.parse("[1 2]") }
        assertThrows<Json.ParseException> { Json.parse("\"unterminated") }
        assertThrows<Json.ParseException> { Json.parse("tru") }
        assertThrows<Json.ParseException> { Json.parse("fals") }
        assertThrows<Json.ParseException> { Json.parse("nul") }
        assertThrows<Json.ParseException> { Json.parse("1 2") }
        assertThrows<Json.ParseException> { Json.parse("{1: 2}") }
        assertThrows<Json.ParseException> { Json.parse("{\"k\" 2}") }
        assertThrows<Json.ParseException> { Json.parse("{\"k\": 1 \"j\": 2}") }
        assertThrows<Json.ParseException> { Json.parse("-") }
        assertThrows<Json.ParseException> { Json.parse("x") }
        // A bare control character inside a string must be escaped.
        assertThrows<Json.ParseException> { Json.parse("\"a\u0001b\"") }
        // Invalid and truncated escapes.
        assertThrows<Json.ParseException> { Json.parse("\"\\x\"") }
        assertThrows<Json.ParseException> { Json.parse("\"\\") }
        assertThrows<Json.ParseException> { Json.parse("\"\\uZZZZ\"") }
        assertThrows<Json.ParseException> { Json.parse("\"\\u12\"") }
    }

    @Test
    fun parsesNumberForms() {
        assertEquals(1.5e-3, Json.parse("1.5e-3"))
        assertEquals(2.0e+2, Json.parse("2E+2"))
        assertEquals(-0.25, Json.parse("-0.25"))
        assertEquals(0L, Json.parse("0"))
        // An integer too large for Long falls back to Double.
        assertEquals(1.0e30, Json.parse("1000000000000000000000000000000"))
    }

    @Test
    fun parsesAllStringEscapes() {
        assertEquals("\b\u000C\r", Json.parse("\"\\b\\f\\r\""))
        assertEquals("A", Json.parse("\"\\u0041\""))
    }

    @Test
    fun toleratesWhitespaceBetweenTokens() {
        assertEquals(
            mapOf("a" to listOf(1L, 2L)),
            Json.parse("\t{\n \"a\" :\t[ 1 ,\r 2 ]\n}\n"),
        )
    }

    @Test
    fun stringifyEscapesAllSpecialCharacters() {
        // quote, backslash, newline, carriage return, tab, backspace, form-feed (U+000C).
        val input = "\"\\\n\r\t\b\u000C"
        val expected = "\"\\\"\\\\\\n\\r\\t\\b\\f\""
        assertEquals(expected, Json.stringify(input))
        // And it round-trips back to the original.
        assertEquals(input, Json.parse(expected))
    }

    @Test
    fun rejectsBadSeparators() {
        // After a value, anything other than the expected separator/terminator fails.
        assertThrows<Json.ParseException> { Json.parse("{\"k\": 1 \"j\": 2}") } // object: '"' not ',' or '}'
        assertThrows<Json.ParseException> { Json.parse("[1 2]") } // array: '2' not ',' or ']'
        assertThrows<Json.ParseException> { Json.parse("\"\\q\"") } // invalid escape
        assertThrows<Json.ParseException> { Json.parse("trX") } // boolean-ish literal
        assertThrows<Json.ParseException> { Json.parse("nuX") } // null-ish literal
    }

    @Test
    fun stringifyRejectsUnsupportedType() {
        assertThrows<IllegalArgumentException> { Json.stringify(Any()) }
    }
}
