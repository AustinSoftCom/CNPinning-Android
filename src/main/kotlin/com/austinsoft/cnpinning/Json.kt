// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

/**
 * A tiny, self-contained JSON reader/writer.
 *
 * The Apple library leans on `Foundation`'s `JSONEncoder`/`JSONDecoder` to (de)serialize the
 * enterprise pinning policy carried inside a signed JWS. The Kotlin port keeps the same
 * zero-dependency posture as the rest of the library (it hand-rolls RFC 2253 DN parsing and RFC
 * 6125 hostname matching rather than pulling in a platform library), so rather than depend on
 * `org.json` (Android-only, absent on the desktop JVM the suite runs on) or `kotlinx.serialization`
 * (a compiler plugin), it parses the policy JSON itself.
 *
 * [parse] yields the conventional untyped JSON object model — [Map]`<String, Any?>` for objects,
 * [List]`<Any?>` for arrays, [String], [Boolean], `null`, and a numeric type ([Long] for integral
 * values, [Double] otherwise) — which feeds straight into the existing `fromEntry(...)` builders
 * (`CNChainLink.fromEntry`, `CNChain.fromEntry`, ...). [stringify] does the inverse and is used by
 * the tests to produce signed policy payloads, mirroring the Apple tests' use of `JSONEncoder`.
 */
internal object Json {
    /** Thrown when [parse] is handed text that is not well-formed JSON. */
    class ParseException(message: String) : Exception(message)

    /** Parses [text] as a single JSON value. Throws [ParseException] on malformed input. */
    fun parse(text: String): Any? = Parser(text).parseDocument()

    /** Serializes [value] (the untyped JSON object model produced by [parse]) back to JSON text. */
    fun stringify(value: Any?): String = StringBuilder().also { writeValue(value, it) }.toString()

    private fun writeValue(value: Any?, out: StringBuilder) {
        when (value) {
            null -> out.append("null")
            is Boolean -> out.append(value.toString())
            is String -> writeString(value, out)
            is Map<*, *> -> writeObject(value, out)
            is List<*> -> writeArray(value, out)
            // Emit integral values without a fractional part so timestamps round-trip as integers.
            is Long, is Int -> out.append(value.toString())
            is Double -> out.append(if (value == value.toLong().toDouble()) value.toLong().toString() else value.toString())
            is Number -> out.append(value.toString())
            else -> throw IllegalArgumentException("Cannot serialize value of type ${value::class.java.name}")
        }
    }

    private fun writeObject(map: Map<*, *>, out: StringBuilder) {
        out.append('{')
        var first = true
        for ((key, entryValue) in map) {
            if (!first) out.append(',')
            first = false
            writeString(key.toString(), out)
            out.append(':')
            writeValue(entryValue, out)
        }
        out.append('}')
    }

    private fun writeArray(list: List<*>, out: StringBuilder) {
        out.append('[')
        list.forEachIndexed { index, element ->
            if (index > 0) out.append(',')
            writeValue(element, out)
        }
        out.append(']')
    }

    private fun writeString(value: String, out: StringBuilder) {
        out.append('"')
        for (c in value) {
            when (c) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                else -> if (c < ' ') out.append("\\u%04x".format(c.code)) else out.append(c)
            }
        }
        out.append('"')
    }

    /** A minimal recursive-descent JSON parser over [text]. */
    private class Parser(private val text: String) {
        private var pos = 0

        fun parseDocument(): Any? {
            val value = parseValue()
            skipWhitespace()
            if (pos != text.length) fail("Unexpected trailing content")
            return value
        }

        private fun parseValue(): Any? {
            skipWhitespace()
            if (pos >= text.length) fail("Unexpected end of input")
            return when (text[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't', 'f' -> parseBoolean()
                'n' -> parseNull()
                else -> parseNumber()
            }
        }

        private fun parseObject(): Map<String, Any?> {
            expect('{')
            // LinkedHashMap to preserve source ordering (matches the ordered behavior elsewhere).
            val result = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (peek() == '}') { pos++; return result }
            while (true) {
                skipWhitespace()
                if (peek() != '"') fail("Expected object key")
                val key = parseString()
                skipWhitespace()
                expect(':')
                result[key] = parseValue()
                skipWhitespace()
                when (next()) {
                    ',' -> continue
                    '}' -> break
                    else -> fail("Expected ',' or '}' in object")
                }
            }
            return result
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            val result = ArrayList<Any?>()
            skipWhitespace()
            if (peek() == ']') { pos++; return result }
            while (true) {
                result.add(parseValue())
                skipWhitespace()
                when (next()) {
                    ',' -> continue
                    ']' -> break
                    else -> fail("Expected ',' or ']' in array")
                }
            }
            return result
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (pos >= text.length) fail("Unterminated string")
                val c = text[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> sb.append(parseEscape())
                    c < ' ' -> fail("Unescaped control character in string")
                    else -> sb.append(c)
                }
            }
        }

        private fun parseEscape(): Char {
            if (pos >= text.length) fail("Unterminated escape")
            return when (val c = text[pos++]) {
                '"' -> '"'
                '\\' -> '\\'
                '/' -> '/'
                'n' -> '\n'
                'r' -> '\r'
                't' -> '\t'
                'b' -> '\b'
                'f' -> '\u000C'
                'u' -> {
                    if (pos + 4 > text.length) fail("Invalid unicode escape")
                    val code = text.substring(pos, pos + 4).toIntOrNull(16) ?: fail("Invalid unicode escape")
                    pos += 4
                    code.toChar()
                }
                else -> fail("Invalid escape: \\$c")
            }
        }

        private fun parseBoolean(): Boolean = when {
            text.startsWith("true", pos) -> { pos += 4; true }
            text.startsWith("false", pos) -> { pos += 5; false }
            else -> fail("Invalid literal")
        }

        private fun parseNull(): Any? = if (text.startsWith("null", pos)) {
            pos += 4
            null
        } else {
            fail("Invalid literal")
        }

        private fun parseNumber(): Any {
            val start = pos
            if (peek() == '-') pos++
            while (pos < text.length && text[pos].isDigit()) pos++
            var isInteger = true
            if (pos < text.length && text[pos] == '.') {
                isInteger = false
                pos++
                while (pos < text.length && text[pos].isDigit()) pos++
            }
            if (pos < text.length && (text[pos] == 'e' || text[pos] == 'E')) {
                isInteger = false
                pos++
                if (pos < text.length && (text[pos] == '+' || text[pos] == '-')) pos++
                while (pos < text.length && text[pos].isDigit()) pos++
            }
            val token = text.substring(start, pos)
            if (token.isEmpty() || token == "-") fail("Invalid number")
            // Prefer Long for integral values (e.g. iat/exp timestamps); fall back to Double.
            return if (isInteger) token.toLongOrNull() ?: token.toDouble() else token.toDouble()
        }

        private fun skipWhitespace() {
            while (pos < text.length && text[pos].isWhitespace()) pos++
        }

        private fun peek(): Char {
            if (pos >= text.length) fail("Unexpected end of input")
            return text[pos]
        }

        private fun next(): Char {
            if (pos >= text.length) fail("Unexpected end of input")
            return text[pos++]
        }

        private fun expect(c: Char) {
            if (pos >= text.length || text[pos] != c) fail("Expected '$c'")
            pos++
        }

        private fun fail(message: String): Nothing = throw ParseException("$message at position $pos")
    }
}
