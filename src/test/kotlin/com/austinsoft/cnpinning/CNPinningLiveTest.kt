// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning

import com.austinsoft.cnpinning.CNChainLink.LinkType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException

/**
 * End-to-end ports of the Apple live tests, exercising the full [CNPinningTrustManager] +
 * HTTPS path against https://www.austinsoft.com/pinning-test.html.
 *
 * These run as part of the default suite — mirroring the iOS live tests, which are not gated — so
 * they require network access (and the server's real certificate).
 */
class CNPinningLiveTest {

    private val url = URI("https://www.austinsoft.com/pinning-test.html").toURL()
    private val expectedBody =
        "<HTML><HEAD><TITLE>CN Pinning</TITLE></HEAD><BODY>CN-Pinning-Test-OK</BODY></HTML>\n"

    private fun pinnedConnection(manager: CNPinningManager): HttpsURLConnection {
        val trustManager = CNPinningTrustManager(manager)
        return (url.openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = CNPinningTrustManager.sslContext(trustManager).socketFactory
        }
    }

    @Test
    fun validatePinnedLiveSucceeds() {
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf(
                "www.austinsoft.com" to CNConfiguration(
                    includesSubdomains = false,
                    chains = listOf(
                        CNChain(
                            listOf(
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "ISRG Root X"),
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R"),
                                CNChainLink(LinkType.EXACT, "austinsoft.com"),
                            )
                        )
                    ),
                )
            )
        )
        val conn = pinnedConnection(manager)
        assertEquals(200, conn.responseCode)
        assertEquals(expectedBody, conn.inputStream.bufferedReader().use { it.readText() })
    }

    @Test
    fun validatePinnedLiveFails() {
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf(
                "www.austinsoft.com" to CNConfiguration(
                    includesSubdomains = false,
                    chains = listOf(
                        CNChain(
                            listOf(
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "ISRG Root X"),
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R"),
                                // The certificate is for austinsoft.com, not www.austinsoft.com.
                                CNChainLink(LinkType.EXACT, "www.austinsoft.com"),
                            )
                        )
                    ),
                )
            )
        )
        val conn = pinnedConnection(manager)
        assertThrows<SSLHandshakeException> { conn.responseCode }
    }

    @Test
    fun validatePinnedLiveUnpinned() {
        val manager = CNPinningManager(
            domainConfigurationMap = mapOf(
                // Pin only the top-level domain, not the www subdomain, so the host is not pinned.
                "austinsoft.com" to CNConfiguration(
                    includesSubdomains = false,
                    chains = listOf(
                        CNChain(
                            listOf(
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "ISRG Root X"),
                                CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R"),
                                CNChainLink(LinkType.EXACT, "austinsoft.com"),
                            )
                        )
                    ),
                )
            )
        )
        val conn = pinnedConnection(manager)
        assertEquals(200, conn.responseCode)
        assertEquals(expectedBody, conn.inputStream.bufferedReader().use { it.readText() })
    }
}
