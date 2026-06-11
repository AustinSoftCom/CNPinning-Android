// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.testcnpinning

import android.app.Application
import com.austinsoft.cnpinning.CNPinningManager
import com.austinsoft.cnpinning.CNPinningTrustManager
import com.austinsoft.cnpinning.android.fromAsset
import okhttp3.OkHttpClient

/**
 * Builds and holds a shared [OkHttpClient] whose TLS trust enforces commonName pinning.
 *
 * This is the Android analog of `TestCNPinningApp.swift`, which builds a pinned `URLSession` once
 * and exposes it to the UI. On iOS the configuration is read from the app's `Info.plist`; here the
 * `cnpinning-android` artifact's [CNPinningManager.Companion.fromAsset] reads the same structure
 * from a bundled JSON asset using the app's `Context`.
 */
class TestCNPinningApplication : Application() {

    /** A shared client that performs default trust evaluation and then commonName pinning. */
    val pinnedClient: OkHttpClient by lazy { buildPinnedClient() }

    private fun buildPinnedClient(): OkHttpClient {
        // This app ships no Android Network Security Configuration, so there is nothing that could
        // conflict with CN pinning and no NSC resource to pass. An app that *did* have one would add
        // it — CNPinningManager.fromAsset(this, CONFIG_ASSET, R.xml.network_security_config) — to have
        // the loader reject a conflicting NSC (a <pin-set>/<trust-anchors>) with CNParseError.NscConflict.
        // (Android doesn't expose the app's NSC resource id through the public SDK, so it can't be
        // discovered automatically — you supply it.)
        val pinningManager = CNPinningManager.fromAsset(this, CONFIG_ASSET)

        val trustManager = CNPinningTrustManager(pinningManager)
        return OkHttpClient.Builder()
            .sslSocketFactory(CNPinningTrustManager.sslContext(trustManager).socketFactory, trustManager)
            .build()
    }

    companion object {
        private const val CONFIG_ASSET = "cnpinning.json"
    }
}
