// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.cnpinning.android

import android.content.Context
import android.content.pm.PackageManager
import com.austinsoft.cnpinning.CNParseError
import com.austinsoft.cnpinning.CNPinningManager
import org.json.JSONArray
import org.json.JSONObject
import org.xmlpull.v1.XmlPullParser

/**
 * `Context`-based configuration loaders for [CNPinningManager] — the Android counterpart to Apple's
 * `init()` that reads `Bundle.main.infoDictionary`.
 *
 * The pure-JVM core cannot read app metadata on its own (every Android source — `assets/`,
 * `<meta-data>`, `res/raw` — requires a `Context`, and there is no process-global `Bundle.main`
 * equivalent). These extensions supply that `Context`-bound step and hand the parsed map to
 * [CNPinningManager.fromConfiguration], keeping the SDK dependency out of the core library.
 *
 * The expected JSON mirrors the iOS plist shape:
 * ```
 * { "CNPinningManager": { "PinnedDomains": { "<domain>": {
 *     "includesSubdomains": <Bool>,
 *     "chainSet": [ [ { "type": "<linkType>", "value": "<String>" }, … ] ]
 * } } } }
 * ```
 */

/** The default `assets/` filename and `<meta-data>` key used when none is supplied. */
const val DEFAULT_CONFIG_ASSET: String = "cnpinning.json"
const val DEFAULT_CONFIG_META_DATA: String = "com.austinsoft.cnpinning.CONFIG"

/**
 * Builds a manager from a JSON config bundled in `assets/` (default `cnpinning.json`).
 *
 * Pass [networkSecurityConfigRes] (e.g. `R.xml.network_security_config`) to also reject a Network
 * Security Configuration that conflicts with CN pinning (see [networkSecurityConfigHasConflict]); the
 * default of `0` skips that check.
 *
 * @throws CNParseError if the asset is absent or malformed, or [CNParseError.NscConflict] if the given
 *   NSC resource overrides trust evaluation.
 */
fun CNPinningManager.Companion.fromAsset(
    context: Context,
    assetName: String = DEFAULT_CONFIG_ASSET,
    networkSecurityConfigRes: Int = 0,
): CNPinningManager {
    val json = try {
        context.assets.open(assetName).bufferedReader().use { it.readText() }
    } catch (e: java.io.IOException) {
        throw CNParseError.MissingValue(assetName)
    }
    return fromConfiguration(
        JSONObject(json).toConfigurationMap(),
        hasNetworkSecurityConfigConflict = context.networkSecurityConfigHasConflict(networkSecurityConfigRes),
    )
}

/**
 * Builds a manager from a manifest `<meta-data>` entry (the closest analog to the iOS Info.plist).
 * The entry's value may be either a raw-resource reference (`android:resource="@raw/cnpinning"`) or
 * the name of an `assets/` file (`android:value="cnpinning.json"`):
 *
 * ```xml
 * <meta-data android:name="com.austinsoft.cnpinning.CONFIG" android:resource="@raw/cnpinning" />
 * ```
 *
 * @throws CNParseError if the entry is absent or the referenced config is malformed.
 */
fun CNPinningManager.Companion.fromManifest(
    context: Context,
    metaDataName: String = DEFAULT_CONFIG_META_DATA,
    networkSecurityConfigRes: Int = 0,
): CNPinningManager {
    val metaData = context.packageManager
        .getApplicationInfo(context.packageName, PackageManager.GET_META_DATA)
        .metaData
        ?: throw CNParseError.MissingValue(metaDataName)

    // android:resource yields a non-zero resource id; android:value yields the asset filename string.
    val resourceId = metaData.getInt(metaDataName, 0)
    if (resourceId != 0) {
        val json = context.resources.openRawResource(resourceId)
            .bufferedReader().use { it.readText() }
        return fromConfiguration(
            JSONObject(json).toConfigurationMap(),
            hasNetworkSecurityConfigConflict = context.networkSecurityConfigHasConflict(networkSecurityConfigRes),
        )
    }

    val assetName = metaData.getString(metaDataName) ?: throw CNParseError.MissingValue(metaDataName)
    return fromAsset(context, assetName, networkSecurityConfigRes)
}

/** The NSC elements that override the platform's default trust evaluation and so conflict with CNPinning. */
private val CONFLICTING_NSC_TAGS = setOf("pin-set", "trust-anchors")

/**
 * Returns whether the Network Security Configuration XML resource [networkSecurityConfigRes] overrides
 * trust evaluation in a way that conflicts with CNPinning — i.e. it declares certificate pinning
 * (`<pin-set>`) and/or a custom set of trust anchors (`<trust-anchors>`).
 *
 * This is the Android analog of Apple checking the `Info.plist` for an App Transport Security
 * `NSPinnedDomains` entry, so the loaders can fail fast with [CNParseError.NscConflict] instead of
 * silently running two competing trust mechanisms.
 *
 * **You must supply the resource id** (e.g. `R.xml.network_security_config`): Android does not expose
 * the app's `networkSecurityConfig` resource through the public SDK
 * (`ApplicationInfo.networkSecurityConfigRes` is `@hide`), and the effective NSC isn't readable as
 * data, so it can't be discovered automatically. A value of `0` (the default for the loaders) means
 * "no NSC resource to check" and returns `false`.
 */
fun Context.networkSecurityConfigHasConflict(networkSecurityConfigRes: Int): Boolean {
    if (networkSecurityConfigRes == 0) return false
    return resources.getXml(networkSecurityConfigRes).use { parser ->
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && parser.name in CONFLICTING_NSC_TAGS) return@use true
            event = parser.next()
        }
        false
    }
}

// --- Minimal org.json -> Map/List adapters so the JSON matches the core's expected map shape. ---

private fun JSONObject.toConfigurationMap(): Map<String, Any?> = buildMap {
    for (key in keys()) put(key, this@toConfigurationMap.get(key).unwrapJson())
}

private fun JSONArray.toList(): List<Any?> = (0 until length()).map { get(it).unwrapJson() }

private fun Any?.unwrapJson(): Any? = when (this) {
    is JSONObject -> toConfigurationMap()
    is JSONArray -> toList()
    JSONObject.NULL -> null
    else -> this
}
