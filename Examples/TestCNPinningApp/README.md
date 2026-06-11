# TestCNPinningApp (Android)

A minimal example app demonstrating the `CNPinning-Android` library, mirroring the iOS
[`TestCNPinningApp`](https://github.com/austinsoftcom/CNPinning-Apple/Example). It shows the pinned host
and a **Test** button that fetches `https://austinsoft.com/pinning-test.html` over a commonName-pinned HTTP client,
then displays the returned HTML or the error.

## Building & running

```bash
cd CNPinning-Android/Examples/TestCNPinningApp
./gradlew :app:assembleDebug          # builds app-debug.apk
./gradlew :app:installDebug           # installs onto a running device/emulator
```

The app's `settings.gradle.kts` pulls in the library directly from this repository via
`includeBuild("../..")` — the analog of the iOS example depending on the local Swift package — so
there is nothing to publish first.

## How it maps to the iOS example

| iOS (`TestCNPinningApp`)                                  | Android (this app)                                            |
|-----------------------------------------------------------|---------------------------------------------------------------|
| `TestCNPinningApp.swift` builds a pinned `URLSession` once | `TestCNPinningApplication` builds a pinned `OkHttpClient` once |
| `CNPinningManager()` reads config from `Info.plist`        | `CNPinningManager.fromAsset(context)` reads it from `assets/cnpinning.json` |
| `TestCNPinningURLSessionDelegate` routes the challenge     | `CNPinningTrustManager` wired via `sslSocketFactory(...)`      |
| `ContentView.swift` (host label + Test button + result)    | `MainActivity` + `res/layout/activity_main.xml`               |

### Configuration

`app/src/main/assets/cnpinning.json` holds the same structure as the iOS `Info.plist`
`CNPinningManager` dictionary — it pins `austinsoft.com` and `captive.apple.com`:

```json
{
  "CNPinningManager": {
    "PinnedDomains": {
      "austinsoft.com": {
        "includesSubdomains": false,
        "chainSet": [
          [
            { "type": "prefixWithNumber", "value": "ISRG Root X" },
            { "type": "prefixWithNumber", "value": "R" },
            { "type": "suffix", "value": "austinsoft.com" }
          ]
        ]
      }
    }
  }
}
```

`TestCNPinningApplication` loads this asset in one line via `CNPinningManager.fromAsset(this, "cnpinning.json")`
from the `cnpinning-android` artifact, which reads the JSON, converts it to a `Map<String, Any?>`,
and hands it to the core's `CNPinningManager.fromConfiguration` — as described in the library README.
