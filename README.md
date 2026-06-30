# CNPinning-Android

> Looking for the Apple (iOS) version? See [CNPinning-Apple](https://github.com/AustinSoftCom/CNPinning-Apple)

Certificate **Common Name (CN) pinning** for Android and the JVM — a faithful port of
[`CNPinning-Apple`](https://github.com/austinsoftcom/CNPinning-Apple).

`CNPinning-Android` lets OkHttp (or any `HttpsURLConnection` / `SSLSocket` stack) reject TLS
connections unless the server's certificate chain presents the Common Names you expect. Instead of
pinning a public key or a certificate's SHA-256 hash (which break the moment a certificate is
rotated), you pin against the **Common Names of the certificates in the chain** — using exact,
prefix, numeric-suffix, or suffix matching so that routine certificate renewals (e.g. `R10` → `R11`,
`Apple Public Server ECC CA 1 - G3`) don't break your app.

Validation always runs *in addition to* the platform's normal TLS evaluation: a connection only
succeeds when the OS trusts the chain, the certificate matches the hostname, **and** the chain's
Common Names match one of your pinned chains. The library is **fail-secure** — anything it cannot
verify *for the specified configuration* is rejected.

> For the design rationale, threat model, and how this compares to public-key and certificate-hash
> pinning, see the [white paper](https://www.austinsoft.com/white-papers/CNPinning.pdf).

---

## Table of contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration source](#configuration-source)
- [Programmatic configuration](#programmatic-configuration)
- [Match types](#match-types)
- [Discovering a server's CN chain](#discovering-a-servers-cn-chain)
- [Subdomain handling](#subdomain-handling)
- [Validation behavior](#validation-behavior)
- [Enterprise pinning](#enterprise-pinning)
- [Errors](#errors)
- [Security notes](#security-notes)
- [How it differs from CNPinning-Apple](#how-it-differs-from-cnpinning-apple)
- [Testing](#testing)
- [License](#license)

---

## How it works

1. You describe, per domain, one or more **certificate chains** you are willing to trust. A chain is
   an ordered list of "links," one per certificate, written **root → intermediate(s) → leaf** order
   (the order you read a chain top-down).
2. At connection time the TLS stack hands the library's **`CNPinningTrustManager`** the server's
   certificate chain, along with the connection's socket/engine (which carries the peer host).
3. The trust manager then, in order:
   - runs the platform's **standard trust evaluation** (expiry, signatures, trust to a system root);
   - verifies the leaf certificate's identity (SAN) matches the **hostname**;
   - has `CNPinningManager` extract the Common Name from each certificate and check whether the
     presented chain matches **all** the links of **any** chain you defined for that host.
   - The number of certificates presented must equal the number of links in a chain. Every
     certificate is checked — including the leaf and the root.
4. If a chain matches → the handshake proceeds. If it does not → a `CertificateException` aborts the
   handshake (surfacing as an `SSLHandshakeException` to your HTTP client).

> **Note on ordering:** developers define chains root → leaf because that's how humans read them, but
> the TLS stack delivers the chain leaf → root. The library reverses your definition internally so
> the two line up. You always write root → leaf.

### Caching note

OkHttp's `Cache` (and `HttpUrlConnection`'s response cache) returns a cached response without a new
TLS handshake — so no challenge reaches the trust manager, and no pinning occurs for that response.
This is correct (the cached response was pin-validated on its original fetch), but if your security
model requires *every* response to be pin-validated, disable or limit caching for pinned endpoints.

### Unpinned hosts

CNPinning applies pinning only to hosts you explicitly configure. Connections to hosts without a
configured pin set proceed with the platform's normal TLS validation — they are **allowed**, not
blocked. This matches the behavior of Android's and Apple's built-in pinning and standard pinning
libraries: pinning *adds* constraints to the hosts you choose to pin; it does **not** restrict
connections to only-pinned hosts. (Hostname and standard chain validation still apply to every host.)

A consequence to be aware of: if a host you intend to pin is misconfigured — a hostname typo, a
configuration that doesn't load, a pin set not applied to that host — connections to it are *allowed*
(unpinned), not blocked. Pinning misconfigurations fail open. Verify that your pin sets are actually
applied to the hosts you intend to protect.

---

## Requirements

- **Android API 24+** (the `cnpinning-android` configuration loaders use a property added in API 24;
  the example modules target `minSdk 29`).
- **JVM 17** language/runtime level.
- The core library uses only `java.security.cert.*`, `javax.net.ssl.*`, `javax.security.auth.x500.*`,
  and `java.net.*`, so it is a plain Kotlin/JVM artifact that drops into an Android app **or** any
  JVM project, and its full test suite runs on a desktop JVM with no emulator.

---

## Installation

### Gradle

```kotlin
dependencies {
    implementation("com.austinsoft:CNPinning-Android:1.0.0")

    // Optional: Context-based configuration loaders (reads JSON from assets / a <meta-data> entry).
    // This is the only piece that depends on the Android SDK; the core above does not.
    implementation("com.austinsoft:cnpinning-android:1.0.0")
}
```

The example app consumes both modules through a Gradle **composite build**, so it needs no publishing
step — see [`Examples/TestCNPinningApp`](Examples/TestCNPinningApp).

---

## Quick start

There are two pieces: a **pinning manager**, and a **`CNPinningTrustManager`** that you install on
your HTTP client.

```kotlin
import com.austinsoft.cnpinning.CNChain
import com.austinsoft.cnpinning.CNChainLink
import com.austinsoft.cnpinning.CNChainLink.LinkType
import com.austinsoft.cnpinning.CNConfiguration
import com.austinsoft.cnpinning.CNPinningManager
import com.austinsoft.cnpinning.CNPinningTrustManager
import okhttp3.OkHttpClient

// 1. Build a manager (written root → leaf).
val pinningManager = CNPinningManager(
    domainConfigurationMap = mapOf(
        "austinsoft.com" to CNConfiguration(
            includesSubdomains = false,
            chains = listOf(
                CNChain(
                    listOf(
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "ISRG Root X"), // root
                        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R"),           // intermediate
                        CNChainLink(LinkType.EXACT, "austinsoft.com"),          // leaf
                    )
                ),
            ),
        ),
    ),
)

// 2. Wrap it in a trust manager and install it on the client.
val trustManager = CNPinningTrustManager(pinningManager)
val client = OkHttpClient.Builder()
    .sslSocketFactory(CNPinningTrustManager.sslContext(trustManager).socketFactory, trustManager)
    .build()
```

Use `client` normally; a rejected connection fails the handshake with an `SSLHandshakeException`.
`CNPinningTrustManager` is a standard `X509ExtendedTrustManager`, so it also works with
`HttpsURLConnection` (set `sslSocketFactory` on the connection).

---

## Configuration source

Apple reads pinning configuration from the app's `Info.plist`. **Android has no equivalent** — every
real config location (`assets/`, a manifest `<meta-data>` entry, `res/raw`) needs a `Context`, and
there is no process-global `Bundle.main`. So the pure-JVM core takes the configuration **explicitly**
(the `CNPinningManager(...)` constructor above, or `CNPinningManager.fromConfiguration(map)`), and the
`Context`-bound convenience lives in the separate **`cnpinning-android`** artifact:

```kotlin
import com.austinsoft.cnpinning.android.fromAsset
import com.austinsoft.cnpinning.android.fromManifest

val manager = CNPinningManager.fromAsset(context)     // reads assets/cnpinning.json
val manager = CNPinningManager.fromManifest(context)  // reads a <meta-data> entry
```

`fromManifest` accepts either a raw-resource reference or an asset name:

```xml
<meta-data android:name="com.austinsoft.cnpinning.CONFIG" android:resource="@raw/cnpinning" />
```

The JSON mirrors the iOS plist structure:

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
            { "type": "exact",            "value": "austinsoft.com" }
          ]
        ]
      }
    }
  }
}
```

Notes:
- `chainSet` is a **set of chains, which are arrays**. List more than one chain when a host may be
  served from different certificate authorities (e.g. during a CA migration) — any **chain** matching
  the trust chain is enough.
- `includesSubdomains` is **required** (omitting it throws `CNParseError.MissingValue("includesSubdomains")`).
- If a link omits `type`, it defaults to `exact` (a warning is logged to stderr).
- **Network Security Config conflict.** Pass your NSC resource (e.g. `R.xml.network_security_config`)
  to `fromAsset` / `fromManifest` and the loaders reject an app whose NSC *also* overrides trust
  (`<pin-set>` and/or `<trust-anchors>`), throwing `CNParseError.NscConflict` rather than running two
  competing trust mechanisms — the analog of Apple's `atsConflict` check (see
  [Security notes](#security-notes)). Android doesn't expose the app's NSC resource through the public
  SDK, so it can't be discovered automatically; you supply the `R.xml.<name>` id (omitting it skips
  the check).

---

## Programmatic configuration

The constructor in [Quick start](#quick-start) *is* the programmatic API — useful for tests, for
configuration fetched at runtime, or if you prefer not to ship a JSON asset.

> **NOTE:** You can configure both a domain and a specific host (e.g. `apple.com` and `www.apple.com`)
> with different chains; an exact host match always wins over an `includesSubdomains` match (see
> [Subdomain handling](#subdomain-handling)).

### Building blocks

| Type | Purpose |
|------|---------|
| `CNPinningManager` | Holds all per-host configurations and performs validation. |
| `CNConfiguration`  | One host's settings: `includesSubdomains` + one or more chains. |
| `CNChain`          | One acceptable certificate chain, written root → leaf. |
| `CNChainLink`      | A single certificate's match rule: a `LinkType` and a `value`. |

- `CNConfiguration` rejects an empty `chainSet` (`CNParseError.NoChainsDefined`) and configurations
  with duplicate chains (`CNParseError.DuplicateChain(index)`).
- `CNChainLink` rejects an empty `value` (`CNParseError.MissingValue("<type> value")`).

---

## Match types

Each link matches one certificate's Common Name with one of these `CNChainLink.LinkType` values
(matching is **case-sensitive**):

| Type               | Matches when the CN…                                              | Example value | Matches | Doesn't match |
|--------------------|------------------------------------------------------------------|---------------|---------|---------------|
| `EXACT`            | equals the value exactly                                        | `austinsoft.com` | `austinsoft.com` | `www.austinsoft.com` |
| `PREFIX`           | begins with the value                                           | `DigiCert C` | `DigiCert C4` | `DigiCert ` |
| `PREFIX_WITH_NUMBER` | begins with the value, and the remainder is **all digits** (≥1) | `R` | `R10`, `R11` | `R`, `RX` |
| `SUFFIX`           | ends with the value                                            | `.apple.com` | `www.apple.com` | `apple.com` |

`PREFIX_WITH_NUMBER` is the key to surviving certificate rotation: CAs commonly roll names like
`R10` → `R11` or `Apple Public Server ECC CA 1 - G3` → `… - G4`. Pin the stable prefix and let the
trailing generation number float. (It uses the same broad Unicode numeric definition as Swift's
`Character.isNumber`.)

---

## Discovering a server's CN chain

To pin a host you need the Common Names of every certificate in its chain, in root → leaf order. The
repository ships a helper, **`printPins.py`**, that connects to a host and prints exactly that — one
Common Name per line, already in the order you write a `CNChain`.

```sh
python3 printPins.py <hostname>                 # one Common Name per line (default)
python3 printPins.py <hostname> --format json   # a complete cnpinning.json document
```

Requirements: **Python 3** (standard library only) and **`openssl`** on your `PATH` (the script shells
out to `openssl s_client` / `openssl x509`). It connects on port **443** and prints the Common Name of
each certificate **root → leaf**, one per line — filling in the true root if the server didn't
transmit it (common, since clients already hold roots).

```sh
$ python3 printPins.py austinsoft.com
ISRG Root X1
R13
austinsoft.com
```

Read top-to-bottom this is root → intermediate → leaf — the same order a `CNChain` is written.
Translate each line into a link, choosing match types that tolerate routine certificate renewals:

```kotlin
CNChain(
    listOf(
        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "ISRG Root X"), // ISRG Root X1, X2, …
        CNChainLink(LinkType.PREFIX_WITH_NUMBER, "R"),           // R10, R11, …
        CNChainLink(LinkType.EXACT, "austinsoft.com"),          // the leaf CN
    )
)
```

Guidelines when translating:
- **Include every line the script prints** (leaf *and* root included) — the link count must equal the
  number of certificates in the validated chain, or the chain never matches.
- Prefer `PREFIX_WITH_NUMBER` / `PREFIX` / `SUFFIX` over `EXACT` for CA certificates so renewals don't
  break your app; reserve `EXACT` for values you control and expect to be stable (often the leaf).
- If the host might be served by more than one CA, run the script periodically and capture each
  possibility as a separate chain in the `chainSet`. CA names are not permanent — when a CA rotates a
  root or intermediate, add the new chain (keeping the old one) so connections keep working across the
  transition.

### Generating a JSON config

`--format json` does the translation for you: it prints a complete `cnpinning.json` document, ready to
save into `assets/` (or `res/raw`) and load with `CNPinningManager.fromAsset(context)`. It applies the
same heuristic — a trailing run of digits becomes a `prefixWithNumber` link on the stable prefix;
everything else is pinned `exact`.

```sh
$ python3 printPins.py austinsoft.com --format json
{
  "CNPinningManager": {
    "PinnedDomains": {
      "austinsoft.com": {
        "includesSubdomains": false,
        "chainSet": [
          [
            {
              "type": "prefixWithNumber",
              "value": "ISRG Root X"
            },
            {
              "type": "prefixWithNumber",
              "value": "R"
            },
            {
              "type": "exact",
              "value": "austinsoft.com"
            }
          ]
        ]
      }
    }
  }
}
```

Pass `--includes-subdomains` to set `includesSubdomains` to `true` in the output (it defaults to
`false`). The document reflects only the single chain the host currently presents, with conservative
match types. **Review it before shipping** — you may want to relax a leaf entry to a `suffix` match, or
add a second chain for the host's other key type. Every certificate in the chain — including the
root — must match a link, so re-run and add the new chain when a CA rotates a root or intermediate.

> **Why prefix matching instead of a certificate/key hash?** Certificate lifetimes are collapsing —
> Let's Encrypt leaf certificates last up to 100 days, and the CA/Browser Forum's maximum drops to 47
> days in March 2029. A hash or key pin potentially breaks on every renewal; pinning the stable
> CA-name prefix survives rotation while still rejecting an unexpected authority. The full rationale is
> in the [design white paper](https://www.austinsoft.com/white-papers/CNPinning.pdf).

---

## Subdomain handling

When resolving the configuration for a host, `CNPinningManager`:

1. Uses an **exact** host match if one exists (regardless of `includesSubdomains`).
2. Otherwise, among configurations whose `includesSubdomains` is `true`, picks the one whose domain is
   a suffix of the host (`host` ends with `.` + `domain`), preferring the **longest** (most specific)
   matching domain.

So with `apple.com` (`includesSubdomains = true`) and `www.apple.com` (`includesSubdomains = true`)
both configured, a request to `sub.www.apple.com` resolves to the `www.apple.com` configuration
because it's the more specific suffix.

A host with **no** matching configuration is treated as *not pinned* (see [Unpinned hosts](#unpinned-hosts)).

---

## Validation behavior

In normal use you never call the manager directly — `CNPinningTrustManager` drives it during the
handshake. For each connection it runs **standard validation → hostname verification → pinning**, and
the outcome is:

| Situation | Result |
|-----------|--------|
| Standard trust evaluation fails | `CertificateException` (untrusted chain) — handshake aborts. |
| Hostname doesn't match the certificate | `CertificateException` — handshake aborts. |
| Host is **not** pinned | Pinning is skipped; the connection proceeds (standard + hostname checks already passed). |
| Chain matches a pinned chain | Handshake proceeds. |
| Cannot get trust / chain / Common Names, or the chain doesn't match | `CertificateException` — **fail-secure** reject. |

For custom integrations (not OkHttp/`HttpsURLConnection`) you can call the manager yourself with the
real peer certificate chain:

```kotlin
import com.austinsoft.cnpinning.CNChallenge
import com.austinsoft.cnpinning.AuthChallengeDisposition

when (manager.validate(CNChallenge(host, serverCertificates))) {
    AuthChallengeDisposition.PERFORM_DEFAULT_HANDLING -> { /* pin matched — proceed */ }
    AuthChallengeDisposition.CANCEL_AUTHENTICATION_CHALLENGE -> { /* pin failed — reject */ }
}
// validate(CNChallenge) throws CNPinningError.NotPinned when the host has no configuration;
// a completion-handler overload, validate(challenge) { disposition -> … }, returns false instead.
```

---

## Enterprise pinning

An enterprise can extend an app's pinning at runtime with a **signed policy**, without an app update —
useful when a managed device must trust a corporate TLS-inspection chain. Build the manager with an
`authenticationHost` (the login host, exempt from enterprise overrides so a policy fetched from it can
never re-pin it) and a `policySigningKey` (the `PublicKey` that every policy must verify against):

```kotlin
import com.austinsoft.cnpinning.CNPinningManager

val manager = CNPinningManager(
    domainConfigurationMap = mapOf(/* app-baked pins */),
    authenticationHost = "auth.example.com",
    policySigningKey = enterprisePublicKey, // java.security.PublicKey
)
// (CNPinningManager.fromConfiguration(...) takes the same two parameters.)
```

After a successful login, hand the manager the signed policy you fetched (the raw JWS bytes):

```kotlin
manager.applyEnterprisePolicy(signedPolicyBytes)   // first time (throws if one is already active)
manager.refreshEnterprisePolicy(signedPolicyBytes) // replace an active policy
manager.signOut()                                  // drop the policy (e.g. on logout)
```

An applied policy contributes its mappings only while the current time is within its `iat`/`exp`
window; once expired (or not yet valid) it is ignored during evaluation, falling back to the
app-baked pins. The active policy's window is available via `manager.enterprisePolicyIssuedAt` and
`manager.enterprisePolicyExpiry` (both `java.time.Instant?`, `null` when no policy is applied).

The policy is a **JWS** (RS256/384/512, ES256/384/512, or PS256/384/512) whose verified payload is JSON:
an `iat`/`exp` pair plus one entry per host (or `"*"` wildcard), each an array of chains in the same
root-to-leaf shape used elsewhere:

```json
{
  "iat": 1718000000,
  "exp": 1718600000,
  "*": [
    [ { "type": "exact",  "value": "Enterprise Root CA" },
      { "type": "suffix", "value": ".example.com" } ]
  ]
}
```

When a host is pinned, an enterprise configuration (an exact host match, else the `"*"` wildcard) is
tried **before** the app-baked configuration, so either an app chain *or* an enterprise chain may
satisfy the pin. Verification uses `java.security.Signature` and a small built-in JSON reader, so the
feature adds no third-party dependencies. ECDSA signatures use the ASN.1/DER (X9.62) encoding, matching
CNPinning-Apple, so one signed policy verifies on both platforms.

---

## Errors

### `CNParseError` — thrown while building a configuration

| Case | Cause |
|------|-------|
| `MissingValue(String)` | A required key is missing (`CNPinningManager`, `PinnedDomains`, `includesSubdomains`, `chainSet`) or a link's `value` is missing/empty (`"<type> value"`). |
| `InvalidType(String)` | A pinned-domain entry isn't a configuration map. |
| `InvalidLinkType(String)` | A link's `type` isn't one of the four supported values. |
| `NoChainsDefined` | A configuration's `chainSet` is empty. |
| `DuplicateChain(Int)` | The same chain appears twice in a `chainSet` (index of the duplicate). |
| `NscConflict` | The app's Network Security Configuration also overrides trust (`<pin-set>`/`<trust-anchors>`), which would conflict with CN pinning. The analog of Apple's `atsConflict`. |

> Apple's `noInfoPlist` has no Android analog — there is no `Info.plist` to load; the configuration is
> always supplied explicitly, so an absent/empty config surfaces as `MissingValue("CNPinningManager")`.

### `CNPinningError` — thrown during validation and enterprise policy application

| Case | Cause |
|------|-------|
| `NotPinned` | The challenged host has no matching pinned configuration. |
| `EnterpriseNotConfigured` | `applyEnterprisePolicy`/`refreshEnterprisePolicy` was called on a manager built without an `authenticationHost` and `policySigningKey`. |
| `ExistingEnterpriseConfiguration` | `applyEnterprisePolicy` was called while a policy is already active — call `signOut()` first, or use `refreshEnterprisePolicy`. |
| `MissingEnterpriseConfiguration` | `refreshEnterprisePolicy` was called before any policy was applied. |
| `InvalidJWSFormat` | The signed policy is not a valid JWS, or its signature does not verify against the `policySigningKey`. |

---

## Security notes

- Pinning runs **on top of** the platform's TLS evaluation — pinning is applied only after the OS has
  validated expiry, signatures, and trust to a system root. Pinning can never *loosen* the OS checks;
  it only adds to them.
- **Hostname verification is performed by the library.** A custom `X509TrustManager` is the component
  responsible for hostname verification once installed (the platform's endpoint-identification check
  lives in the *default* trust manager you replaced) — and forgetting it is the classic Android pinning
  vulnerability. So `CNPinningTrustManager` verifies the leaf's identity (SAN `dNSName` with wildcard
  rules, `iPAddress` for IP literals — RFC 6125 / RFC 2818; commonName is deprecated for host
  validation and is not consulted) on every connection with a known host, before applying the pin.
- **Network Security Config conflict.** When you hand the loaders your NSC resource id, they reject an
  app that *also* pins via Android's Network Security Configuration (`<pin-set>`/`<trust-anchors>`),
  failing fast with `NscConflict` rather than running two competing trust mechanisms. Android doesn't
  expose the app's NSC resource id through the public SDK (`ApplicationInfo.networkSecurityConfigRes`
  is `@hide`) and the effective NSC isn't readable as data, so it can't be auto-discovered — you pass
  `R.xml.<name>`; the pure-JVM core can't read it at all without a `Context`.
- The library is **fail-secure**: a missing server trust, an unreadable or incomplete chain, or a
  certificate without a readable Common Name all result in rejection. Use `printPins.py` to be certain
  your chain is complete.
- **commonName *chain* pinning, not single-key pinning.** The library pins the commonName of every
  certificate in the already-validated chain (root → intermediate → leaf, with an exact count match),
  so it captures the full trust-path structure rather than a single key — a chain built under any other
  CA naming scheme is rejected even though it chains to a trusted root, and, unlike single-key SPKI
  pinning, it survives key rotation. Choose link rules deliberately: looser rules (`PREFIX`/`SUFFIX`)
  widen what matches, an `EXACT` leaf is the tightest.
- Plan for rotation: prefer `PREFIX_WITH_NUMBER`/`PREFIX`/`SUFFIX` for CA links, and list multiple
  chains in a `chainSet` so a CA migration doesn't require an app update.

See the [white paper](https://www.austinsoft.com/white-papers/CNPinning.pdf) for the complete threat
model and the reasoning behind these trade-offs.

---

## How it differs from CNPinning-Apple

The domain model (`CNChainLink`, `CNChain`, `CNConfiguration`, `CNPinningManager`, the match types,
the matching/parsing logic, and the `toString()`/`description` shapes) is a direct, behavior-preserving
port. The differences are all at the platform edges, where iOS concepts are replaced by their idiomatic
Android/JVM equivalents:

| `CNPinning-Apple` (Swift) | `CNPinning-Android` (Kotlin) |
|---|---|
| `URLSession.cnPinningManager` + a `URLSessionDelegate` | **`CNPinningTrustManager`** (an `X509ExtendedTrustManager`) installed on the HTTP client |
| `Info.plist` via `Bundle.main.infoDictionary` | Explicit config map, or the `Context`-based `fromAsset` / `fromManifest` loaders (`cnpinning-android` artifact) |
| App Transport Security pinning conflict (`atsConflict`) | Network Security Configuration conflict (`NscConflict`) |
| `URLSession` performs hostname verification | **The library performs hostname verification** (a custom trust manager must) |
| `SecTrust` / `SecCertificate`, `URLAuthenticationChallenge` | `CNChallenge`, and the internal `CNSecTrust`/`CNSecCertificate` test seam |
| `OSCalls` (struct of `@Sendable` closures) | `OsCalls` (internal class of function properties) |
| Enterprise policy held in a `Mutex<CNEnterprisePolicy?>` | Held in a lock-guarded field (`synchronized`) |
| `SecKey` + `SecKeyVerifySignature` for JWS | `java.security.PublicKey` + `java.security.Signature` |
| `JSONDecoder`/`JSONEncoder` (Foundation) for the policy payload | A small internal JSON reader/writer (no third-party dependency) |

A few preserved-but-relocated behaviors worth calling out:

- **Standard validation runs *inside* the library.** Apple returns `.performDefaultHandling` and lets
  `URLSession` evaluate the chain; on Android the trust manager invokes the system default
  `X509ExtendedTrustManager` itself (the `OsCalls.performDefaultTrust` seam) before pinning.
- **Chain completion.** TLS servers usually omit the root (it lives in the trust store). The library
  appends the trusted root by subject lookup — the same technique OkHttp's `CertificateChainCleaner`
  uses — so pinning evaluates the same full chain the OS validated, exactly as Apple's
  `SecTrustCopyCertificateChain` returns it. This is why you pin the root's CN too.
- **Hostname verification is a self-contained matcher**, not a deferral to the OS:
  `HttpsURLConnection.getDefaultHostnameVerifier()` is a real verifier on Android but a no-op on the
  desktop JVM (where the test suite runs), so a single, fully-tested matcher is used on both platforms.

---

## Testing

Every platform-security operation is behind the internal `OsCalls` seam (standard trust evaluation,
hostname verification, server trust, certificate chain, and each Common Name), so the matching logic is
fully testable with injected, deterministic data — no emulator, no real certificates.

```sh
./gradlew test
```

The suite (including 3 live end-to-end tests against `https://www.austinsoft.com/pinning-test.html`,
which run by default and need network access, mirroring the iOS live tests) exercises parsing, each
match type, subdomain resolution, the SAN/wildcard/IP hostname matcher, fail-secure paths, and live
pinning against a real host. It ships a JaCoCo report (`./gradlew test` finalizes `jacocoTestReport`)
and reaches **100% line coverage**, ~99% branch/instruction (the remainder being Kotlin-generated
`data class`/accessor synthetics).

A runnable Android example app lives in [`Examples/TestCNPinningApp`](Examples/TestCNPinningApp): it
builds a pinned `OkHttpClient` from a bundled JSON config via `CNPinningManager.fromAsset(context)` and
fetches `https://austinsoft.com/` on a button tap.

```sh
cd Examples/TestCNPinningApp && ./gradlew :app:installDebug
```

---

## License

MIT License. Copyright © 2026 AustinSoft.com. See [LICENSE.txt](LICENSE.txt).
