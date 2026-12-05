# Unfiddle

A Burp Suite extension that **imports saved HTTP capture files into a Proxy-style
viewer tab** inside Burp.

Supported formats:

| Format | Extensions | Source |
|---|---|---|
| Fiddler SAZ (Session Archive Zip) | `.saz` | Fiddler, [OgaSazSave](https://github.com/OgaworldEX/BurpExtender_OgaSazSave) |
| HTTP Archive | `.har` | Browsers (DevTools), proxies, many tools |
| mitmproxy flows | `.flow`, `.flows`, `.mitm` | mitmproxy / mitmdump |

Open a capture and browse its requests/responses the way you would read Burp's
Proxy history — then replay, add sessions to the Target **site map**, or send any
session on to Repeater, Intruder, Comparer, Decoder or Organizer.

Use **Add to Site Map** on the toolbar to push the whole selected file into
Burp's Target site map (so passive scanning and target analysis can use it), or
right-click a single session → **Add to Site Map**.

## Build

The extension targets the Burp **Montoya API** and builds with Gradle:

```sh
./gradlew build
```

The Montoya API is pulled from Maven as a `compileOnly` dependency — it is
provided by Burp at runtime and is **not** bundled into the jar. The build
produces `build/libs/Unfiddle.jar`. A JDK 17 or newer is required.

## Install

**Extensions → Installed → Add** → Extension type **Java** → select
`build/libs/Unfiddle.jar`.

To pick up a rebuilt jar, remove and re-add the extension (or untick/retick it).
