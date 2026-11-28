### Notice: this project was created using generative AI (Gemini Hydrogen).
# Microsoft Tag (HCCB) Replacement Server & Tools

A complete replacement backend, web encoder/scanner, and APK endpoint patcher for the discontinued Microsoft Tag (HCCB) Android app.

## Files

- **`tag_replacement_server.py`** — Self-hosted Python replacement server with a web admin panel:
  - Auto-assigns or accepts manual `Prefix` / `Code` IDs (`PPPPP_CCCCCCCCCC`)
  - Supports **Link (URL)**, **Text (In-App)**, and **Number (Dialer `tel:`)** tags
  - Optional tag **expiry date** (`<Status>Expired</Status>`)
  - **Featured Items** selector (up to 3 items served at `/feeds/featured` with 72×72 PNG icons)
  - In-app **Help** WebView (`/tag/Help/Android/default.aspx`)
  - Per-tag **view count** statistics persisted in `tag_links.json`
- **`patch_tag_apk.py`** — Reconfigures `assets/services.xml`, `c.smali`, and `g.smali` in `tag.apk` to point `Resolution`, `Feeds`, `Help`, and `Content` to your server URL (outputs an unsigned `tag_patched.apk` in the same folder).
- **`hccb_tag_studio.html`** — Browser-based HCCB Tag encoder and camera/image scanner.
- **`hccb_codec.py`** — Reference Python HCCB encoder, decoder, and PNG renderer.
- **`microsoft_tag_reverse_engineering.md`** — Technical specification of the HCCB codec and server protocol.

## Quick Start

### 1. Start the Replacement Server
```bash
pip install cryptography pillow
python3 tag_replacement_server.py --host 0.0.0.0 --port 516 --admin-port 517 --user user --password pass
```
Open the web panel at `http://127.0.0.1:517/` to create tags, download scannable SVG codes, and select up to 3 Featured Items.

### 2. Patch the APK (Requires `apktool` in `PATH`)
```bash
python patch_tag_apk.py --apk tag.apk --url http://YOUR_SERVER_IP:516
```
Sign the resulting `tag_patched.apk` (e.g., with `uber-apk-signer.jar`) and install it on your Android device.
