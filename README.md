# Bluetooth-HFP-Fix-Sunbird

A native plugin for [Sunbird](https://github.com/sunbird-tools/sunbird), the client mod for Discord Phoenix, that keeps Bluetooth headphones in high-quality A2DP stereo during voice calls without root, APK rebuilding, or LSPlant.

| Plugin | What it does |
| :--- | :--- |
| [Bluetooth HFP Fix](./bluetooth-hfp-fix.js) | Blocks HFP/SCO switching and routes AAudio output through `USAGE_GAME` + `LOW_LATENCY` to reduce hitching and lag |

## Install

### From URL (recommended)

1. Copy the release asset URL: `https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/bluetooth-hfp-fix.js`
2. In Discord, open **Settings → Sunbird → Plugins**, paste the URL, and install.
3. Accept the **native** permission prompt, then turn the plugin **on**.

### From file

1. Download `bluetooth-hfp-fix.js` and `libbluetooth_hfp_fix-arm64.so` from the latest [GitHub Release](https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest)
2. In Discord, open **Settings → Sunbird → Plugins → Install from file** and pick `bluetooth-hfp-fix.js`.
3. Accept the **native** permission prompt, then turn the plugin **on**.

To update, push a new `v*` tag to trigger a release (or reinstall from the updated release URL)—the SHA-256 stamped in `bluetooth-hfp-fix.js` must match the published `.so`.

> Plugins installed from a file or URL show as unverified: that's normal. Because this plugin declares `// @permissions native`, it loads a compiled `arm64-v8a` shared library (`libbluetooth_hfp_fix-arm64.so`) over HTTPS and verifies its SHA-256 before hooking.

## Development

Builds are automated via GitHub Actions (`.github/workflows/build.yml`) using the Android NDK and `CMakeLists.txt` to compile `plugin.c` into `libbluetooth_hfp_fix-arm64.so` and stamp its SHA-256 into `bluetooth-hfp-fix.js`.

- Permissions are declared at the top of `bluetooth-hfp-fix.js` via `// @permissions native` and `// @platform android-arm64`.
- Hooks run through Sunbird's native ABI (`api->hook` / ShadowHook) on `libaaudio.so` and `libbinder.so` (`BpBinder::transact`).

## Credits

- **Bluetooth HFP Fix** — built for [Sunbird](https://github.com/sunbird-tools/sunbird) using its `phoenix.native` ABI.

## License

MIT
