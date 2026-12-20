// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.0
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 = "5d68712057a7f8b61db8a9dc6ce4565584de389f2caf33223ce5efc87fb398a5";

function isValidSha256(hex) {
  return typeof hex === "string" && /^[0-9a-fA-F]{64}$/.test(hex.trim());
}

async function initNativeFix() {
  const sha = SO_SHA256.trim();
  if (!isValidSha256(sha)) {
    phoenix.log.warn(
      "[BluetoothHFPFix] SO_SHA256 is not stamped yet; attach libbluetooth_hfp_fix-arm64.so to a release and stamp its 64-hex SHA-256"
    );
    return;
  }

  for (let attempt = 0; attempt < 10; attempt++) {
    const nativeApi = globalThis.phoenix?.native;
    if (nativeApi && typeof nativeApi.load === "function") {
      await nativeApi.load(SO_URL, sha.toLowerCase());
      phoenix.log.info("[BluetoothHFPFix] Native A2DP audio fix loaded");
      return;
    }
    await new Promise((r) => setTimeout(r, 250));
  }

  phoenix.log.error("[BluetoothHFPFix] phoenix.native.load was not available");
}

initNativeFix().catch((err) => {
  phoenix.log.error(`[BluetoothHFPFix] Failed to load native fix: ${err}`);
});
