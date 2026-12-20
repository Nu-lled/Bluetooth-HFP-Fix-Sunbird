// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.2
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 =
  "ccf71fb6d47ac891d18fe7774d01c081a2a6bbb94a0b209446e923f558970726";

(async () => {
  if (!phoenix.native || typeof phoenix.native.load !== "function") {
    phoenix.log.info(
      "[BluetoothHFPFix] Waiting for native permission approval (Sunbird will reload this plugin once allowed)"
    );
    return;
  }

  try {
    const libId = await phoenix.native.load(SO_URL, SO_SHA256);
    phoenix.log.info(
      `[BluetoothHFPFix] Native A2DP audio fix loaded (library id ${libId})`
    );
  } catch (err) {
    phoenix.log.error(
      `[BluetoothHFPFix] Failed to load native fix: ${err?.message ?? err}`
    );
  }
})();
