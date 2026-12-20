// @description Keeps Bluetooth headphones in high-quality A2DP stereo during Discord voice calls (blocks HFP/SCO + low-latency GAME audio routing)
// @version 1.0.0
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL = "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 = "__SHA256_PLACEHOLDER__";

(async () => {
  try {
    await phoenix.native.load(SO_URL, SO_SHA256);
    phoenix.log.info("[BluetoothHFPFix] Native A2DP audio fix loaded");
  } catch (err) {
    phoenix.log.error(`[BluetoothHFPFix] Failed to load native fix: ${err}`);
  }
})();
