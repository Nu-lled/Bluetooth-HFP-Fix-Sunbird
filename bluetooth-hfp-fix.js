// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.0
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 =
  "ab50a66d88ceff375914e13b34fdd4008106f36aba389a280b70bcc28cefe68e";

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
