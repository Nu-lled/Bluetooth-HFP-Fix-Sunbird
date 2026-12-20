// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.0
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 =
  "5d68712057a7f8b61db8a9dc6ce4565584de389f2caf33223ce5efc87fb398a5";

async function sleepMs(ms) {
  if (typeof phoenix !== "undefined" && typeof phoenix.sleep === "function") {
    await phoenix.sleep(ms);
  }
}

async function initNativeFix() {
  for (let i = 0; i < 20; i++) {
    const api =
      (typeof phoenix !== "undefined" && phoenix?.native) ||
      globalThis?.phoenix?.native;
    if (api && typeof api.load === "function") {
      await api.load(SO_URL, SO_SHA256);
      phoenix.log.info("[BluetoothHFPFix] Native A2DP audio fix loaded");
      return;
    }
    await sleepMs(100);
  }
  phoenix.log.error("[BluetoothHFPFix] phoenix.native.load was not available");
}

initNativeFix().catch((err) => {
  phoenix.log.error(`[BluetoothHFPFix] Failed to load native fix: ${err}`);
});
