// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.4
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 =
  "1c8d12f41c21d55f518030d0715e09a44de84e155781afd32e1dd0bc096c29c7";

let loadedLibId = null;

function applyGain(value) {
  if (loadedLibId !== null && phoenix.native && typeof phoenix.native.call === "function") {
    try {
      phoenix.native.call(loadedLibId, "sunbird_set_gain", String(value));
    } catch (err) {
      phoenix.log.warn(`[BluetoothHFPFix] Failed to update gain: ${err?.message ?? err}`);
    }
  }
}

const settings = phoenix.settings.define({
  gain: {
    title: "Call Volume Boost",
    description: "Boosts Discord call audio to match A2DP media volume (updates live)",
    type: "select",
    default: "200",
    options: [
      { value: "100", label: "100% (No boost)" },
      { value: "150", label: "150% (+3.5 dB)" },
      { value: "200", label: "200% (+6 dB)" },
      { value: "250", label: "250% (+8 dB)" },
      { value: "300", label: "300% (+9.5 dB)" },
      { value: "400", label: "400% (+12 dB)" },
    ],
    onChange(value) {
      applyGain(value);
    },
  },
});

(async () => {
  if (!phoenix.native || typeof phoenix.native.load !== "function") {
    phoenix.log.info(
      "[BluetoothHFPFix] Waiting for native permission approval (Sunbird will reload this plugin once allowed)"
    );
    return;
  }

  try {
    loadedLibId = await phoenix.native.load(SO_URL, SO_SHA256);
    applyGain(settings.gain || "200");
    phoenix.log.info(
      `[BluetoothHFPFix] Native A2DP audio fix loaded (library id ${loadedLibId}, boost ${settings.gain || "200"}%)`
    );
  } catch (err) {
    phoenix.log.error(
      `[BluetoothHFPFix] Failed to load native fix: ${err?.message ?? err}`
    );
  }
})();
