// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls
// @version 1.0.6
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 =
  "5485f9df8d57f55a8ac60c30b0eab0ff8182cec649b4fadb546793a39334e0da";

let loadedLibId = null;

function callNative(fn, arg) {
  if (loadedLibId !== null && phoenix.native && typeof phoenix.native.call === "function") {
    try {
      phoenix.native.call(loadedLibId, fn, String(arg));
    } catch (err) {
      phoenix.log.warn(`[BluetoothHFPFix] ${fn} failed: ${err?.message ?? err}`);
    }
  }
}

const settings = phoenix.settings.define({
  syncCallVolume: {
    title: "Separate Call Volume (Sync Call Slider)",
    description:
      "Links Discord voice to Android's Call slider and compensates Media slider changes",
    type: "switch",
    default: true,
    onChange(value) {
      callNative("sunbird_set_sync", value ? "1" : "0");
    },
  },
  gain: {
    title: "Call Volume Boost",
    description: "Base gain applied to Discord call audio (updates live)",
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
      callNative("sunbird_set_gain", value);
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
    callNative("sunbird_set_sync", settings.syncCallVolume ? "1" : "0");
    callNative("sunbird_set_gain", settings.gain || "200");
    phoenix.log.info(
      `[BluetoothHFPFix] Native A2DP audio fix loaded (library id ${loadedLibId}, sync=${settings.syncCallVolume}, boost=${settings.gain || "200"}%)`
    );
  } catch (err) {
    phoenix.log.error(
      `[BluetoothHFPFix] Failed to load native fix: ${err?.message ?? err}`
    );
  }
})();
