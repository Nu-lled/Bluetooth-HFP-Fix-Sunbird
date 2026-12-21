// @name Bluetooth HFP Fix
// @description Keeps Bluetooth headphones in A2DP stereo during Discord voice calls with independent call volume
// @version 2.0.0
// @author Nu-lled
// @platform android-arm64
// @permissions native

const SO_URL =
  "https://github.com/Nu-lled/Bluetooth-HFP-Fix-Sunbird/releases/latest/download/libbluetooth_hfp_fix-arm64.so";
const SO_SHA256 = "fdd5ba63eb944527c4a521367adccafabb3258a2a4212eb31582cc7f7df4fde1";

let loadedLibId = null;
let unloaded = false;

function callNative(fn, arg = "") {
  if (
    !unloaded &&
    loadedLibId !== null &&
    phoenix.native &&
    typeof phoenix.native.call === "function"
  ) {
    try {
      return phoenix.native.call(loadedLibId, fn, String(arg));
    } catch (err) {
      phoenix.log.warn(`[BluetoothHFPFix] ${fn} failed: ${err?.message ?? err}`);
    }
  }
  return null;
}

function pushConfig(overrides = {}) {
  const cfg = {
    route: overrides.routeMode ?? settings.routeMode ?? "0",
    sync: (overrides.syncCallVolume ?? settings.syncCallVolume) ? "1" : "0",
    comp: overrides.compSpan ?? settings.compSpan ?? "36",
    gain: overrides.gain ?? settings.gain ?? "200",
    duck: (overrides.antiDucking ?? settings.antiDucking) ? "1" : "0",
    agc: (overrides.autoLevel ?? settings.autoLevel) ? "1" : "0",
    mic: overrides.micPreset ?? settings.micPreset ?? "1",
    btonly: (overrides.btOnly ?? settings.btOnly) ? "1" : "0",
  };

  const payload = Object.entries(cfg)
    .map(([k, v]) => `${k}=${v}`)
    .join(";");
  callNative("sunbird_set_config", payload);
}

const settings = phoenix.settings.define({
  syncCallVolume: {
    title: "Separate Call Volume",
    description:
      "Links Discord voice to Android's Call slider and cancels Media slider changes",
    type: "switch",
    default: true,
    onChange(value) {
      pushConfig({ syncCallVolume: value });
    },
  },
  antiDucking: {
    title: "Anti-Ducking",
    description: "Prevents Discord from lowering music or YouTube volume during calls",
    type: "switch",
    default: true,
    onChange(value) {
      pushConfig({ antiDucking: value });
    },
  },
  autoLevel: {
    title: "Voice Auto-Leveler (AGC)",
    description: "Gently boosts quiet voices and tames loud spikes during calls",
    type: "switch",
    default: false,
    onChange(value) {
      pushConfig({ autoLevel: value });
    },
  },
  btOnly: {
    title: "Only Active on Bluetooth",
    description:
      "Bypass hooks when no Bluetooth headset is connected so speakerphone/earpiece work normally",
    type: "switch",
    default: false,
    onChange(value) {
      pushConfig({ btOnly: value });
    },
  },
  checkStatus: {
    title: "Check Live Audio Status",
    type: "button",
    onPress() {
      const status = callNative("sunbird_get_status");
      const msg = status || "Native fix not loaded yet";
      if (phoenix.ui && typeof phoenix.ui.toast === "function") {
        phoenix.ui.toast(msg);
      } else {
        phoenix.log.info(`[BluetoothHFPFix] ${msg}`);
      }
    },
  },
  routeMode: {
    title: "Audio Routing Mode (rejoin call to apply)",
    type: "select",
    default: "0",
    options: [
      { value: "0", label: "A2DP Stereo — Low Latency (Recommended)" },
      { value: "1", label: "A2DP Stereo — Normal Media (Anti-crackle fallback)" },
    ],
    onChange(value) {
      pushConfig({ routeMode: value });
    },
  },
  compSpan: {
    title: "Media Slider Compensation (Bluetooth AVRCP)",
    type: "select",
    default: "36",
    options: [
      { value: "0", label: "Auto (System dB table + AVRCP fallback)" },
      { value: "24", label: "24 dB (Light AVRCP)" },
      { value: "30", label: "30 dB (Medium AVRCP)" },
      { value: "36", label: "36 dB (Recommended AVRCP)" },
      { value: "42", label: "42 dB (Strong AVRCP)" },
      { value: "48", label: "48 dB (Maximum AVRCP)" },
    ],
    onChange(value) {
      pushConfig({ compSpan: value });
    },
  },
  gain: {
    title: "Call Volume Boost",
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
      pushConfig({ gain: value });
    },
  },
  micPreset: {
    title: "Microphone Input Mode (rejoin call to apply)",
    type: "select",
    default: "1",
    options: [
      { value: "1", label: "Generic (Prevents playback volume drop)" },
      { value: "6", label: "Voice Recognition (Raw mic)" },
      { value: "0", label: "Default (Unmodified Discord mic)" },
    ],
    onChange(value) {
      pushConfig({ micPreset: value });
    },
  },
});

if (typeof phoenix.onUnload === "function") {
  phoenix.onUnload(() => {
    unloaded = true;
    loadedLibId = null;
  });
}

(async () => {
  if (!phoenix.native || typeof phoenix.native.load !== "function") {
    phoenix.log.info(
      "[BluetoothHFPFix] Waiting for native permission approval (Sunbird will reload once allowed)"
    );
    return;
  }

  try {
    const id = await phoenix.native.load(SO_URL, SO_SHA256);
    if (unloaded) return;
    loadedLibId = id;
    pushConfig();
    phoenix.log.info(`[BluetoothHFPFix] Native A2DP fix loaded (library id ${loadedLibId})`);
  } catch (err) {
    if (!unloaded) {
      phoenix.log.error(
        `[BluetoothHFPFix] Failed to load native fix: ${err?.message ?? err}`
      );
    }
  }
})();
