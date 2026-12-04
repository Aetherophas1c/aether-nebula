# Chromium `158.0.8127.36` Consolidated Anti-Detect Patch Stack (`v158`)

> **Upstream Base**: `ungoogled-software/ungoogled-chromium` commit `cee9927bc2` (`158.0.8127.36`)  
> **Architecture**: 17 modular, LF-only, zero-fuzz (`patch -p1 --fuzz=0 --forward`) patches (`001`–`014` & `016`–`017` fingerprint hardening, plus `015` cross-platform Win/macOS/Linux CR158 build compatibility). Upstream `007-shadow-root.patch` is intentionally excluded.

| # | Patch | Scope |
| :-: | :--- | :--- |
| `001` | `001-fingerprint-switches.patch` | Declares & propagates all `--fingerprint*` / `--fingerprint-screen-*` / `--fingerprint-device-scale-factor` / `--fingerprint-font-dir` / `--timezone` / `--disable-spoofing` / `--fingerprint-refresh-rate` switches + registers data headers in `components/ungoogled/BUILD.gn` |
| `002` | `002-disable-runtime-enable.patch` | Neutralizes CDP `Runtime.enable` side-channel in V8 Inspector while keeping `Runtime.evaluate` functional |
| `003` | `003-ua-client-hints-and-platform.patch` | Authentic Chromium `158.0.8127.x` / Edge `158.x` UA & `Sec-CH-UA*` (including `embedder_support::GetUserAgentMetadata` browser+worker parity & desktop `bitness=64`/`wow64=false`/`formFactors=["Desktop"]`), mainstream macOS `15.1–15.7`, Intel Mac `x86` vs ARM `arm`, safe 64-bit FNV-1a/SplitMix64 seed parsing, `navigator.platform` & `navigator.webdriver`, plus desktop `maxTouchPoints=0` & `pointer:fine`/`hover:hover` lock |
| `004` | `004-headless-and-badflags.patch` | Replaces `"HeadlessChrome"` with `"Chrome"` and exempts `kHostResolverRules` & `kEnableUnsafeWebGPU` from `kBadFlags[]` infobar warnings |
| `005` | `005-hardware-concurrency-and-device-memory.patch` | Non-throwing safe deterministic seed/CLI parsing for `navigator.hardwareConcurrency` and W3C/Chrome `8.0f` cap for `navigator.deviceMemory` |
| `006` | `006-timezone-and-locale-isolation.patch` | Deterministic ICU + V8 `--timezone` lock and native per-process `--lang` override across Windows, macOS (`l10n_util_mac.mm` / `locale_mac.mm`), and Linux (`l10n_util.cc` + Zygote renderer) |
| `007` | `007-audio-buffer-deterministic-noise.patch` | In-graph DSP micro-perturbation inside `DynamicsCompressorHandler::Process()` gated on offline `OscillatorNode + DynamicsCompressorNode` graphs without `ConstantSourceNode`/`AudioBufferSourceNode` — 100% bit-exact readback & `AnalyserNode` parity while preserving unique per-seed audio fingerprints |
| `008` | `008-font-whitelist-and-platform-isolation.patch` | Process-private `--fingerprint-font-dir` loader (Windows DirectWrite `IDWriteFontSetBuilder`, macOS `CTFontManagerRegisterFontsForURL` + Seatbelt `renderer.sb`, Linux Fontconfig), strict case-insensitive 3-OS font isolation, curated metric-compatible symbol-free fallback table, and `g_in_character_fallback` anti-tofu bypass for CJK/Emoji/Symbols |
| `009` | `009-canvas-and-measuretext-noise.patch` | Stateless coordinate-invariant SplitMix64 sparse perturbation strictly scoped to drawn text bounding boxes (`CanvasRenderingContext` text bounds + `putImageData` bypass) — zero noise on `putImageData`/rects/gradients, 100% parity across `getImageData` sub-rects / `toDataURL` / `toBlob` / `OffscreenCanvas.convertToBlob`, plus fixed `measureText` scale |
| `010` | `010-client-rects-deterministic-offset.patch` | Deterministic `±0.001 px` x/y offset on `Element` & `Range` with synchronized `ShouldSkipClientRectsOffset()` parity |
| `011` | `011-webgl-webgpu-gpu-parity.patch` | 1:1 `static_assert`-locked WebGL1/2 & WebGPU GPU profiles (Windows 13, macOS ARM 2, Intel Mac x86_64 2, Linux Mesa 3), cross-backend desktop WebGL extension allowlist pruning (zero forged extensions), uniform parameter parity, 16 µs timing normalization, clean exact `gl.readPixels`, and WebGPU `isFallbackAdapter` / software driver cleanup |
| `012` | `012-speech-synthesis-voices.patch` | Complete cross-OS & multi-language `speechSynthesis` voice isolation: authentic Win11 / macOS stock voices per platform, Linux isolated stock set, zero host TTS leakage across all locales |
| `013` | `013-refresh-rate-throttle.patch` | Opt-in `--fingerprint-refresh-rate=<hz>` (30..240) EMA-adaptive half-frame lead tolerance + monotonic timestamp-aligned rAF pacing in `ScriptedAnimationController` (eliminates 240Hz/278Hz bimodal jitter while preserving native 60 Hz bypass) |
| `014` | `014-restore-chrome-default-prefs.patch` | Restores Chrome defaults (`CookieControlsMode::kIncognitoOnly`, `kShowBookmarkBar = false`) overridden by `inox-patchset/0006` |
| `015` | `015-build-compat-win-mac-cr158.patch` | Cross-platform Chromium 158 build compatibility: Win11 SDK `10.0.26100.0` (`NTDDI_WIN11_GE`), `lld-link /llvmlibempty`, Linux case-sensitive `unrar/os.hpp`, `rlz_id` guard, upstream ungoogled cleanup, and macOS V8 `metagen` `sdk/` link copy |
| `016` | `016-screen-and-display-parity.patch` | Native Blink `window.screen` (with per-platform taskbar/menubar `availWidth`/`availHeight`/`availTop`, `colorDepth=24`, `isExtended=false`), `BrowserFrameView::GetMaximumSize` / `Widget::GetSavedWindowPlacement` / Win32 `WM_GETMINMAXINFO` window & maximize clamping within spoofed `availWidth × availHeight`, `outerWidth`/`outerHeight`/`screenX`/`screenY` clamping, `window.devicePixelRatio`, CSS `@media` (`device-width`, `device-height`, `resolution`, `color-gamut`, `dynamic-range`, `pointer`, `hover`), HTTP `Sec-CH-DPR` / `DPR` Client Hints, and same-origin `iframe` parity |
| `017` | `017-audio-sample-rate-parity.patch` | Normalizes unspecified `new AudioContext()` output sample rate to `48000 Hz` via native WebAudio resampling (decoupled from `--disable-spoofing=audio` pure mode; opt-out only via `--disable-spoofing=audio_samplerate`, without mutating explicit `{sampleRate}` options or `OfflineAudioContext`), eliminating host `192 kHz` vs `44.1 kHz` audio hardware discrepancies |

## Applying the Patch Stack

1. Check out Chromium `158.0.8127.36` and apply the official `ungoogled-software/ungoogled-chromium` (commit `cee9927bc2`) patch set.
2. Apply all 17 Aether Nebula patches in order from inside the Chromium `src/` directory:
   ```bash
   while IFS= read -r patch_file; do
     [[ -z "$patch_file" || "$patch_file" == \#* ]] && continue
     patch -p1 --fuzz=0 --forward < "/path/to/aether-nebula/chromium-patches/v158/$patch_file"
   done < "/path/to/aether-nebula/chromium-patches/v158/series"
   ```

> **Build Notes**:
> - When cross-compiling `win-arm64` / `mac-arm64` with pinned Clang 24 (`llvmorg-24-init-14453-ge063be79-1`), wrap the three `__arm_set_fpm_*` declarations in `third_party/llvm-build/Release+Asserts/lib/clang/24/include/arm_vector_types.h` with `extern "C"` for C++ (`ucrt/wchar.h`).
> - Set `use_clang_modules = false` on Windows SDK `10.0.26100.0` / macOS SDK 26.1 and `enable_dsyms = false` on macOS.
