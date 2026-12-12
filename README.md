# Femboy Root Detector

**Femboy Root Detector** is an open-source Android app that inspects a device for
signs of root, an unlocked bootloader, Zygisk/hooking frameworks, TEE
(Trusted Execution Environment) and key-attestation anomalies, mount tricks,
custom ROMs, emulators and other modifications of the runtime environment.

The app itself does **not** require root. Almost all checks run in-process in a
native C++ engine loaded through JNI; a small set is implemented in Kotlin.
Results are grouped into **90 checks across 10 categories** and can be exported
as a text report.

> The project is a heuristic detector, not an attestation authority. Some checks
> are intentionally conservative and may report warnings on unusual but
> legitimate setups — see [False positives](#false-positives).

---

## Highlights

- **Root / SU detection** — root binaries and manager paths, `/data/adb`
  artifacts, `su` in `PATH`, KernelSU supercalls, `prctl`/socket probes, driver
  file descriptors.
- **Bootloader and system integrity** — bootloader lock state, build
  properties/tags, property-area holes, SELinux status and xattrs, platform
  signer identity, system partition hashes.
- **Mount analysis** — mount namespaces, overlayfs, bind mounts, loop mounts,
  `mountinfo` superblock options, stat/getdents consistency, `/etc/hosts`
  tampering.
- **Zygisk and hooking** — injected libraries, Zygisk/LSPosed traces, syscall
  timing, `memfd` ELF modules, anonymous ELF/DEX mappings, inline-hook prologue
  integrity (Frida/Dobby/ShadowHook/Pine), LSPatch-patched APK artifacts, Frida
  ports and process artifacts.
- **TEE / Keystore** — hardware key attestation chain validation, boot hash,
  verified-boot state, RKP manufacturer mismatch, TEE device identity
  (brand/device/product/manufacturer/model), attestation extension topology,
  CRL revocation checks, TrickyStore hooks.
- **Environment** — emulator/virtualization signals, native bridge, custom ROM
  detection, GPU emulation, work-profile isolation.
- **Apps** — dangerous packages, mock-location apps, automation tools,
  third-party GApps, package hiding, Settings-referenced package visibility,
  installed Xposed module APKs.
- **System / mount identity** — API-level derivation replay (PIF/resetprop),
  NoMount backing-file attribute leaks on read-only system partitions.
- **Bilingual UI** — English and Russian.
- **Local results** — no telemetry and no analytics. Network access is used only
  to fetch Google's attestation revocation list and root certificates.

---

## Detection categories

| # | Category | What it covers | Checks |
|---|----------|----------------|:------:|
| 1 | System | Build properties, boot state, SELinux, system integrity, VPN hiding | 20 |
| 2 | Mount | Mount namespaces, overlays, bind/loop mounts, filesystem anomalies | 9 |
| 3 | Kernel | Kernel identity, command line, KernelSU backdoors, modules, taint | 11 |
| 4 | TEE / Keystore | Hardware attestation, boot hash, RKP, TEE identity, CRL, hooks | 10 |
| 5 | Zygisk / Hooks | Zygisk, Xposed/LSPosed, inline hooks, memfd/anon modules, LSPatch | 11 |
| 6 | Root / SU | Root binaries, manager paths, privilege artifacts | 4 |
| 7 | Process | Tracers, process scanning, file descriptors, environment hooks | 9 |
| 8 | Environment | Emulator, virtualization, custom ROM, work profile | 7 |
| 9 | Apps | Dangerous apps, mock location, automation, GApps, hiding, Xposed APKs | 7 |
| 10 | Other | Native scan and cheat artifacts | 2 |
| | **Total** | | **90** |

Each result has one of four statuses: `PASS`, `FAIL`, `WARN`, `SKIP`. A WARN-only
verdict can optionally be ignored in settings ("Ignore WARN detections").

Recent additions: `anon_elf_module`, `anon_dex_image`, `inline_hook_integrity`,
`lspatch_patched_apk` (ZYGISK); `settings_pkg_visibility`, `xposed_module_apks`
(APPS); `nomount_attr_leak` (MOUNT); `api_level_consistency` (SYSTEM);
`attested_device_identity` (TEE).

---

## Requirements

| Tool | Version |
|------|---------|
| JDK | 17 |
| Android SDK Platform | 36 (`compileSdk = 36`) |
| Android NDK | `28.2.13676358` |
| CMake | `3.22.1` |
| Gradle | 8.11.1 (wrapper included) |
| AGP / Kotlin | 8.10.0 / 2.0.21 |

Runtime: Android 7.0 (API 24) or newer, `arm64-v8a` or `armeabi-v7a`.

---

## Building

```bash
git clone <repository-url> detector-native
cd detector-native

# Point Gradle at your SDK if ANDROID_HOME is not set:
#   echo "sdk.dir=/path/to/Android/Sdk" > local.properties

./gradlew assembleDebug
```

The APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

Native code is built by CMake from `app/src/main/cpp/CMakeLists.txt`. Install the
required NDK and CMake through Android Studio's SDK Manager, or:

```bash
sdkmanager --install "ndk;28.2.13676358" "cmake;3.22.1"
```

Other useful commands:

```bash
./gradlew testDebugUnitTest     # unit tests
./gradlew assembleRelease       # release APK (signed only if configured)
./gradlew clean sha256ReleaseApk  # signed release APK + .sha256 file
```

Debug builds get a `-debug` version suffix and never modify
`app/version.properties`; release tasks auto-increment the patch version.

---

## Release signing

Signing material is **never hardcoded**. `app/build.gradle.kts` reads it
exclusively from environment variables:

| Variable | Meaning |
|----------|---------|
| `KS_PATH` | Keystore path (default: `release.keystore` in the `app/` module) |
| `KS_PW` | Keystore password |
| `KS_ALIAS` | Key alias |
| `KS_KEY_PW` | Key password |

The release signing config is created only when the keystore file exists **and**
all three variables are set. Without them, `assembleRelease` produces an
unsigned APK — debug builds and contributor builds are unaffected.

Local release build:

```bash
export KS_PATH=release.keystore
export KS_PW='...'
export KS_ALIAS='...'
export KS_KEY_PW='...'
./gradlew clean sha256ReleaseApk
```

### GitHub Actions secrets

CI (`.github/workflows/build.yml`) builds a debug APK on every push and pull
request. A signed release APK is built on push **only if** `KEYSTORE_BASE64` is
present. Configure these repository secrets:

| Secret | Value |
|--------|-------|
| `KEYSTORE_BASE64` | `base64 -w0 release.keystore` |
| `KS_PW` | Keystore password |
| `KS_ALIAS` | Key alias |
| `KS_KEY_PW` | Key password |

Debug and release APKs are uploaded as workflow artifacts.

---

## Project layout

```
detector-native/
├── app/
│   ├── build.gradle.kts          # Module config, versioning, env-only signing
│   ├── icon_pool/                # Launcher icon variants
│   └── src/main/
│       ├── cpp/                  # Native detection engine (JNI)
│       │   ├── checks/           # Check implementations (one file per family)
│       │   ├── bridge/           # JNI helper bridges
│       │   └── detector_jni.cpp  # Check registry and dispatch
│       ├── java/                 # Compose UI, metadata, TEE checks, report
│       └── res/                  # Resources (EN/RU)
├── gradle/                       # Version catalog and wrapper
├── PROJECT.md                    # Detailed architecture and check map
├── CONTRIBUTING.md               # How to add checks and submit changes
└── LICENSE                       # GPL-3.0
```

`PROJECT.md` is the authoritative map of every check ID, its category and the
file that implements it.

---

## False positives

Detection is based on heuristics and on the state visible to an ordinary app.
If you find a false positive, please open an issue with:

- device model and ROM build fingerprint;
- Android version;
- the check ID and its `detail` text from the exported report;
- optionally, the full `femboy_detector.txt` report.

Reports never include personal files; review them before attaching.

---

## Contributing

Contributions are welcome — new checks, false-positive fixes, UI work and
translations. See [CONTRIBUTING.md](CONTRIBUTING.md) for the check registration
pipeline, code style and testing requirements.

---

## License

This project is licensed under the **GNU General Public License v3.0**. See
[LICENSE](LICENSE) for the full text.

SPDX-License-Identifier: `GPL-3.0-only`
