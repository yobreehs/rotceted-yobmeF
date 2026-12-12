# Contributing to Femboy Root Detector

Thanks for your interest! This project welcomes new detection checks,
false-positive fixes, UI improvements and translations. Please read this short
guide before opening a pull request.

---

## Prerequisites

- JDK 17
- Android SDK Platform 36
- Android NDK `28.2.13676358` and CMake `3.22.1`
- A real device is strongly recommended for testing detection logic

```bash
./gradlew assembleDebug          # must pass before you open a PR
./gradlew testDebugUnitTest      # unit tests
```

Debug builds do not require any signing material. Release signing is configured
exclusively through environment variables (`KS_PATH`, `KS_PW`, `KS_ALIAS`,
`KS_KEY_PW`) — never commit keystores, passwords or personal paths.

---

## Adding a native (C++) check

### 1. Implement the check

Add a function to a `.cpp` file under `app/src/main/cpp/checks/` (create a new
file if the check does not fit an existing family, then add it to
`app/src/main/cpp/CMakeLists.txt`):

```cpp
#include "detector_types.h"

CheckResult check_my_check_name() {
    CheckResult r;
    r.id = "my_check_name";
    r.status = CheckStatus::PASS;
    r.detail = "Nothing suspicious found.";
    // r.found_items = {...};  // optional evidence list
    return r;
}
```

Use the helpers from `app/src/main/cpp/include/`:

- `detector_types.h` — `CheckResult`, `CheckStatus`, result constructors;
- `common_paths.h` — `is_system_path()`, `is_standard_lib_path()`,
  `keyword_at_boundary()` for ownership and boundary-safe matching.

Guidelines for the implementation itself:

- Never shell out to `su` or modify the system — checks are **read-only**.
- Treat missing data as `SKIP`, not `FAIL`.
- Match keywords on token boundaries; avoid plain substring scans that produce
  false positives (`keyword_at_boundary()`).
- Keep the check fast: it runs on every scan, and the UI waits for all checks.

### 2. Register in `detector_jni.cpp`

In `app/src/main/cpp/detector_jni.cpp`:

1. Declare `extern CheckResult check_my_check_name();`
2. Add the function to `runners[]` inside `nativeRunAllChecks()`.
3. Add a dispatch branch in `nativeRunSingleCheck()`:

```cpp
else if (strcmp(id, "my_check_name") == 0) r = check_my_check_name();
```

The ID string must be identical in C++, in JNI dispatch and in Kotlin metadata.

### 3. Add Kotlin metadata

In `app/src/main/java/by/sheerboy/femboydetector/model/CheckModels.kt`, append a
`CheckMeta` entry to `ALL_CHECKS`:

```kotlin
CheckMeta("my_check_name", "English Title", "Русский заголовок",
    "Short method EN", "Краткое описание RU",
    "Long detail EN", "Длинное объяснение RU.", SYSTEM),
```

Pick the most fitting `CheckCategory` (`SYSTEM`, `MOUNT`, `KERNEL`, `TEE`,
`ZYGISK`, `ROOT`, `PROCESS`, `ENVIRONMENT`, `APPS`, `OTHER`). Both English and
Russian strings are required — the app switches locale at runtime.

### 4. ViewModel dispatch (rarely needed)

Most native checks are reachable through the generic
`else -> DetectorEngine.runSingle(meta.id)` branch in
`app/src/main/java/by/sheerboy/femboydetector/viewmodel/DetectorViewModel.kt`.
Add an explicit branch only if your check needs Kotlin-side work before or after
the native call.

### 5. Update the docs and counts

- Update the check inventory and total count in `PROJECT.md`.
- If you add a `.cpp` file, update the source list in `CMakeLists.txt`.

---

## Adding a Kotlin check

Some checks live entirely on the Java/Kotlin side (TEE attestation, installed
apps, certificates, etc.). Follow the existing patterns:

- put the implementation in a focused file next to the other Kotlin checks;
- perform blocking work on `Dispatchers.IO`;
- return the same `CheckResult` model and use the same check ID conventions;
- register the check in `ALL_CHECKS` and, when needed, in the
  `when (meta.id)` dispatch in `DetectorViewModel.kt`.

---

## Code style

- **Kotlin**: official Kotlin style (`kotlin.code.style=official`), 4-space
  indentation, explicit imports, no wildcard imports.
- **C++**: 4-space indentation, braces on the same line, `snake_case` for
  functions and check IDs, RAII for file descriptors and sockets.
- Keep comments practical: explain *why* a heuristic exists, especially when it
  is subtle or has known exceptions.
- Do not hardcode secrets, absolute local paths, API keys or personal data.
- UI strings must be added to both `values/strings.xml` and
  `values-ru/strings.xml`.

### No hardcoded secrets

The build reads release signing data only from `KS_PATH`, `KS_PW`, `KS_ALIAS`
and `KS_KEY_PW`. `*.keystore`, `*.jks`, `local.properties` and export folders
are git-ignored. Do not weaken these rules.

---

## Testing and false positives

A detection change is only as good as its false-positive rate. Before opening a
PR:

1. Run `./gradlew assembleDebug` — the build must succeed.
2. Run the app on a **clean, stock** device (or emulator) and confirm your check
   returns `PASS`/`SKIP`, not `FAIL`.
3. If possible, verify the positive case on a rooted/modified device or a
   targeted test fixture.
4. Run `./gradlew testDebugUnitTest` if you touched shared Kotlin logic.
5. Export the report and check the `detail` text for readability.

For a false-positive fix, include in the PR description:

- device model and ROM fingerprint;
- Android version;
- check ID and the old/new result;
- a short explanation of why the old heuristic misfired.

---

## Pull requests

- Keep PRs focused: one check or one fix per PR when practical.
- Describe **what** the check detects and **how** it does it.
- Mention the devices/ROMs you tested on.
- Update `PROJECT.md` and totals (81+ checks) if you add or remove a check.
- Do not commit generated files (`app/build/`, `.cxx/`, APKs) or signing
  material.
- By contributing you agree that your changes are licensed under GPL-3.0.

Thanks for helping make the detector more accurate!
