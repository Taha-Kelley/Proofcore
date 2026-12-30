# Android notes

ProofCore has an Android target built with Tauri v2. The same React frontend and Rust core run on the phone; `gui/src-tauri/src/locations.rs` adds SAF (Storage Access Framework) file access, and `gui/src-tauri/src/lib.rs` sets `FLAG_SECURE` on the Android window.

Version 0.1.0 was tested as a **debug APK** on one physical device. The 0.2.0 debug APK was rebuilt with the same toolchain, but was not reinstalled or re-exercised on a device in this pass. Release signing, store packaging and other devices are not included.

## Prerequisites

- Android Studio with the Android SDK (tested with platform 37 and build-tools 37).
- Android NDK 29 (tested with `29.0.14206865`).
- JDK 17+ (tested with Eclipse Adoptium JDK 17.0.20.101).
- Rust with the Android target, for example `rustup target add aarch64-linux-android`.
- Node.js 20+ and npm.

Set `ANDROID_HOME`, `NDK_HOME`/`ANDROID_NDK_HOME` and `JAVA_HOME` so the Tauri CLI and Gradle can find the SDK, NDK and JDK.

## Generating and building the Android project

`gui/src-tauri/gen/` is generated output and is not committed. Generate it once, then restore the custom `MainActivity.kt`:

```bash
cd gui
npm ci
npx tauri android init
cp src-tauri/android/MainActivity.kt \
   src-tauri/gen/android/app/src/main/java/org/proofcore/app/MainActivity.kt

# run on a connected device or emulator
npx tauri android dev

# build a debug APK for 64-bit ARM
npx tauri android build --debug --target aarch64 --apk
```

The debug APK is written to:

```text
gui/src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

The debug application id is `org.proofcore.app.debug` because `tauri.conf.json` sets `bundle.android.debugApplicationIdSuffix = ".debug"`.

Notes:

- `package.json` contains a `"tauri": "tauri"` script because the generated Gradle plugin invokes `npm run -- tauri android android-studio-script` to rebuild the Rust libraries.
- If Gradle cannot reach Google Maven or Maven Central on your network (TLS resets or 404s), redirect `google()`, `mavenCentral()` and the plugin portal to reachable mirrors with a Gradle init script under `~/.gradle/init.d/`.
- No keystore, signing config or `local.properties` is committed. Never commit those files; they are ignored by `.gitignore`.

## Why `MainActivity.kt` is tracked

Android 15+ draws apps edge-to-edge behind the system status and navigation bars. Without padding, the header controls (theme, Lock) sit under the status bar and cannot be tapped. `gui/src-tauri/android/MainActivity.kt` is the customised generated activity that installs a `WindowInsets` listener and pads the root view by the system bars and display cutout:

```kotlin
ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
  val bars = insets.getInsets(
    WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
  )
  view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
  insets
}
```

`npx tauri android init` overwrites this file when the project is regenerated; copy the tracked copy over it after every init, as shown above. This is also documented in [`gui/README.md`](../gui/README.md).

## Android behaviour

- **File access:** files and folders are chosen through the system picker and passed to Rust as SAF content URIs. `locations.rs` reads through `tauri-plugin-android-fs`; seekable reads and writes use a private cache temp file that is removed when dropped. Extraction writes verified files into a private `verified/` folder inside the app data directory.
- **Storage:** the vault lives in the app's private data directory (`vault/`), with `settings.json` next to it; no app data is stored in shared storage unless the user exports it through SAF.
- **Screenshots and recents:** `secure_window` in `lib.rs` sets `FLAG_SECURE` on Android, so screenshots, screen recording and the recents preview are blocked.
- **Network:** all HTTP runs in Rust with the same HTTPS/timeout/response-cap rules as desktop. The phone's network is used for calendar submission, explorer queries and RFC 3161 requests; files are never uploaded.
- **Lifecycle:** backgrounding the app and returning after process death shows the Unlock screen with the vault intact; the vault auto-locks after 5 minutes without activity.

## Test record (debug build on a physical device)

The 0.2.0 debug APK was rebuilt with NDK 29, SDK platform 37, build-tools 37 and JDK 17 (`app-universal-debug.apk`, 244,998,425 bytes; the debug APK is unstripped and large). No device was connected during the 0.2.0 build, so it was not installed or exercised on a phone. The on-device record below is from the 0.1.0 debug APK and was not repeated for 0.2.0.

The following was exercised on a Samsung SM-A366B (Android 17 / API 37, arm64-v8a) with the 0.1.0 debug APK built with NDK 29, SDK platform 37, build-tools 37 and JDK 17, driven through `adb` and the accessibility tree:

- Cold launch renders the Welcome screen.
- `FLAG_SECURE` works: `adb exec-out screencap` returns a black frame for the app window (only system bars are drawn), and the window flags contain `0x2000`.
- Full onboarding: passphrase, identity creation (Argon2 on device), 24 words shown once with copy blocked, acknowledgement, four-word check, fingerprint and QR, then the empty Projects screen.
- Lock and unlock: wrong/empty passphrase rejected, correct passphrase unlocks.
- Registration through the Android file picker (SAF): picked a file from Downloads, registered project `phone-test`, and submitted to one public OpenTimestamps calendar over the phone's network; the version screen showed "Waiting for Bitcoin".
- Export through SAF: saved a 29 KB proof bundle to Downloads; the UI reported "Saved 1 file (28.3 KB)".
- Public verification without unlocking on the same exported bundle:
  - fingerprint + online explorers → `PENDING` (fresh timestamp not yet in a Bitcoin block), identity matched, file hash checked, Problems 0 / Notes 0, no green "Verified";
  - no fingerprint → `UNVERIFIABLE` with the note "no expected identity fingerprint given: ownership cannot be checked";
  - tampered bundle (file content modified on the PC and pushed back) + fingerprint → `INVALID` with the problem "cryptographic check failed: proofcore-test.txt: content was changed".
- Encrypted backup through SAF: saved a 13.9 KB backup file to Downloads; the UI showed "Backup saved".
- After Android killed the backgrounded process, relaunching showed the Unlock screen with the vault intact.

Two device-only bugs were found and fixed during that run: a background sync event used to replace the onboarding screen before the 24 words were shown (fixed in `App.tsx`), and Android 15+ edge-to-edge drawing put the header controls under the status bar (fixed by the `WindowInsets` listener in `MainActivity.kt`).

## Limitations

- **Debug only:** only a debug APK was built and installed. There is no release APK/AAB, no signing config, no Play Store packaging and no obfuscation. Debug builds are large and include debug symbols.
- **One device, 0.1.0 record:** only a Samsung SM-A366B on Android 17 / API 37 (arm64-v8a) was tested, using the 0.1.0 debug APK. The 0.2.0 APK was rebuilt but not re-tested on the phone. Android versions below 15, other devices and other ABIs (armv7, x86_64) were not run.
- **No on-device `VALID`:** a fresh timestamp stays `PENDING` until confirmed in a Bitcoin block (hours). The `VALID` path was verified in Rust integration tests with a local RFC 3161 authority and in the browser UI harness with mocked IPC; it was not observed on the phone with a confirmed Bitcoin proof.
- **Live explorer/header upgrade:** the phone reached the network for calendar submission and online verification, but no proof was old enough to be confirmed in a block, so real Bitcoin block-header upgrades and explorer agreement were not exercised on the device.
- **No screenshots on device:** `FLAG_SECURE` blocks screenshots by design; UI checks on the phone used the accessibility tree.
