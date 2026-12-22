# eHubt Support (Android) — deployment & hands-off setup

Branded Android build of the RustDesk host, pointed at eHubt's own server. Install it on
a shop device and it registers itself and shows up in the eHubt Remote panel.

- **Server is baked in** — ID/rendezvous `remote.pkchip.com`, key `wS69I9iVlg4cTg2O4FBH+FjUkRyoWlwypTZjQ17WoXw=`,
  API `https://remote.pkchip.com`. No server entry, no menus. (Set in `libs/hbb_common/src/config.rs`
  + `src/common.rs`.)
- **App name / icon / package** — "eHubt Support", eHubt cloud icon, package `com.carriez.flutter_hbb`.
- **No RustDesk branding** in the UI (title, update banner, notification, service text, scam dialog
  all removed/renamed).
- **Signed** release APKs are published by CI on the `ehubt-android` tag (per-arch + universal).

---

## 1. What appears where — the permission matrix

There are three separate capabilities. They need different things, and this is the key to
"how hands-off can it be":

| Capability | What it needs | Survives reboot? |
|---|---|---|
| **(a) Appear in the panel** (device registers its ID, shows online) | the host service running | yes, if start-on-boot works (below) |
| **(b) Screen VIEW** (see the screen) | Android MediaProjection consent | **NO on stock Android** — must be re-granted after every reboot, unless the `PROJECT_MEDIA` appop is set (below) |
| **(c) Input CONTROL** (tap/type remotely) | the Accessibility service enabled once | **yes** — persists across reboots |

Notes:
- **(a) has no *unavoidable* prompt** by itself, but Android 13+ will ask once for the notification
  permission for the foreground service (the service still runs and registers if declined; the
  persistent notification just won't show).
- **(b) is the only genuinely awkward one on stock Android.** The MediaProjection token cannot be
  persisted across reboots by *any* app — it's an OS security rule. The only no-tap paths are the
  `PROJECT_MEDIA` appop, an MDM/Knox grant, or root (all below).
- The persistent **foreground-service notification cannot be fully hidden** (Android requirement).
  It's branded "eHubt Support / Service is running" and set to minimal importance.

---

## 2. Recommended hands-off path — one-time ADB provisioning (no root, no MDM)

This is the most reliable zero-touch route for the shop tablets. Plug each device into a computer
**once**, run the script, and after that the device: starts on boot, registers automatically,
and is viewable + controllable **with no taps ever again** (no per-boot MediaProjection prompt).

```bash
tools/ehubt-provision-device.sh path/to/eHubt-Support.apk
```

What it does (see the script for the exact commands):
1. Installs the APK.
2. `appops set com.carriez.flutter_hbb PROJECT_MEDIA allow` — **screen capture auto-granted, no dialog, survives reboot.**
3. `appops set com.carriez.flutter_hbb SYSTEM_ALERT_WINDOW allow` — overlay (needed for boot-start + floating controls).
4. `dumpsys deviceidle whitelist +com.carriez.flutter_hbb` — battery-optimization off, so boot-start is reliable.
5. Enables the Accessibility (input) service via `settings secure`.
6. Launches the app once so the host service starts and the device registers.

After this the device appears in the panel under **New / unassigned**; assign it to a shop/sub-group there.

> The `PROJECT_MEDIA` appop is the important trick: it makes `MediaProjectionManager` skip the consent
> dialog, which is otherwise required after *every* reboot. It is set per-app and persists.

---

## 3. Fully automatic (no ADB) — what you get and what you don't

If you only sideload the APK and open it once (no ADB, no root, no MDM):
- **Start-on-boot defaults ON** in this build. Once overlay + battery-optimization are allowed for
  the app, the host service restarts itself after every reboot and the device re-appears in the panel.
- You still get **one MediaProjection prompt after each reboot** before the screen can be *viewed*
  (Android limitation). Input control (accessibility, one-time) and "appears in panel" are unaffected.

So without provisioning: "install → open once → appears in panel", and screen view costs one tap per boot.
With the ADB provisioning in §2 (or root/MDM below): fully hands-off, zero taps.

---

## 4. Rooted devices — fully hands-off, no ADB needed per boot

On rooted devices RustDesk can capture the screen and inject input via `su`, bypassing both
MediaProjection and the accessibility service. Grant the app root once; everything else is automatic.
Best option if the shop tablets are already rooted.

## 5. MDM / Samsung Knox / device-owner — fleet-scale hands-off

If the tablets are enrolled in an MDM or provisioned as device-owner:
- Push the APK, auto-grant runtime permissions, and **whitelist the app for auto-start** and
  **exclude it from battery optimization** via the MDM policy.
- Samsung Knox (and some OEM device-owner APIs) can grant screen capture silently — equivalent to
  the `PROJECT_MEDIA` appop but applied by policy, so no per-device ADB.
- This is the cleanest route at scale; the ADB script in §2 is the manual equivalent for a handful
  of devices.

---

## 6. Unattended access (no "Accept" tap on the shop device) — DECISION NEEDED

For the owner/panel to connect **without someone tapping Accept on the tablet**, the device must use
a permanent-password / auto-approve scheme instead of the default per-session one-time password.
This is a security decision, so it is **not** baked blindly into the build:

- **Do NOT** bake a single shared permanent password into every device — one leak exposes the whole fleet.
- **Recommended:** approve-mode = password, with a **per-device permanent password** generated on first
  run and surfaced to the owner through the eHubt Remote panel (the panel/server side owns this).
- Alternatively, rely on the server account owning the devices (address-book / account-based access)
  if the self-hosted server supports it for your plan.

→ The panel session should decide and wire the exact scheme; this build is ready to accept whichever
(set via RustDesk's permanent-password + approve-mode options / default settings at provision time).

---

## 7. Build & sign (CI)

- Workflow: `.github/workflows/ehubt-android.yml` (`workflow_dispatch`).
- Signing keystore + passwords are in the repo's **GitHub Secrets** (`ANDROID_SIGNING_KEY`,
  `ANDROID_ALIAS`, `ANDROID_KEY_STORE_PASSWORD`, `ANDROID_KEY_PASSWORD`) — never in code.
- Output: signed per-arch APKs (aarch64 / armv7 / x86_64) + a universal APK, published to the
  `ehubt-android` pre-release.
- GitHub Actions must be **enabled** on the repo for the workflow to run
  (Settings → Actions → General).
