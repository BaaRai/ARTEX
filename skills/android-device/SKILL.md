---
name: android-device
description: "Device playbook for the dynamic half of the Android workflow: drive a connected emulator or physical device over adb — screen capture, taps and swipes, logcat, package and activity inspection, firing intents — to exercise at runtime the surface that android-surface only enumerated offline. Invoke when a task has a live Android target and needs behaviour confirmed or the android-surface hand-off followed through."
---

# android-device: the device playbook

`android-device` is the dynamic half of the Android workflow. `android-surface`
reads one APK offline and writes its static surface; this skill picks up from that
document and exercises a live device. The two ship together on purpose: a worker
that sees `android-surface` must also see `android-device`, or the hand-off between
them names a skill it cannot load.

Drive the device from the worker workspace, using `android_surface.json` to choose
what is worth exercising — exported components, deep links and permissions map to
the intents and screens to test:

```sh
adb devices                      # confirm a device is attached
adb exec-out screencap -p > screen.png
adb logcat -d -v time > logcat.txt
adb shell am start -n com.example.app/.MainActivity
```

Tie each captured behaviour (screenshot, logcat slice) back to the static surface
entry that predicted it, so the report connects runtime evidence to the APK.