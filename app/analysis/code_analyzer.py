from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

INDICATORS = [
    ("Loads code at runtime", ["Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;"], [], "high", 12,
     "Can download and run new code later, so what you scanned is not all it can do."),
    ("Sends SMS from code", ["Landroid/telephony/SmsManager;"], ["sendTextMessage"], "medium", 8, "Can send text messages silently."),
    ("Hides SMS from the user", ["abortBroadcast"], [], "medium", 6, "Can stop the real SMS app from seeing a message."),
    ("Reads SMS or contacts database", ["content://sms", "content://contacts", "content://call_log"], [], "medium", 7, "Reads private data directly."),
    ("Controls the screen (Accessibility)", ["Landroid/accessibilityservice/AccessibilityService;"], ["performGlobalAction", "dispatchGesture", "performAction"], "medium", 6,
     "Can press buttons for the user."),
    ("Device admin actions", ["Landroid/app/admin/DevicePolicyManager;"], ["lockNow", "wipeData", "resetPassword"], "high", 12, "Can lock or wipe the phone."),
    ("Draws over other apps", ["TYPE_APPLICATION_OVERLAY", "canDrawOverlays"], [], "medium", 6, "Can show fake screens on top of real apps."),
    ("Screen or audio capture", ["Landroid/media/projection/MediaProjection;", "Landroid/media/MediaRecorder;"], ["setAudioSource", "createVirtualDisplay"], "medium", 6,
     "Can record what you see or say."),
    ("Installs other apps", ["application/vnd.android.package-archive"], ["Landroid/content/pm/PackageInstaller;", "ACTION_VIEW", "ACTION_INSTALL_PACKAGE"], "medium", 6,
     "Can install more apps."),
    ("Hides its own icon", ["setComponentEnabledSetting"], ["COMPONENT_ENABLED_STATE_DISABLED"], "medium", 6, "Makes the app hard to find and remove."),
    ("Checks for root or emulator", ["/system/xbin/su", "/system/bin/su", "ro.kernel.qemu", "goldfish", "test-keys"], [], "low", 3,
     "Anti-analysis: behaves differently when it thinks it is being tested."),
    ("Runs shell commands", ["Ljava/lang/ProcessBuilder;"], [], "low", 3, "Can run system commands."),
    ("Encrypts files", ["Ljavax/crypto/Cipher;"], ["listFiles", "Ljava/io/FileOutputStream;"], "low", 2, "Normal in many apps, but ransomware does this to your files."),
    ("Reads clipboard", ["Landroid/content/ClipboardManager;"], ["getPrimaryClip"], "low", 2, "Can see copied passwords and wallet addresses."),
    ("Uses reflection heavily", ["Ljava/lang/reflect/Method;"], ["invoke"], "info", 0, "Used by many libraries; also used to hide behaviour."),
    ("Loads native code", ["loadLibrary"], [], "info", 0, "Native code is harder to analyze."),
    ("WebView JavaScript bridge", ["addJavascriptInterface"], [], "low", 2, "Web pages can call into the app."),
]


def _obfuscation(strings: list[str]) -> dict:
    """Share of class names that are 1-2 letters long (a.b.c style = names were scrambled)."""
    classes = [s for s in strings if s.startswith("L") and s.endswith(";") and "/" in s]
    if len(classes) < 50:
        return {"ratio": 0.0, "classes": len(classes)}
    short = sum(len(s[1:-1].rsplit("/", 1)[-1]) <= 2 for s in classes)
    return {"ratio": round(short / len(classes), 2), "classes": len(classes)}


def analyze_code(contents: ApkContents) -> dict:
    text = "\n".join(contents.strings)
    findings, suspicious_apis = [], []

    for title, any_of, also, severity, points, why in INDICATORS:
        hits = [s for s in any_of if s in text]
        if not hits or (also and not any(s in text for s in also)):
            continue
        count = sum(text.count(s) for s in hits)
        suspicious_apis.append({"name": title, "count": count})
        findings.append(finding("code", severity, title, why, points=points, evidence=hits))

    obfuscation = _obfuscation(contents.strings)
    if obfuscation["ratio"] >= 0.6:
        findings.append(finding("code", "low", "Class names are scrambled",
                                f"{int(obfuscation['ratio'] * 100)}% of class names are 1-2 letters. Normal for release builds, but also hides malware.", points=3))
    if len(contents.dex_files) > 4:
        findings.append(finding("code", "info", f"Large app with {len(contents.dex_files)} DEX files"))

    return {
        "dex_files": contents.dex_files,
        "string_count": len(contents.strings),
        "obfuscation": obfuscation,
        "suspicious_apis": suspicious_apis,
        "findings": findings,
    }