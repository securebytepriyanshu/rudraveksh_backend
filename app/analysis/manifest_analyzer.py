"""Reads AndroidManifest.xml: app flags, components (screens/services/receivers) and what they expose."""
from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

NS = "{http://schemas.android.com/apk/res/android}"
MAX_LISTED = 40


def _attr(element, name):
    return element.get(NS + name)


def _is_true(value) -> bool:
    return str(value).lower() in ("true", "-1", "1", "0xffffffff")


def _read_components(app, tag: str) -> list[dict]:
    components = []
    for element in app.findall(tag):
        filters = element.findall("intent-filter")
        actions = [a.get(NS + "name") for f in filters for a in f.findall("action")]
        categories = [c.get(NS + "name") for f in filters for c in f.findall("category")]
        exported_attr = _attr(element, "exported")
        components.append({
            "name": _attr(element, "name") or "?",
            "exported": _is_true(exported_attr) if exported_attr is not None else bool(filters),
            "permission": _attr(element, "permission"),
            "actions": actions,
            "categories": categories,
            "priority": max([int(f.get(NS + "priority") or 0) for f in filters] or [0]),
        })
    return components


def analyze_manifest(contents: ApkContents) -> dict:
    apk = contents.apk
    root = contents.manifest
    app = root.find("application")
    findings = []

    if app is None:
        return {"findings": [finding("manifest", "medium", "Manifest has no <application> block")], "components": {}}

    min_sdk, target_sdk = str(apk.get_min_sdk_version() or ""), str(apk.get_target_sdk_version() or "")
    debuggable, test_only = _is_true(_attr(app, "debuggable")), _is_true(_attr(app, "testOnly"))
    allow_backup = _attr(app, "allowBackup") is None or _is_true(_attr(app, "allowBackup"))
    cleartext = _is_true(_attr(app, "usesCleartextTraffic"))

    groups = {
        "activities": _read_components(app, "activity") + _read_components(app, "activity-alias"),
        "services": _read_components(app, "service"),
        "receivers": _read_components(app, "receiver"),
        "providers": _read_components(app, "provider"),
    }
    launchers = [a["name"] for a in groups["activities"] if "android.intent.action.MAIN" in a["actions"] and "android.intent.category.LAUNCHER" in a["categories"]]

    if debuggable:
        findings.append(finding("manifest", "medium", "App is debuggable", "Anyone can attach a debugger and read its memory. Release apps should never ship like this."))
    if test_only:
        findings.append(finding("manifest", "low", "App is marked test-only"))
    if cleartext:
        findings.append(finding("manifest", "low", "Allows unencrypted HTTP traffic", "Network data can be read or changed by anyone on the same network."))
    if target_sdk.isdigit() and int(target_sdk) < 23:
        findings.append(finding("manifest", "medium", f"Targets very old Android (API {target_sdk})",
                                "Apps built for Android 5 or older get permissions without any runtime prompt. Malware often does this on purpose.", points=6))
    if not launchers and (groups["services"] or groups["receivers"]):
        findings.append(finding("manifest", "high", "No launcher icon but runs in the background",
                                "The app has services/receivers but no screen to open it. Hidden apps are a stalkerware and trojan pattern.", points=12))

    # Powerful capabilities declared by components
    for service in groups["services"]:
        if service["permission"] == "android.permission.BIND_ACCESSIBILITY_SERVICE":
            findings.append(finding("manifest", "high", "Declares an Accessibility service",
                                    "Can read the screen and tap buttons for the user. The #1 abuse path for banking trojans.", points=12, evidence=[service["name"]]))
        if service["permission"] == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":
            findings.append(finding("manifest", "low", "Reads all notifications", "Can read incoming OTP and chat notifications.", points=5, evidence=[service["name"]]))
    for receiver in groups["receivers"]:
        if receiver["permission"] == "android.permission.BIND_DEVICE_ADMIN":
            findings.append(finding("manifest", "high", "Requests Device Administrator rights", "Can lock the device, wipe it or block uninstall.", points=14, evidence=[receiver["name"]]))
        if "android.provider.Telephony.SMS_RECEIVED" in receiver["actions"]:
            severity, points = ("medium", 8) if receiver["priority"] >= 999 else ("low", 3)
            findings.append(finding("manifest", severity, "Listens for incoming SMS",
                                    "High-priority SMS receivers can read messages before other apps." if points == 8 else "Receives SMS broadcasts.",
                                    points=points, evidence=[receiver["name"]]))

    # Exposed entry points that need no permission
    open_providers = [c["name"] for c in groups["providers"] if c["exported"] and not c["permission"]]
    open_others = [c["name"] for g in ("services", "receivers") for c in groups[g] if c["exported"] and not c["permission"]]
    if open_providers:
        findings.append(finding("manifest", "medium", f"{len(open_providers)} data provider(s) open to every app", "Other apps can read this app's data.", points=6, evidence=open_providers))
    if open_others:
        findings.append(finding("manifest", "low", f"{len(open_others)} service/receiver(s) open to every app", points=min(len(open_others), 4), evidence=open_others))

    return {
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "debuggable": debuggable,
        "test_only": test_only,
        "allow_backup": allow_backup,
        "cleartext_traffic": cleartext,
        "launcher_activities": launchers,
        "counts": {name: len(items) for name, items in groups.items()},
        "components": {name: [c["name"] for c in items][:MAX_LISTED] for name, items in groups.items()},
        "exported_without_permission": (open_providers + open_others)[:MAX_LISTED],
        "findings": findings,
    }