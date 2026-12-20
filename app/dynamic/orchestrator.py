"""Runs the full dynamic analysis pipeline. Blocking: call it with run_in_threadpool()."""
import re
import time
from datetime import datetime, timezone

from . import adb, behavior_tracker as bt, persistence_detector, settings
from .api_monitor import ApiMonitor
from .common import valid_package
from .emulator import EmulatorSandbox
from .filesystem_monitor import FilesystemMonitor
from .network_monitor import ConnectionSampler, analyze_traffic
from .permission_monitor import PermissionMonitor
from .process_monitor import ProcessMonitor
from .risk import score_dynamic
from .service_monitor import ServiceMonitor


def run_dynamic_analysis(apk_path: str, package_hint: str, launcher_count: int | None = None,
                         on_progress=None) -> dict:
    progress = on_progress or (lambda stage, pct: None)
    started = time.time()
    safe_name = re.sub(r"[^A-Za-z0-9_.]", "_", package_hint)[:60]
    workdir = settings.RUNS_DIR / f"{int(started)}_{safe_name}"
    sandbox = EmulatorSandbox(workdir)
    timeline = bt.Timeline(started)
    logs = api = None
    duration = settings.ANALYSIS_SECONDS
    result: dict = {}

    try:
        progress("Booting Android emulator sandbox", 5)
        sandbox.start()
        timeline.t0 = capture_start = time.time()
        timeline.add("sandbox", "Emulator ready", f"rooted={sandbox.rooted}")

        progress("Installing APK in sandbox", 18)
        before = adb.third_party_packages()
        adb.install(apk_path)
        new = adb.third_party_packages() - before
        package = next(iter(new)) if len(new) == 1 else package_hint
        if not valid_package(package):
            raise RuntimeError("Package name in the APK looks unsafe, refusing to continue.")
        uid = adb.uid_of(package)
        if uid is None:
            raise RuntimeError(f"Package {package} is not installed in the sandbox.")
        timeline.add("sandbox", "APK installed", package)

        progress("Preparing monitors", 24)
        perms = PermissionMonitor(package)
        perms.setup()
        procs = ProcessMonitor(package, uid)
        fs = FilesystemMonitor(package, workdir / "dropped", sandbox.rooted)
        fs.baseline()
        sockets = ConnectionSampler(uid)
        services = ServiceMonitor(package)
        logs = bt.LogcatCapture(workdir / "logcat.txt")
        logs.start()

        def on_api(ev):
            timeline.add("api", f'{ev["api"]}', ev["args"], "medium")

        api = ApiMonitor(package, on_event=on_api)
        hooked = api.start()

        progress("Launching app & monitoring runtime behaviour", 28)
        run_t0 = time.time()
        if hooked:
            api.t0 = run_t0
            api.resume()
        else:
            bt.launch(package)
        timeline.add("app", "App launched", "Frida hooks active" if hooked else (api.note or "no hooks"))

        stimulation: list[str] = []
        bg_services: set[str] = set()
        monkeys = []
        schedule = [
            (duration * 0.12, "ui", lambda: (monkeys.append(bt.ui_stimulate(package)), stimulation.append("UI monkey events"))),
            (duration * 0.40, "events", lambda: stimulation.extend(bt.simulate_system_events(package))),
            (duration * 0.55, "home", lambda: (bt.press_home(), stimulation.append("sent to background"))),
            (duration * 0.85, "bgcheck", lambda: bg_services.update(s for s, r in services.services.items()
                                                                     if r.get("last_seen", 0) >= duration * 0.5)),
        ]
        done = set()
        while True:
            t = time.time() - run_t0
            if t >= duration:
                break
            for at, name, action in schedule:
                if name not in done and t >= at:
                    done.add(name)
                    timeline.add("stimulus", name)
                    action()
            live, children = procs.sample(t)
            for c in children:
                timeline.add("process", f'Child process: {c["name"]}', f'pid {c["pid"]}', "medium")
            for conn in sockets.sample(t):
                timeline.add("network", f'Connection {conn["proto"]} {conn["ip"]}:{conn["port"]}', "", "low")
            for name in services.sample(t):
                timeline.add("service", f"Service running: {name}")
            progress("Monitoring runtime behaviour", 28 + int(47 * t / duration))
            time.sleep(settings.SAMPLE_INTERVAL)

        progress("Collecting file-system & permission artefacts", 78)
        for m in monkeys:
            m.terminate()
        alive_now = bool(procs.sample(time.time() - run_t0)[0])
        if api:
            api.stop()
        fs_result = fs.collect()
        perm_result = perms.collect()

        progress("Testing persistence mechanisms", 86)
        persist = persistence_detector.collect(package, launcher_count, perm_result["special_access"])
        for ind in persist["indicators"]:
            timeline.add("persistence", ind["title"], ind["detail"], ind["severity"])

        info = sandbox.info()
        logs.stop()
    finally:
        for step in (lambda: logs and logs.stop(), lambda: api and api.stop(), sandbox.stop):
            try:
                step()
            except Exception:
                pass

    progress("Analysing network capture", 92)
    net = analyze_traffic(None if sandbox.reused else sandbox.pcap, capture_start, sockets)
    api_result = api.summary() if api else {"active": False, "note": "not started", "total": 0}
    beh = logs.analyze(package, procs.known_pids)
    quiet = not (api_result.get("total") or net["connections"] or net["domains"] or fs_result["counts"]["created"])
    beh["stimulation"] = stimulation
    beh["exited_early"] = not alive_now
    beh["indicators"] = bt.evasion_indicators(alive_now, bool(beh["crashes"]), quiet, duration)

    result = {
        "meta": {**info, "package": package, "duration_seconds": duration,
                 "started_at": datetime.fromtimestamp(started, timezone.utc).isoformat(),
                 "frida_active": bool(api_result.get("active")), "frida_note": api_result.get("note", ""),
                 "hooks_installed": api_result.get("hooks_installed", 0),
                 "pcap_note": net["note"], "stimulation": stimulation},
        "processes": procs.collect(),
        "filesystem": fs_result,
        "permissions": perm_result,
        "api_calls": api_result,
        "network": net,
        "services": services.collect(bg_services),
        "persistence": persist,
        "behavior": beh,
        "timeline": sorted(timeline.events, key=lambda e: e["t"])[:300],
    }
    result["risk"] = score_dynamic(result)
    progress("Done", 100)
    return result
