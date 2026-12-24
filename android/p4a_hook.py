from __future__ import annotations

import copy
import os
from pathlib import Path
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = "{" + ANDROID_NS + "}"
ET.register_namespace("android", ANDROID_NS)

CUSTOM_ACTIVITY = "com.kgstudio.noxis.NoxisActivity"
P4A_WEBVIEW_ACTIVITY = "org.kivy.android.PythonActivity"


def _is_launcher_activity(activity: ET.Element) -> bool:
    for intent_filter in activity.findall("intent-filter"):
        has_main = any(
            action.get(A + "name") == "android.intent.action.MAIN"
            for action in intent_filter.findall("action")
        )
        has_launcher = any(
            category.get(A + "name") == "android.intent.category.LAUNCHER"
            for category in intent_filter.findall("category")
        )
        if has_main and has_launcher:
            return True
    return False


def _find_activity(app: ET.Element, name: str) -> ET.Element | None:
    for activity in app.findall("activity"):
        if activity.get(A + "name", "") == name:
            return activity
    return None


def _install_custom_launcher(app: ET.Element) -> ET.Element:
    """Expose NoxisActivity as launcher without replacing p4a's base activity.

    python-for-android's Android Python bridge is generated around
    ``org.kivy.android.PythonActivity``.  Using a custom class as
    ``android.activity_class_name`` makes ``android.activity`` try to resolve that
    app class from the isolated PythonService process, where PyJNIus may not see
    it and raises ClassNotFoundException.  Keep the p4a base class declared and
    use it for the runtime bridge; clone its generated manifest entry for the
    actual NØXIS launcher.

    This also keeps PythonService's built-in notification PendingIntent valid,
    because current p4a points that PendingIntent at PythonActivity.class.
    """
    custom = _find_activity(app, CUSTOM_ACTIVITY)
    base = _find_activity(app, P4A_WEBVIEW_ACTIVITY)

    if custom is not None:
        if not _is_launcher_activity(custom):
            raise RuntimeError("NØXIS: custom NoxisActivity exists but is not the launcher")
        if base is None:
            raise RuntimeError("NØXIS: stock PythonActivity must remain declared beside NoxisActivity")
        if _is_launcher_activity(base):
            raise RuntimeError("NØXIS: stock PythonActivity must not also be a launcher")
        return custom

    launchers = [activity for activity in app.findall("activity") if _is_launcher_activity(activity)]
    if len(launchers) != 1:
        raise RuntimeError(
            f"NØXIS: expected exactly one generated launcher activity, found {len(launchers)}"
        )

    base = launchers[0]
    generated_name = base.get(A + "name", "")
    if generated_name != P4A_WEBVIEW_ACTIVITY:
        raise RuntimeError(
            "NØXIS: refusing to clone unexpected generated launcher activity: "
            + (generated_name or "<empty>")
        )

    custom = copy.deepcopy(base)
    custom.set(A + "name", CUSTOM_ACTIVITY)
    custom.set(A + "exported", "true")

    # The base activity stays declared for p4a/PyJNIus/service compatibility, but
    # all intent filters belong to the custom launcher so Android exposes only one
    # launch target and deep links keep the enhanced WebView activity.
    for intent_filter in list(base.findall("intent-filter")):
        base.remove(intent_filter)
    base.set(A + "exported", "false")

    app.append(custom)
    print(
        f"[NOXIS] Added launcher {CUSTOM_ACTIVITY}; kept {P4A_WEBVIEW_ACTIVITY} "
        "as the stock p4a runtime bridge"
    )
    return custom


def _patch_manifest(toolchain) -> None:
    manifest = Path(toolchain._dist.dist_dir) / "src" / "main" / "AndroidManifest.xml"
    if not manifest.exists():
        raise RuntimeError("NØXIS: generated AndroidManifest.xml is missing")

    tree = ET.parse(manifest)
    root = tree.getroot()
    app = root.find("application")
    if app is None:
        raise RuntimeError("NØXIS: <application> missing in generated AndroidManifest.xml")

    # Local WebView talks to the NØXIS loopback HTTP server. Keep cleartext scoped
    # by Network Security Config instead of relying on fragile raw manifest args.
    app.set(A + "usesCleartextTraffic", "true")
    app.set(A + "networkSecurityConfig", "@xml/noxis_network_security_config")
    app.set(A + "allowBackup", "false")

    # NØXIS Store may launch any user-installed application that was published
    # with a package name. Android 11+ filters PackageManager lookups unless the
    # manifest declares what kind of applications it needs to discover. Limit
    # visibility to ordinary launcher activities rather than requesting the
    # broad QUERY_ALL_PACKAGES permission.
    queries = root.find("queries")
    if queries is None:
        queries = ET.Element("queries")
        root_children = list(root)
        try:
            application_index = root_children.index(app)
        except ValueError as exc:
            raise RuntimeError("NØXIS: <application> is detached from <manifest>") from exc
        root.insert(application_index, queries)
    has_launcher_query = False
    for intent in queries.findall("intent"):
        has_main = any(x.get(A + "name") == "android.intent.action.MAIN" for x in intent.findall("action"))
        has_launcher = any(x.get(A + "name") == "android.intent.category.LAUNCHER" for x in intent.findall("category"))
        if has_main and has_launcher:
            has_launcher_query = True
            break
    if not has_launcher_query:
        intent = ET.SubElement(queries, "intent")
        action = ET.SubElement(intent, "action")
        action.set(A + "name", "android.intent.action.MAIN")
        category = ET.SubElement(intent, "category")
        category.set(A + "name", "android.intent.category.LAUNCHER")

    # AGP 8+ owns native-library extraction through its packaging config.
    # Older p4a templates may still emit this legacy manifest attribute, which
    # is harmless but noisy and can become stricter in future AGP releases.
    app.attrib.pop(A + "extractNativeLibs", None)

    # WebView bootstrap already declares INTERNET.  Buildozer/p4a can add it a
    # second time from android.permissions, so canonicalize all permissions here
    # without removing any unique permission requested by NØXIS.
    seen_permissions: set[str] = set()
    for permission in list(root.findall("uses-permission")):
        name = permission.get(A + "name", "")
        if name and name in seen_permissions:
            root.remove(permission)
            continue
        if name:
            seen_permissions.add(name)

    activity = _install_custom_launcher(app)
    quick = _find_activity(app, "com.kgstudio.noxis.NoxisQuickActivity")
    if quick is None:
        quick = ET.SubElement(app,"activity")
    quick.set(A+"name","com.kgstudio.noxis.NoxisQuickActivity")
    quick.set(A+"exported","true")
    quick.set(A+"label","NOXIS · Файлы")
    quick.set(A+"launchMode","singleTop")
    quick.set(A+"configChanges","keyboard|keyboardHidden|orientation|screenSize|screenLayout|uiMode")
    # Receive shared files in a native Activity without loading the full UI.

    for old_filter in list(activity.findall("intent-filter")):
        if any(a.get(A+"name") in {"android.intent.action.SEND","android.intent.action.SEND_MULTIPLE","android.intent.action.VIEW"} for a in old_filter.findall("action")):
            activity.remove(old_filter)
    cloud_filter=ET.SubElement(activity,"intent-filter")
    ET.SubElement(cloud_filter,"action",{A+"name":"android.intent.action.VIEW"})
    for category in ("android.intent.category.DEFAULT","android.intent.category.BROWSABLE"):
        ET.SubElement(cloud_filter,"category",{A+"name":category})
    ET.SubElement(cloud_filter,"data",{A+"scheme":"noxis",A+"host":"cloud"})
    for old_provider in list(app.findall("provider")):
        if old_provider.get(A+"name","")=="com.kgstudio.noxis.NoxisVkBridgeProvider":app.remove(old_provider)
    for old_filter in list(quick.findall("intent-filter")):
        if any(a.get(A + "name") in {"android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE", "android.intent.action.VIEW"} for a in old_filter.findall("action")):
            quick.remove(old_filter)
    for action_name in ("android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"):
        intent_filter = ET.SubElement(quick, "intent-filter")
        ET.SubElement(intent_filter, "action", {A + "name": action_name})
        ET.SubElement(intent_filter, "category", {A + "name": "android.intent.category.DEFAULT"})
        ET.SubElement(intent_filter, "data", {A + "mimeType": "*/*"})
    intent_filter = ET.SubElement(quick, "intent-filter")
    ET.SubElement(intent_filter, "action", {A + "name": "android.intent.action.VIEW"})
    ET.SubElement(intent_filter, "category", {A + "name": "android.intent.category.DEFAULT"})
    for mime in ("application/x-noxis-file", "application/x-noxis-container", "application/octet-stream", "image/png", "image/jpeg", "image/gif", "image/bmp", "video/mp4", "video/quicktime"):
        ET.SubElement(intent_filter, "data", {A + "mimeType": mime})
    for scheme in ("content",):
        ET.SubElement(intent_filter, "data", {A + "scheme": scheme})

    if activity.get(A + "name") != CUSTOM_ACTIVITY or not _is_launcher_activity(activity):
        raise RuntimeError("NØXIS: custom NoxisActivity launcher verification failed")

    service = None
    for item in app.findall("service"):
        name = item.get(A + "name", "")
        if name.endswith(".ServiceNoxiscore") or name.endswith("ServiceNoxiscore"):
            service = item
            break
    if service is None:
        raise RuntimeError("NØXIS: generated ServiceNoxiscore is missing from AndroidManifest.xml")

    service.set(A + "stopWithTask", "false")
    service.set(A + "foregroundServiceType", "specialUse")
    service.set(A + "exported", "false")

    # Private Binder IPC endpoint used by the isolated PythonService to invoke

    prop_name = "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
    prop = None
    for item in service.findall("property"):
        if item.get(A + "name") == prop_name:
            prop = item
            break
    if prop is None:
        prop = ET.SubElement(service, "property")
    prop.set(A + "name", prop_name)
    prop.set(
        A + "value",
        "Persistent user-visible NØXIS core for encrypted communication, local-network AI/file transfer, and long-running user-started data jobs",
    )

    tree.write(manifest, encoding="utf-8", xml_declaration=True)

    verify_root = ET.parse(manifest).getroot()
    verify_app = verify_root.find("application")
    if verify_app is None:
        raise RuntimeError("NØXIS: Android manifest verification lost <application>")

    verified_launchers = [
        item for item in verify_app.findall("activity") if _is_launcher_activity(item)
    ]
    if len(verified_launchers) != 1 or verified_launchers[0].get(A + "name") != CUSTOM_ACTIVITY:
        raise RuntimeError("NØXIS: Android launcher activity verification failed")

    verified_base = _find_activity(verify_app, P4A_WEBVIEW_ACTIVITY)
    if verified_base is None or _is_launcher_activity(verified_base):
        raise RuntimeError("NØXIS: stock PythonActivity runtime bridge verification failed")

    check = manifest.read_text(encoding="utf-8")
    required = (
        "PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
        'stopWithTask="false"',
        'foregroundServiceType="specialUse"',
        'networkSecurityConfig="@xml/noxis_network_security_config"',
        CUSTOM_ACTIVITY,
        P4A_WEBVIEW_ACTIVITY,
        "android.intent.category.LAUNCHER",
    )
    missing = [value for value in required if value not in check]
    if missing:
        raise RuntimeError("NØXIS: Android manifest verification failed: " + ", ".join(missing))
    print("[NOXIS] Android manifest verified/patched")



def _system_memory_mib() -> int:
    """Return the memory limit visible to the WSL/Linux build process."""
    try:
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
        pages = int(os.sysconf("SC_PHYS_PAGES"))
        total = (page_size * pages) // (1024 * 1024)
        if total > 0:
            return total
    except (AttributeError, OSError, ValueError):
        pass
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 4096


def _gradle_heap_mib() -> int:
    # The stock p4a WebView gradle.properties has no JVM heap override. Keep
    # enough RAM for the OS/WSL and make the packaging worker single-threaded
    # so large Python/Android distributions package predictably.
    total = _system_memory_mib()
    heap = int(total * 0.45)
    heap = max(2048, min(heap, 6144))
    return (heap // 256) * 256


def _patch_gradle_properties(toolchain) -> None:
    dist_dir = Path(toolchain._dist.dist_dir)
    props = dist_dir / "gradle.properties"
    existing = props.read_text(encoding="utf-8") if props.exists() else ""
    managed = {
        "org.gradle.jvmargs",
        "org.gradle.workers.max",
        "org.gradle.parallel",
        "org.gradle.daemon",
    }
    kept: list[str] = []
    for line in existing.splitlines():
        stripped = line.strip()
        key = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
        if key in managed:
            continue
        kept.append(line)

    heap = _gradle_heap_mib()
    kept.extend(
        [
            f"org.gradle.jvmargs=-Xmx{heap}m -XX:MaxMetaspaceSize=768m -XX:+HeapDumpOnOutOfMemoryError -Dfile.encoding=UTF-8",
            "org.gradle.workers.max=1",
            "org.gradle.parallel=false",
            "org.gradle.daemon=false",
        ]
    )
    props.write_text("\n".join(kept).rstrip() + "\n", encoding="utf-8")
    print(
        f"[NOXIS] Gradle APK packaging memory configured: heap={heap} MiB, workers=1 "
        f"(visible RAM={_system_memory_mib()} MiB)"
    )



def _patch_launcher_icon_size(toolchain) -> None:
    """Bound adaptive layers' intrinsic size without changing their artwork.

    p4a puts the full-resolution PNGs in an unqualified mipmap directory.
    Their pixel dimensions otherwise become the intrinsic drawable size.
    Consumers using wrap_content can
    consequently hide their buttons below a very tall application icon.
    Android adaptive layers use a 108 dp canvas, including the mask inset.
    """
    resources = Path(toolchain._dist.dist_dir) / "src" / "main" / "res"
    adaptive = resources / "mipmap-anydpi-v26" / "icon.xml"
    if not adaptive.exists():
        return
    root = ET.parse(adaptive).getroot()
    if root.tag != "adaptive-icon":
        raise RuntimeError("NØXIS: unexpected adaptive launcher icon")
    wrappers = resources / "drawable"
    wrappers.mkdir(parents=True, exist_ok=True)
    for layer in ("background", "foreground"):
        node = root.find(layer)
        if node is None:
            raise RuntimeError("NØXIS: missing adaptive icon layer: " + layer)
        original = "@mipmap/icon_" + layer
        bounded = "@drawable/noxis_icon_" + layer + "_bounded"
        if node.get(A + "drawable") not in {original, bounded}:
            raise RuntimeError("NØXIS: unexpected adaptive layer resource")
        wrapper = ET.Element("layer-list")
        ET.SubElement(wrapper, "item", {
            A + "width": "108dp", A + "height": "108dp",
            A + "gravity": "fill",
            A + "drawable": original,
        })
        ET.ElementTree(wrapper).write(
            wrappers / (bounded.rsplit("/", 1)[-1] + ".xml"),
            encoding="utf-8", xml_declaration=True,
        )
        node.set(A + "drawable", bounded)
    ET.ElementTree(root).write(adaptive, encoding="utf-8", xml_declaration=True)
    print("[NOXIS] Adaptive launcher layers bounded to 108dp")


def after_apk_build(toolchain):
    # p4a v2026.05.09 calls this after build.py has rendered the manifest and
    # immediately before before_apk_assemble/Gradle.  Do all APK-facing fixes
    # here so they also apply when p4a reuses an existing compatible dist.
    _patch_manifest(toolchain)
    _patch_launcher_icon_size(toolchain)
    _patch_gradle_properties(toolchain)
    # Extract native executable ELF files to Android's executable nativeLibraryDir.
    gradle = Path(toolchain._dist.dist_dir) / "build.gradle"
    text = gradle.read_text(encoding="utf-8")
    if "// NOXIS native executables" not in text:
        text += "\n// NOXIS native executables\nandroid { packagingOptions { jniLibs { useLegacyPackaging = true } } }\n"
        gradle.write_text(text, encoding="utf-8")
