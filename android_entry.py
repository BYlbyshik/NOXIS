from __future__ import annotations

import os
import time


def _start_core_service() -> None:
    from jnius import autoclass  # type: ignore

    activity_cls = autoclass("org.kivy.android.PythonActivity")
    activity = activity_cls.mActivity
    service_cls = autoclass("com.kgstudio.noxis.ServiceNoxiscore")
    service_cls.start(activity, "noxis-core")


def main() -> int:
    os.environ.setdefault("TGEXPORT_ANDROID_PORT", "8090")
    # The foreground+sticky service owns the local server and the long-lived locks.
    # The WebView activity may be destroyed/recreated without terminating NØXIS jobs.
    last_error = None
    for _ in range(40):
        try:
            _start_core_service()
            last_error = None
            break
        except Exception as exc:
            last_error = exc
            time.sleep(0.25)
    if last_error is not None:
        raise RuntimeError(f"Unable to start NØXIS core service: {last_error}")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    raise SystemExit(main())
