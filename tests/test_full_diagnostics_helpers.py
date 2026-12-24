import noxis_full_diagnostics as diag


def test_mbps_uses_decimal_megabits():
    assert diag._mbps(125_000_000, 1.0) == 1000.0


def test_network_error_classifies_fetch_failures():
    info = diag._network_error(TimeoutError("connection timed out"))
    assert info["category"] == "timeout"
    info = diag._network_error(OSError("WinError 10053 connection aborted"))
    assert info["category"] == "connection_reset"
    info = diag._network_error("FloodWaitError: wait 10 seconds")
    assert info["category"] == "telegram_floodwait"
