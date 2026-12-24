from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_android_manifest_requests_biometric_permissions():
    spec = (ROOT / "buildozer.spec").read_text(encoding="utf-8")
    assert "USE_BIOMETRIC" in spec
    assert "USE_FINGERPRINT" in spec


def test_build_patcher_preserves_biometric_permissions():
    patcher = (ROOT / "tools/apply_v052_build_config.py").read_text(encoding="utf-8")
    assert '"USE_BIOMETRIC"' in patcher
    assert '"USE_FINGERPRINT"' in patcher


def test_native_biometric_capability_is_strong_aware_and_diagnostic():
    java = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    for token in (
        "BiometricManager",
        "Manifest.permission.USE_BIOMETRIC",
        "BiometricManager.Authenticators.BIOMETRIC_STRONG",
        "BiometricManager.Authenticators.BIOMETRIC_WEAK",
        "weak_only",
        "none_enrolled",
        "hw_unavailable",
        "security_update_required",
        "ensureBiometricReady",
        "biometricPromptErrorMessage",
        "BIOMETRIC_ERROR_LOCKOUT_PERMANENT",
    ):
        assert token in java
    assert 'ensureBiometricReady("enroll")' in java
    assert 'ensureBiometricReady("unlock")' in java
