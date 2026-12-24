from __future__ import annotations

import glob
import os
import shutil
import subprocess
from pathlib import Path

import sh

from pythonforandroid.logger import info, shprint
from pythonforandroid.recipe import Recipe
from pythonforandroid.util import BuildInterruptingException, current_directory, ensure_dir


class CryptgRecipe(Recipe):
    """Build cryptg's PyO3 extension natively for the Android target.

    cryptg 0.6.x is a Rust/PyO3 extension, so letting pip treat it as a normal
    Python requirement would try to use/build a host artifact.  This recipe
    cross-compiles the extension with the NDK linker and installs it directly
    into python-for-android's target site-packages.
    """

    version = "0.6.0"
    url = "https://files.pythonhosted.org/packages/9a/cc/3cc53619c07ab1def2f0ce7a958c10528c947e973821234714cfc61d7dd7/cryptg-0.6.0.tar.gz"
    # PyPI sdist SHA-256: f8fd59fea56398ab812f218c044b42fbbaeee8a9ae32771d3108a3cf210781aa
    depends = ["python3"]
    site_packages_name = "cryptg"

    _RUST_TARGETS = {
        "arm64-v8a": "aarch64-linux-android",
    }

    def should_build(self, arch):
        package_dir = Path(self.ctx.get_python_install_dir(arch.arch)) / "cryptg"
        return not any(package_dir.glob("cryptg*.so"))

    def _cross_lib_dir(self, arch) -> Path:
        """Stage libpython + target sysconfig where PyO3 can discover both."""
        build_dir = Path(self.get_build_dir(arch.arch))
        cross_dir = build_dir / ".noxis-pyo3-cross-lib"
        if cross_dir.exists():
            shutil.rmtree(cross_dir)
        ensure_dir(str(cross_dir))

        python_recipe = self.ctx.python_recipe
        link_root = Path(python_recipe.link_root(arch.arch))
        lib_candidates = sorted(link_root.rglob("libpython*.so"))
        if not lib_candidates:
            raise BuildInterruptingException(
                f"cryptg: target libpython was not found under {link_root}. "
                "The python3 recipe must be built first."
            )
        # PyO3 only needs the target DSO/config for discovery.  Copy instead of
        # symlink so Buildozer cache relocation cannot invalidate the recipe.
        shutil.copy2(lib_candidates[0], cross_dir / lib_candidates[0].name)

        install_root = Path(self.ctx.get_python_install_dir(arch.arch))
        sysconfig_candidates = sorted(install_root.rglob("_sysconfigdata*.py"))
        if not sysconfig_candidates:
            python_build_root = Path(python_recipe.get_build_dir(arch.arch))
            sysconfig_candidates = sorted(python_build_root.rglob("_sysconfigdata*.py"))
        if not sysconfig_candidates:
            raise BuildInterruptingException(
                "cryptg: target _sysconfigdata*.py was not found for PyO3 cross compilation."
            )
        shutil.copy2(sysconfig_candidates[0], cross_dir / sysconfig_candidates[0].name)
        return cross_dir

    def build_arch(self, arch):
        rust_target = self._RUST_TARGETS.get(arch.arch)
        if not rust_target:
            raise BuildInterruptingException(
                f"cryptg: unsupported Android ABI {arch.arch!r}; NØXIS currently supports arm64-v8a."
            )

        cargo_path = shutil.which("cargo")
        rustup_path = shutil.which("rustup")
        if not cargo_path or not rustup_path:
            raise BuildInterruptingException(
                "cryptg: Rust toolchain is missing. Run ./setup_android_wsl.sh before building."
            )

        # Fail early with a precise error instead of letting cargo report a
        # cryptic `can't find crate for core` later in the build.
        try:
            installed = subprocess.check_output(
                [rustup_path, "target", "list", "--installed"],
                text=True,
                stderr=subprocess.STDOUT,
            ).splitlines()
        except (OSError, subprocess.CalledProcessError) as exc:
            raise BuildInterruptingException(f"cryptg: rustup target query failed: {exc}") from exc
        if rust_target not in {item.strip() for item in installed}:
            raise BuildInterruptingException(
                f"cryptg: Rust target {rust_target} is not installed. "
                f"Run: rustup target add {rust_target}"
            )

        source_dir = Path(self.get_build_dir(arch.arch))
        cargo_toml = source_dir / "Cargo.toml"
        package_init = source_dir / "cryptg" / "__init__.py"
        if not cargo_toml.is_file() or not package_init.is_file():
            raise BuildInterruptingException(
                f"cryptg: source tree is incomplete under {source_dir}."
            )

        env = self.get_recipe_env(arch, with_flags_in_cc=False)
        linker = arch.get_clang_exe(with_target=True)
        cross_lib = self._cross_lib_dir(arch)
        python_version = str(self.ctx.python_recipe.major_minor_version_string)
        cargo_key = rust_target.upper().replace("-", "_")
        env.update(
            {
                "PYO3_CROSS": "1",
                "PYO3_CROSS_LIB_DIR": str(cross_lib),
                "PYO3_CROSS_PYTHON_VERSION": python_version,
                "PYO3_CROSS_PYTHON_IMPLEMENTATION": "CPython",
                f"CARGO_TARGET_{cargo_key}_LINKER": linker,
                "CC_aarch64_linux_android": linker,
                "CXX_aarch64_linux_android": linker.replace("clang", "clang++"),
            }
        )

        info(f"cryptg: cross-compiling {self.version} for {rust_target} with Python {python_version}")
        with current_directory(str(source_dir)):
            shprint(
                sh.Command(cargo_path),
                "build",
                "--release",
                "--locked",
                "--target",
                rust_target,
                _env=env,
            )

        built = source_dir / "target" / rust_target / "release" / "libcryptg.so"
        if not built.is_file():
            matches = [Path(p) for p in glob.glob(str(source_dir / "target" / rust_target / "release" / "*cryptg*.so"))]
            built = matches[0] if matches else built
        if not built.is_file():
            raise BuildInterruptingException(
                f"cryptg: cargo completed but the extension was not found under {built.parent}."
            )

        install_root = Path(self.ctx.get_python_install_dir(arch.arch))
        package_dir = install_root / "cryptg"
        ensure_dir(str(package_dir))
        shutil.copy2(package_init, package_dir / "__init__.py")
        shutil.copy2(built, package_dir / "cryptg.so")
        info(f"cryptg: installed Android extension to {package_dir / 'cryptg.so'}")


recipe = CryptgRecipe()
