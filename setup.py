"""Prevent obsolete package files from leaking out of incremental builds."""

from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class CleanBuildPy(build_py):
    """Remove obsolete package files from setuptools' incremental build tree."""

    def run(self) -> None:
        build_root = Path(self.build_lib).resolve()
        if len(build_root.parts) < 2:
            raise RuntimeError(f"refusing unsafe build directory: {build_root}")

        for package_name in ("resurgam", "ghidra_scripts"):
            package_root = build_root / package_name
            if package_root.parent != build_root:
                raise RuntimeError(f"invalid package build path: {package_root}")
            if package_root.is_symlink() or package_root.is_file():
                package_root.unlink()
            elif package_root.is_dir():
                shutil.rmtree(package_root)

        super().run()


setup(cmdclass={"build_py": CleanBuildPy})
