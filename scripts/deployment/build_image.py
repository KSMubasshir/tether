"""Build a read-only guest filesystem from the active Python installation and Tether source."""
import re
import shutil
import subprocess
import sys
import sysconfig
import importlib
from pathlib import Path


def copy_file(root, source, destination):
    target = root / str(destination).lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        shutil.copy2(source, target)


def build(staging, image):
    root = staging / "root"
    for directory in ("bin", "dev", "etc", "proc", "sys", "state", "tmp", "opt"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    busybox = shutil.which("busybox")
    if not busybox:
        raise RuntimeError("busybox-static is required to build the guest filesystem")
    copy_file(root, busybox, "/bin/busybox")
    (root / "bin/sh").symlink_to("busybox")
    executable = Path(sys.executable).resolve()
    copy_file(root, executable, "/usr/bin/python3")
    blkid = Path(shutil.which("blkid") or "/usr/sbin/blkid")
    copy_file(root, blkid, "/usr/bin/blkid")
    skip = shutil.ignore_patterns("__pycache__", "*.pyc", "__editable__*", ".git")
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    shutil.copytree(sysconfig.get_path("stdlib"), root / "usr/lib" / version,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "site-packages", "dist-packages"))
    shutil.copytree(sysconfig.get_path("purelib"), root / "opt/site", ignore=skip)
    scripts = Path(__file__).resolve().parent
    project = scripts.parents[1]
    # Package the local modules imported by the three deployment entry points.
    # Other evaluation harnesses and remote orchestration scripts stay off the guest.
    for entry in ("__main__", "server", "trip"):
        importlib.import_module("focus6.deployment." + entry)
    for name, module in sys.modules.copy().items():
        if name == "focus6" or name.startswith("focus6."):
            src = Path(module.__file__).resolve()
            copy_file(root, src, "/opt/src/" + src.relative_to(project / "src").as_posix())
    shutil.copy2(scripts / "guest.py", root / "opt/guest.py")
    shutil.copy2(scripts / "guest-init", root / "init")
    (root / "init").chmod(0o755)
    # Copy the shared libraries used by the interpreter, its extension modules
    # and the installed wheels. Wheels can also carry private libraries.
    objects = [executable, Path(busybox), blkid, *sorted((root / "usr/lib").rglob("*.so")), *sorted((root / "opt/site").rglob("*.so*"))]
    for obj in objects:
        if not obj.is_file():
            continue
        result = subprocess.run(["ldd", str(obj)], text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        for name in re.findall(r"(?:=> |^\s*)(/\S+) \(", result.stdout, re.MULTILINE):
            library = Path(name)
            if library.is_relative_to(root):
                continue
            copy_file(root, library, name)
    # One backing image is attached read-only to all guests. Each guest also
    # receives a separate private ext4 volume for its keys and databases.
    total = sum(path.stat().st_size for path in root.rglob("*") if path.is_file())
    with image.open("wb") as stream:
        stream.truncate(int(total * 1.4) + 64 * 1024**2)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(root), str(image)], check=True)
