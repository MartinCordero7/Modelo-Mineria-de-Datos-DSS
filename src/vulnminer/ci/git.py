"""Compara commits y materializa los blobs que consumen los analizadores."""

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from vulnminer.analyzers.base import MAX_FILE_SIZE_BYTES
from vulnminer.discovery.service_detector import EXCLUDED_DIRS, UNSUPPORTED, file_language

OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.ASCII | re.IGNORECASE)
DEPENDENCIES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "pyproject.toml", "pipfile", "pipfile.lock", "uv.lock", "poetry.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "gradle.lockfile", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
}
SOURCE = {"python", "javascript", "typescript"}
CHANGE_TYPES = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed", "T": "type_changed"}
WINDOWS_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])", re.I)


class GitError(ValueError):
    """Git no pudo establecer una comparación confiable."""


def validate_path(raw):
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GitError("El árbol Git contiene nombres ajenos a UTF-8") from exc
    for part in path.split("/"):
        if part.lower() in {"", ".", "..", ".git"} or "\\" in part:
            raise GitError("El árbol Git contiene una ruta insegura")
        if os.name == "nt" and (
            part.endswith((".", " "))
            or any(c in '<>:"|?*' or ord(c) < 32 for c in part)
            or WINDOWS_DEVICE.fullmatch(part.split(".", 1)[0])
        ):
            raise GitError("El árbol Git contiene una ruta incompatible con Windows")
    return path


def path_kind(path):
    path = PurePosixPath(path)
    name = path.name.lower()
    if name in DEPENDENCIES or re.fullmatch(r"requirements(?:[.-][\w.-]+)?\.txt", name):
        return "dependency"
    language = file_language(path)
    if language in SOURCE or path.suffix.lower() in UNSUPPORTED:
        return "source"
    if language or name.startswith(".env") or path.suffix.lower() in {".ini", ".conf", ".xml"}:
        return "configuration"
    return "other"


@dataclass(frozen=True)
class Change:
    path: str
    status: str
    previous_path: str | None = None

    @property
    def kind(self):
        return path_kind(self.path)

    def to_dict(self):
        return {"path": self.path, "status": self.status, "kind": self.kind,
                "previous_path": self.previous_path,
                "previous_kind": path_kind(self.previous_path) if self.previous_path else None}


@dataclass
class Snapshot:
    excluded: dict[str, str] = field(default_factory=dict)
    unsupported: dict[str, str] = field(default_factory=dict)
    supported: set[str] = field(default_factory=set)


def _nul_fields(data, error):
    if not data:
        return []
    if not data.endswith(b"\0"):
        raise GitError(error)
    return data[:-1].split(b"\0")


def _git_executable(repository):
    name = "git.exe" if os.name == "nt" else "git"
    for directory in os.get_exec_path():
        path = Path(directory)
        if path.is_absolute() and not path.resolve().is_relative_to(repository):
            candidate = (path / name).resolve()
            if not candidate.is_relative_to(repository) and candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    raise GitError("Git no está disponible en una ruta absoluta de PATH")


class GitRepository:
    def __init__(self, root):
        self.root = root.resolve()
        if not self.root.is_dir():
            raise GitError("La ruta del proyecto debe ser un directorio")
        self.git = _git_executable(self.root)
        self.git_dir = ()
        if (self._run("verificar el repositorio", "rev-parse", "--show-prefix").strip()
                or self._run("verificar el repositorio", "rev-parse", "--is-inside-work-tree").strip() != b"true"):
            raise GitError("Indique la raíz de un repositorio Git con árbol de trabajo")
        git_dir = os.fsdecode(self._run("localizar los objetos Git", "rev-parse", "--absolute-git-dir"))
        self.git_dir = ("--bare", "--git-dir=" + git_dir.rstrip("\r\n"))
        if self._run("verificar el historial", "rev-parse", "--is-shallow-repository").strip() != b"false":
            raise GitError("El historial Git es superficial. Obtenga el historial completo")

    def _run(self, operation, *args, input=None):
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        try:
            location = self.git_dir or ("-C", str(self.root))
            result = subprocess.run(
                [self.git, "--no-replace-objects", "--no-optional-locks", "-c", "core.fsmonitor=false",
                 *location, *args],
                cwd=Path(self.git).parent, env=env, input=input, capture_output=True, timeout=60, check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise GitError(f"No se pudo {operation}") from exc
        return result.stdout

    def commit(self, value):
        if not value or not OBJECT_ID.fullmatch(value):
            raise GitError("Los commits deben indicarse mediante hashes hexadecimales completos")
        resolved = self._run("verificar el commit local", "rev-parse", "--verify", f"{value}^{{commit}}")
        if resolved.strip() != value.lower().encode("ascii"):
            raise GitError("El identificador no corresponde directamente a un commit local")
        return value.lower()

    def merge_base(self, base, head):
        candidates = self._run("obtener el ancestro común", "merge-base", "--all", base, head).decode().splitlines()
        if len(candidates) != 1 or not OBJECT_ID.fullmatch(candidates[0]):
            raise GitError("No se pudo determinar un ancestro común único")
        return candidates[0]

    def changes(self, base, head):
        data = self._run("obtener el diff", "diff", "--name-status", "-z", "--no-relative",
                         "--no-ext-diff", "--no-textconv", "--ignore-submodules=none",
                         "--find-renames=50%", "-l0", "-O" + os.devnull, base, head, "--")
        entries = iter(_nul_fields(data, "El diff Git está incompleto"))
        changes = []
        for status in entries:
            change_type = CHANGE_TYPES.get(chr(status[0])) if status else None
            if change_type is None or (raw := next(entries, None)) is None:
                raise GitError("El diff Git contiene un cambio inválido")
            first = validate_path(raw)
            if change_type == "renamed":
                if (raw := next(entries, None)) is None:
                    raise GitError("El diff Git contiene un renombramiento incompleto")
                changes.append(Change(validate_path(raw), change_type, first))
            else:
                changes.append(Change(first, change_type))
        return changes

    def _tree(self, commit):
        data = self._run("enumerar el árbol Git", "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
        spellings = {}
        for entry in _nul_fields(data, "El árbol Git está incompleto"):
            info, raw_path = entry.split(b"\t", 1)
            mode, kind, oid, size = info.split()
            path = validate_path(raw_path)
            if os.name == "nt":
                for prefix in (PurePosixPath(path), *PurePosixPath(path).parents):
                    spelling = prefix.as_posix()
                    if spellings.setdefault(spelling.casefold(), spelling) != spelling:
                        raise GitError("El árbol Git contiene rutas que colisionan en Windows")
            yield path, mode, kind, oid, int(size) if size != b"-" else None

    def snapshot(self, commit, destination, direct_paths):
        destination.mkdir(parents=True)
        snapshot = Snapshot()
        files = []
        for path, mode, kind, oid, size in self._tree(commit):
            relative = PurePosixPath(path)
            supported = file_language(relative) is not None
            if supported:
                snapshot.supported.add(path)
            if mode == b"120000" or kind == b"commit":
                snapshot.excluded[path] = "symbolic_link" if mode == b"120000" else "submodule"
                if path in direct_paths or path_kind(path) != "other" or kind == b"commit":
                    snapshot.unsupported[path] = snapshot.excluded[path]
            elif any(part.lower() in EXCLUDED_DIRS for part in relative.parts[:-1]):
                snapshot.excluded[path] = "default_exclusion"
            elif not supported:
                (destination / path).parent.mkdir(parents=True, exist_ok=True)
                if path in direct_paths or path_kind(path) != "other":
                    snapshot.unsupported[path] = "unsupported_format"
                if path in direct_paths and size is not None and size <= MAX_FILE_SIZE_BYTES:
                    files.append((path, oid, size, False))
            elif size is None or size > MAX_FILE_SIZE_BYTES:
                snapshot.excluded[path] = "file_too_large"
            else:
                files.append((path, oid, size, True))
        for offset in range(0, len(files), 16):
            self._write_blobs(destination, snapshot, files[offset:offset + 16])
        return snapshot

    def _write_blobs(self, destination, snapshot, files):
        data = self._run("leer los blobs Git", "cat-file", "--batch",
                         input=b"".join(oid + b"\n" for _, oid, _, _ in files))
        cursor = 0
        for path, oid, size, supported in files:
            header_end = data.find(b"\n", cursor)
            start = header_end + 1
            end = start + size
            if data[cursor:header_end].split() != [oid, b"blob", str(size).encode()] or data[end:end + 1] != b"\n":
                raise GitError("Git devolvió un blob inválido o incompleto")
            content = data[start:end]
            cursor = end + 1
            if b"\0" in content:
                snapshot.unsupported[path] = "binary_file"
            elif supported:
                target = destination / path
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(content)
        if cursor != len(data):
            raise GitError("Git devolvió datos inesperados al leer el árbol")
