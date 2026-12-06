"""Identifica servicios, manifiestos y alcance del análisis estático."""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from vulnminer.analyzers.base import AnalysisError, read_source

EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    "coverage", ".idea", ".vscode", "reports", "reportes", ".pytest_cache",
}
MANIFESTS = {
    "package.json": ("javascript", "Node.js"),
    "requirements.txt": ("python", "Python"),
    "pyproject.toml": ("python", "Python"),
    "pipfile": ("python", "Python"),
    "pom.xml": ("java", "Maven"),
    "build.gradle": ("java", "Gradle"),
    "dockerfile": ("dockerfile", "Docker"),
}
COMPOSE = {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}
SUPPORTED = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".yaml": "yaml", ".yml": "yaml", ".properties": "properties", ".json": "json",
    ".toml": "toml",
}
UNSUPPORTED = {
    ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp",
    ".kt": "kotlin", ".rs": "rust", ".c": "c", ".cpp": "cpp",
}
DECLARATIVE_MANIFESTS = {"requirements.txt": "requirements", "pipfile": "toml",
                         "pom.xml": "xml", "build.gradle": "gradle"}


def file_language(path):
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    return DECLARATIVE_MANIFESTS.get(name) or SUPPORTED.get(path.suffix.lower())


def _is_link(path):
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


@dataclass
class MicroserviceInfo:
    name: str
    path: Path
    detected_languages: set[str] = field(default_factory=set)
    framework: str = ""
    files: list[Path] = field(default_factory=list)
    role: str = "servicio"
    root: Path | None = None

    def to_dict(self):
        return {
            "name": self.name, "path": self.path.relative_to(self.root).as_posix() if self.root else str(self.path),
            "languages": sorted(self.detected_languages), "framework": self.framework,
            "total_files": len(self.files), "role": self.role,
        }


class ServiceDiscovery:
    def __init__(self, root_path, custom_exclusions=None, excluded_path=None):
        self.root_path = Path(root_path).resolve()
        self.exclusions = EXCLUDED_DIRS | set(custom_exclusions or ())
        self.excluded_path = Path(excluded_path).resolve() if excluded_path else None
        self.omitted = []
        self.errors = []
        self.unsupported_languages = set()

    def _record(self, result, path, reason, kind="archivo"):
        relative = Path(path).relative_to(self.root_path).as_posix()
        result.append({"file": relative, "reason": reason, "kind": kind})

    def _within_root(self, path):
        try:
            return not _is_link(path) and path.resolve().is_relative_to(self.root_path)
        except (OSError, RuntimeError):
            return False

    def _collect(self):
        def on_error(exc):
            self._record(self.errors, exc.filename or self.root_path, "Directorio ilegible", "directorio")

        for location, dirs, files in os.walk(self.root_path, onerror=on_error):
            folder = Path(location)
            allowed = []
            for name in sorted(dirs):
                path = folder / name
                if name in self.exclusions or path == self.excluded_path:
                    self._record(self.omitted, path, "Directorio excluido", "directorio")
                elif not self._within_root(path):
                    self._record(self.omitted, path, "Enlace o ruta externa", "directorio")
                else:
                    allowed.append(name)
            dirs[:] = allowed
            for name in sorted(files):
                path = folder / name
                if not self._within_root(path):
                    self._record(self.omitted, path, "Enlace o ruta externa")
                    continue
                if name.lower() in {"analisis.json", "analisis.html"} and folder == self.excluded_path:
                    self._record(self.omitted, path, "Reporte de una ejecución anterior")
                    continue
                yield path

    def _compose_roots(self, manifest):
        try:
            document = yaml.safe_load(read_source(manifest))
        except (yaml.YAMLError, AnalysisError, RecursionError):
            # El analizador de configuraciones informa el error al procesar el archivo.
            return {}
        services = document.get("services") if isinstance(document, dict) else None
        if not isinstance(services, dict):
            return {}
        roots = {}
        for name, definition in services.items():
            if not isinstance(name, str) or not isinstance(definition, dict):
                continue
            build = definition.get("build")
            context = build.get("context") if isinstance(build, dict) else build
            if not isinstance(context, str) or "$" in context:
                continue
            candidate = Path(os.path.abspath(manifest.parent / context))
            if not candidate.is_relative_to(self.root_path):
                continue
            if self._within_root(candidate) and candidate.is_dir():
                resolved = candidate.resolve()
                if all(self._within_root(parent) for parent in resolved.parents
                       if parent.is_relative_to(self.root_path)):
                    roots.setdefault(resolved, name)
        return roots

    @staticmethod
    def _technologies(path):
        lang, framework = MANIFESTS.get(path.name.lower(), (None, None))
        technologies = {framework} if framework else set()
        if path.name.lower().startswith("dockerfile"):
            technologies.add("Docker")
        if path.name.lower() in COMPOSE:
            technologies.add("Docker Compose")
        if path.name.lower() in {"package.json", "requirements.txt", "pyproject.toml"}:
            try:
                text = read_source(path)
                if path.name.lower() == "package.json":
                    package = json.loads(text)
                    keys = set()
                    if isinstance(package, dict):
                        for field_name in ("dependencies", "devDependencies", "peerDependencies"):
                            dependencies = package.get(field_name, {})
                            if isinstance(dependencies, dict):
                                keys.update(dependencies)
                    if "@nestjs/core" in keys or "@nestjs/common" in keys:
                        technologies.add("NestJS")
                    if "express" in keys:
                        technologies.add("Express")
                else:
                    technologies.update(name for name in ("FastAPI", "Flask", "Django")
                                        if re.search(rf"\b{name}\b", text, re.IGNORECASE))
            except (AnalysisError, ValueError, RecursionError):
                pass
        return lang, technologies

    def discover_services(self):
        if not self.root_path.is_dir():
            raise NotADirectoryError("La ruta del proyecto debe ser un directorio")
        self.omitted.clear()
        self.errors.clear()
        self.unsupported_languages.clear()
        files = list(self._collect())
        roots = {}
        for file in files:
            if file.name.lower() in MANIFESTS or file.name.lower().startswith("dockerfile"):
                roots.setdefault(file.parent, file.parent.name)
        for file in files:
            if file.name.lower() in COMPOSE:
                roots.update(self._compose_roots(file))
        explicit_root = self.root_path in roots
        roots.setdefault(self.root_path, "root-service")
        services = {
            path: MicroserviceInfo(name, path, root=self.root_path)
            for path, name in roots.items()
        }
        technologies = {path: set() for path in roots}
        for file in files:
            owner = next(parent for parent in file.parents if parent in services)
            svc = services[owner]
            lang = file_language(file)
            manifest_lang, tech = self._technologies(file)
            technologies[owner].update(tech)
            not_supported = UNSUPPORTED.get(file.suffix.lower())
            if not_supported:
                self.unsupported_languages.add(not_supported)
                self._record(self.omitted, file, f"Lenguaje sin análisis: {not_supported}")
            svc.detected_languages.update(item for item in (lang, manifest_lang, not_supported) if item)
            if lang:
                svc.files.append(file)
            if manifest_lang in UNSUPPORTED.values():
                self.unsupported_languages.add(manifest_lang)

        root_service = services[self.root_path]
        if len(services) > 1 and not explicit_root:
            if not root_service.files and not root_service.detected_languages:
                del services[self.root_path]
            else:
                root_service.role = "orquestación"
        counts = {name: list(roots.values()).count(name) for name in roots.values()}
        for path, svc in services.items():
            if counts[svc.name] > 1:
                svc.name = path.relative_to(self.root_path).as_posix()
            svc.framework = ", ".join(sorted(technologies[path])) or "No identificado"
        return sorted(services.values(), key=lambda entry: (entry.role != "servicio", entry.name))
