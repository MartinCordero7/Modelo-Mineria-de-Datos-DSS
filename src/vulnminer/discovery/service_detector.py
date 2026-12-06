"""
Módulo de descubrimiento de microservicios en VULNMINER.
Identifica arquitecturas distribuidas reconociendo manifiestos, lenguajes y frameworks.
"""

import os
from pathlib import Path
from typing import List, Dict, Any, Set

EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", "coverage", ".idea", ".vscode", "reports"
}

MANIFEST_INDICATORS = {
    "package.json": ("javascript", "Node.js"),
    "requirements.txt": ("python", "Python Generic"),
    "pyproject.toml": ("python", "Python Modern"),
    "Pipfile": ("python", "Pipenv"),
    "pom.xml": ("java", "Maven"),
    "build.gradle": ("java", "Gradle"),
    "Dockerfile": ("dockerfile", "Container"),
    "docker-compose.yml": ("yaml", "Docker Compose Orchestration"),
    "docker-compose.yaml": ("yaml", "Docker Compose Orchestration")
}

class MicroserviceInfo:
    def __init__(self, name: str, path: Path, detected_languages: Set[str], framework: str):
        self.name = name
        self.path = path
        self.detected_languages = detected_languages
        self.framework = framework
        self.files: List[Path] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "path": str(self.path),
            "languages": list(self.detected_languages),
            "framework": self.framework,
            "total_files": len(self.files)
        }

class ServiceDiscovery:
    """
    Descubre servicios recorriendo el árbol de directorios a partir de la raíz del proyecto.
    """
    def __init__(self, root_path: str, custom_exclusions: Set[str] = None):
        self.root_path = Path(root_path).resolve()
        self.exclusions = EXCLUDED_DIRS.union(custom_exclusions or set())

    def discover_services(self) -> List[MicroserviceInfo]:
        if not self.root_path.exists():
            raise FileNotFoundError(f"La ruta del proyecto no existe: {self.root_path}")

        services: Dict[str, MicroserviceInfo] = {}

        # 1. Comprobar si subdirectorios directos o de nivel 2 contienen manifiestos de servicio
        for current_root, dirs, files in os.walk(self.root_path):
            current_path = Path(current_root)
            # Filtrar carpetas excluidas en sitio
            dirs[:] = [d for d in dirs if d not in self.exclusions]

            # Si encontramos manifiestos en esta carpeta
            found_manifests = [f for f in files if f in MANIFEST_INDICATORS]
            if found_manifests and current_path != self.root_path:
                rel_parts = current_path.relative_to(self.root_path).parts
                service_name = rel_parts[0]
                svc_path = self.root_path / service_name

                if service_name not in services:
                    primary_manifest = found_manifests[0]
                    lang, framework = MANIFEST_INDICATORS[primary_manifest]
                    services[service_name] = MicroserviceInfo(
                        name=service_name,
                        path=svc_path,
                        detected_languages={lang},
                        framework=framework
                    )
                else:
                    for m in found_manifests:
                        lang, _ = MANIFEST_INDICATORS[m]
                        services[service_name].detected_languages.add(lang)

        # 2. Si no se descubrieron subdirectorios como servicios pero la raíz tiene código/manifiestos
        if not services:
            root_manifests = [f for f in os.listdir(self.root_path) if f in MANIFEST_INDICATORS]
            lang = "python"
            framework = "Monolito / Servicio Único"
            if root_manifests:
                lang, framework = MANIFEST_INDICATORS[root_manifests[0]]
            services["root-service"] = MicroserviceInfo(
                name="root-service",
                path=self.root_path,
                detected_languages={lang},
                framework=framework
            )

        # 3. Asignar archivos de código fuente y configuración a cada servicio
        for svc_name, svc in services.items():
            scan_dir = svc.path if svc.path.exists() else self.root_path
            for cur_root, dirs, files in os.walk(scan_dir):
                dirs[:] = [d for d in dirs if d not in self.exclusions]
                for file_name in files:
                    fp = Path(cur_root) / file_name
                    ext = fp.suffix.lower()
                    if ext in {".py", ".js", ".mjs", ".ts", ".yml", ".yaml", ".properties"} or file_name in {"Dockerfile", "docker-compose.yml"}:
                        svc.files.append(fp)
                        if ext == ".py":
                            svc.detected_languages.add("python")
                        elif ext in {".js", ".mjs"}:
                            svc.detected_languages.add("javascript")
                        elif ext == ".ts":
                            svc.detected_languages.add("typescript")
                        elif ext in {".yml", ".yaml"}:
                            svc.detected_languages.add("yaml")
                        elif file_name == "Dockerfile":
                            svc.detected_languages.add("dockerfile")

        return list(services.values())
