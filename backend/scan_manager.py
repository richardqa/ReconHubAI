
import ipaddress
import json
import os
import subprocess
import threading
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
LIVE_SCAN_DIR = BASE_DIR / "scans" / "live"

SCAN_TIMEOUT = 180
NMAP_EXECUTABLE = "nmap"

SCAN_LOCK = threading.Lock()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def validate_target(target_ip: str):
    """Valida IPv4 y exige autorización explícita mediante allowlist."""

    try:
        address = ipaddress.ip_address(target_ip)
    except ValueError:
        raise ValueError("La dirección IP no es válida")

    if address.version != 4:
        raise ValueError("Por ahora solo se admiten direcciones IPv4")

    allowed_targets = {
        item.strip()
        for item in os.getenv("RECON_ALLOWED_TARGETS", "").split(",")
        if item.strip()
    }

    if target_ip not in allowed_targets:
        raise PermissionError(
            "Objetivo no autorizado. Configura RECON_ALLOWED_TARGETS "
            "con las IP de laboratorio autorizadas."
        )

    return str(address)


def scan_target(target_ip: str):
    """Ejecuta Nmap y almacena un XML independiente por escaneo."""

    target_ip = validate_target(target_ip)

    if not SCAN_LOCK.acquire(blocking=False):
        raise RuntimeError("Ya existe otro escaneo en ejecución")

    scan_id = uuid.uuid4().hex[:12]
    xml_file = LIVE_SCAN_DIR / f"scan_{scan_id}.xml"
    metadata_file = LIVE_SCAN_DIR / f"scan_{scan_id}.json"

    started_at = utc_now()
    start_time = time.monotonic()

    try:
        LIVE_SCAN_DIR.mkdir(parents=True, exist_ok=True)

        command = [
            "/usr/bin/sudo",
            "-k",
            "-n",
            "/usr/bin/nmap",
            "--datadir", "/usr/share/nmap",
            "-sV",
            "-O",
            "-T4",
            "--top-ports", "1000",
            "-oX", "-",
            target_ip
        ]
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT,
            check=False
        )

        if result.returncode != 0:
            raise RuntimeError(
                f"Nmap terminó con código {result.returncode}: "
                f"{result.stderr[-1000:]}"
            )

        # Validar que Nmap generó contenido XML.
        if not result.stdout.strip():
            raise RuntimeError("Nmap no generó contenido XML")

        # Guardar el XML sin privilegios de root.
        xml_file.write_text(
            result.stdout,
            encoding="utf-8"
        )

        if not xml_file.exists() or xml_file.stat().st_size == 0:
            raise RuntimeError("Nmap no generó un XML válido")

        import xml.etree.ElementTree as ET
        ET.parse(xml_file)

        finished_at = utc_now()
        elapsed = round(time.monotonic() - start_time, 2)

        metadata = {
            "scan_id": scan_id,
            "ip": target_ip,
            "status": "completed",
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_seconds": elapsed,
            "xml_file": str(xml_file.relative_to(BASE_DIR))
        }

        metadata_file.write_text(
            json.dumps(metadata, indent=4),
            encoding="utf-8"
        )

        return metadata

    except subprocess.TimeoutExpired:
        xml_file.unlink(missing_ok=True)
        raise RuntimeError(
            f"El escaneo superó el límite de {SCAN_TIMEOUT} segundos"
        )

    except Exception:
        xml_file.unlink(missing_ok=True)
        raise

    finally:
        SCAN_LOCK.release()


def list_scans():
    """Devuelve los escaneos registrados."""

    LIVE_SCAN_DIR.mkdir(parents=True, exist_ok=True)

    scans = []

    for metadata_file in LIVE_SCAN_DIR.glob("scan_*.json"):
        try:
            metadata = json.loads(
                metadata_file.read_text(encoding="utf-8")
            )
            scans.append(metadata)
        except (json.JSONDecodeError, OSError):
            continue

    return sorted(
        scans,
        key=lambda item: item.get("started_at", ""),
        reverse=True
    )


def get_scan(scan_id: str):
    """Obtiene un escaneo por su identificador."""

    if not scan_id.isalnum():
        return None

    metadata_file = LIVE_SCAN_DIR / f"scan_{scan_id}.json"

    if not metadata_file.exists():
        return None

    try:
        return json.loads(metadata_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None

