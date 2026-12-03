"""Reglas que traducen comandos del atacante a técnicas de MITRE ATT&CK."""

import re

# (id, nombre, patrón). El orden es el de presentación.
TECNICAS = [
    ("T1082", "Descubrimiento de información del sistema",
     r"\buname\b|/proc/cpuinfo|\blscpu\b|\bfree\b|/etc/os-release|\bnproc\b"),
    ("T1033", "Descubrimiento del propietario o usuario", r"\bwhoami\b|\bid\b|^\s*w\s*$"),
    ("T1057", "Descubrimiento de procesos", r"\bps\b|\btop\b"),
    ("T1016", "Descubrimiento de la configuración de red", r"\bifconfig\b|\bip\s+a(ddr)?\b|\bnetstat\b"),
    ("T1105", "Transferencia de herramientas", r"\bwget\b|\bcurl\b|\btftp\b|\bscp\b"),
    ("T1222.002", "Cambio de permisos de archivos", r"\bchmod\b|\bchattr\b"),
    ("T1059.004", "Ejecución con la shell de Unix", r"(^|[;&|]\s*)\./\S+|\b(ba)?sh\s+\S+\.sh\b|\|\s*(ba)?sh\b"),
    ("T1053.003", "Persistencia con cron", r"\bcrontab\b|/etc/cron"),
    ("T1098.004", "Claves SSH autorizadas", r"authorized_keys"),
    ("T1070.003", "Borrado del historial de comandos", r"\bhistory\s+-c\b|\.bash_history|HISTFILE"),
    ("T1496", "Secuestro de recursos (minería)", r"xmrig|minerd|stratum\+tcp|cryptonight"),
]

_COMPILADAS = [(i, n, re.compile(p, re.IGNORECASE | re.MULTILINE)) for i, n, p in TECNICAS]

FUERZA_BRUTA = ("T1110", "Fuerza bruta")
NOMBRES = {i: n for i, n, _ in TECNICAS} | {FUERZA_BRUTA[0]: FUERZA_BRUTA[1]}


def clasificar(comando: str) -> list[tuple[str, str]]:
    """Técnicas que aparecen en un comando, sin repetir y en el orden de TECNICAS."""
    return [(i, n) for i, n, p in _COMPILADAS if p.search(comando)]


def url_mitre(tecnica: str) -> str:
    return "https://attack.mitre.org/techniques/" + tecnica.replace(".", "/") + "/"
