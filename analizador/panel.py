"""Panel web en vivo del honeypot.

Lee el log de Cowrie en cada petición, muestra la actividad en directo y genera un
informe HTML por simulación. Solo biblioteca estándar.

Variables de entorno: LOG (cowrie.json), INFORMES (carpeta de salida), PUERTO.
"""

import os
import re
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from analizar import (
    AVISO, HUECO_SIMULACION, _instante, cifras_html, generar_informe, leer_eventos,
    nombre_informe, pagina, resumir, segmentar, tecnicas_html, texto_descarga,
)
from tecnicas import clasificar, url_mitre

LOG = os.environ.get("LOG", "/logs/cowrie.json")
INFORMES = Path(os.environ.get("INFORMES", "/informes"))
PUERTO = int(os.environ.get("PUERTO", "8080"))

NOMBRE_VALIDO = re.compile(r"simulacion-\d+-\d{4}-\d{2}-\d{2}-\d{4}\.html")
ULTIMOS = 15  # eventos en el feed en directo

REFRESCO = """
<script>
setInterval(async () => {
  try {
    const r = await fetch("/fragmento");
    if (r.ok) document.getElementById("vivo").innerHTML = await r.text();
  } catch (e) { /* el panel se recupera en el siguiente ciclo */ }
}, 3000);
</script>"""


HOSTS_LOCALES = ("127.0.0.1", "localhost", "[::1]")


def peticion_permitida(host: str | None, origen: str | None) -> bool:
    """Solo peticiones dirigidas a este equipo (contra DNS rebinding) y, si el navegador
    indica el origen, que venga del propio panel (contra CSRF)."""
    if not host or host.rsplit(":", 1)[0] not in HOSTS_LOCALES:
        return False
    return origen is None or origen.split("://", 1)[-1] == host


def ruta_informe(carpeta, nombre: str) -> Path | None:
    """Ruta de un informe existente, solo si el nombre tiene el formato exacto."""
    if not NOMBRE_VALIDO.fullmatch(nombre):
        return None
    ruta = Path(carpeta) / nombre
    return ruta if ruta.is_file() else None


def _feed(eventos: list[dict]) -> str:
    interesantes = [e for e in eventos if e["eventid"] in (
        "cowrie.login.success", "cowrie.command.input", "cowrie.session.file_download")]
    interesantes.sort(key=lambda e: str(e.get("timestamp", "")))
    filas = []
    for e in reversed(interesantes[-ULTIMOS:]):
        if e["eventid"] == "cowrie.login.success":
            texto, clase, tecnicas = f"acceso como {e.get('username', '')} / {e.get('password', '')}", "ok", []
        elif e["eventid"] == "cowrie.command.input":
            texto, clase, tecnicas = "$ " + str(e.get("input", "")), "", clasificar(str(e.get("input", "")))
        else:
            texto, clase, tecnicas = texto_descarga(e), "", []
        chips = "".join(f'<a class="chip" href="{url_mitre(i)}">{escape(i)}</a>' for i, _ in tecnicas)
        filas.append(f'<tr class="{clase}"><td class="hora">{escape(str(e.get("timestamp", ""))[11:19])}</td>'
                     f'<td class="hora">{escape(str(e.get("src_ip", "")))}</td>'
                     f'<td><code>{escape(texto)}</code></td><td>{chips}</td></tr>')
    return f"<table>{''.join(filas)}</table>" if filas else '<p class="vacio">Todavía no hay eventos.</p>'


def _simulaciones(sims: list[dict], carpeta: Path, ahora: datetime) -> str:
    if not sims:
        return '<p class="vacio">Enciende el simulador con <code>docker compose up -d simulador</code>.</p>'
    filas = []
    for sim in reversed(sims):
        fin = datetime.fromisoformat(sim["fin"]).replace(tzinfo=timezone.utc)
        en_curso = (ahora - fin).total_seconds() <= HUECO_SIMULACION
        estado = '<span class="vivo">● en curso</span>' if en_curso else "terminada"
        existente = ruta_informe(carpeta, nombre_informe(sim))
        enlace = f' <a href="/informes/{nombre_informe(sim)}">ver informe</a>' if existente else ""
        filas.append(
            f'<tr><td><b>Simulación {sim["n"]}</b></td>'
            f'<td>{escape(sim["inicio"].replace("T", " "))} → {escape(sim["fin"][11:])} UTC</td>'
            f'<td>{sim["sesiones"]} ataques</td><td>{estado}</td>'
            f'<td><form method="post" action="/informes/{sim["n"]}">'
            f'<button>Generar informe</button></form>{enlace}</td></tr>')
    return f'<table class="sims">{"".join(filas)}</table>'


def fragmento(eventos: list[dict], carpeta: Path, ahora: datetime | None = None) -> str:
    """Parte del panel que se refresca cada pocos segundos."""
    ahora = ahora or datetime.now(timezone.utc)
    if not eventos:
        return ('<p class="vacio">Sin actividad en el honeypot todavía. Enciende el simulador con '
                '<code>docker compose up -d simulador</code>.</p>')
    r = resumir(eventos)
    ultimo = max((t for t in map(_instante, eventos) if t), default=None)
    activo = ultimo and (ahora - ultimo).total_seconds() <= 15
    estado = ('<span class="vivo">● recibiendo ataques</span>' if activo
              else '<span class="sub">○ sin actividad reciente</span>')
    return f"""
<div class="estado">{estado} · actualizado {ahora.strftime("%H:%M:%S")} UTC</div>
<section class="cifras">{cifras_html(r)}</section>
<section class="rejilla">
  <div class="panel ancho"><h2>Últimos eventos</h2>{_feed(eventos)}</div>
  <div class="panel ancho"><h2>Técnicas MITRE ATT&amp;CK <small>(nº de sesiones)</small></h2>{tecnicas_html(r)}</div>
  <div class="panel ancho"><h2>Simulaciones</h2>{_simulaciones(segmentar(eventos), carpeta, ahora)}</div>
</section>"""


class Manejador(BaseHTTPRequestHandler):
    def _responder(self, codigo: int, cuerpo: str = "", cabeceras: dict | None = None) -> None:
        datos = cuerpo.encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; "
                                                     "script-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        for k, v in (cabeceras or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(datos)

    def _permitida(self) -> bool:
        if peticion_permitida(self.headers.get("Host"), self.headers.get("Origin")):
            return True
        self._responder(403, "Solo se admiten peticiones locales")
        return False

    def do_GET(self) -> None:
        if not self._permitida():
            return
        if self.path == "/":
            contenido = AVISO + f'<div id="vivo">{fragmento(leer_eventos(LOG), INFORMES)}</div>'
            self._responder(200, pagina("Panel en directo", contenido, REFRESCO))
        elif self.path == "/fragmento":
            self._responder(200, fragmento(leer_eventos(LOG), INFORMES))
        elif self.path.startswith("/informes/") and (ruta := ruta_informe(INFORMES, self.path[10:])):
            self._responder(200, ruta.read_text(encoding="utf-8"))
        else:
            self._responder(404, "No encontrado")

    def do_POST(self) -> None:
        if not self._permitida():
            return
        n = self.path.removeprefix("/informes/")
        if not (self.path.startswith("/informes/") and n.isdigit()):
            return self._responder(404, "No encontrado")
        try:
            ruta = generar_informe(leer_eventos(LOG), int(n), str(INFORMES))
        except LookupError:
            return self._responder(404, "Esa simulación no existe")
        self._responder(303, "", {"Location": f"/informes/{ruta.name}"})

    def log_message(self, formato: str, *args) -> None:
        pass  # sin una línea por cada refresco


if __name__ == "__main__":
    print(f"Panel en http://127.0.0.1:{PUERTO} (log: {LOG}, informes: {INFORMES})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PUERTO), Manejador).serve_forever()
