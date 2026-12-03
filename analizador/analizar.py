"""Lee el log JSON de Cowrie, clasifica la actividad con MITRE ATT&CK y genera un informe HTML.

Uso: python analizar.py <cowrie.json> <salida.html>
"""

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from tecnicas import FUERZA_BRUTA, NOMBRES, clasificar, url_mitre

UMBRAL_FUERZA_BRUTA = 3  # intentos fallidos en una sesión
HUECO_SIMULACION = 60  # segundos sin actividad que separan dos simulaciones


def leer_eventos(ruta: str) -> list[dict]:
    """Eventos válidos del log; las líneas vacías o mal formadas se ignoran."""
    try:
        lineas = Path(ruta).read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []
    eventos = []
    for linea in lineas:
        try:
            evento = json.loads(linea)
        except json.JSONDecodeError:
            continue
        if isinstance(evento, dict) and "eventid" in evento:
            eventos.append(evento)
    return eventos


def _hora(evento: dict) -> str:
    return str(evento.get("timestamp", ""))[11:19]


def texto_descarga(e: dict) -> str:
    """Archivo que el atacante descargó (con URL) o escribió (redirección), con su hash."""
    hash_ = f" (SHA-256 {str(e['shasum'])[:12]}…)" if e.get("shasum") else ""
    if e.get("url"):
        return f"descarga: {e['url']}{hash_}"
    return f"archivo escrito: {e.get('destfile', '?')}{hash_}"


def resumir(eventos: list[dict]) -> dict:
    sesiones: dict[str, dict] = {}
    passwords, usuarios = Counter(), Counter()
    intentos = accesos = comandos = 0

    for e in sorted(eventos, key=lambda e: str(e.get("timestamp", ""))):
        sid = str(e.get("session", "?"))
        s = sesiones.setdefault(sid, {
            "ip": str(e.get("src_ip", "?")), "inicio": str(e.get("timestamp", "")),
            "eventos": [], "fallos": 0, "tecnicas": set(),
        })
        tipo = e["eventid"]

        if tipo in ("cowrie.login.failed", "cowrie.login.success"):
            intentos += 1
            usuario, password = str(e.get("username", "")), str(e.get("password", ""))
            usuarios[usuario] += 1
            passwords[password] += 1
            if tipo == "cowrie.login.failed":
                s["fallos"] += 1
                # Los fallos seguidos se agrupan en una sola línea de la línea temporal.
                previo = s["eventos"][-1] if s["eventos"] else None
                if previo and previo.get("fallos"):
                    previo["fallos"] += 1
                    previo["texto"] = f"{previo['fallos']} intentos de login fallidos"
                else:
                    s["eventos"].append({"hora": _hora(e), "texto": "1 intento de login fallido",
                                         "tecnicas": [], "fallos": 1})
            else:
                accesos += 1
                s["eventos"].append({"hora": _hora(e), "texto": f"acceso como {usuario} / {password}",
                                     "tecnicas": [], "exito": True})

        elif tipo == "cowrie.command.input":
            comandos += 1
            comando = str(e.get("input", ""))
            tecnicas = clasificar(comando)
            s["tecnicas"].update(i for i, _ in tecnicas)
            s["eventos"].append({"hora": _hora(e), "texto": "$ " + comando, "tecnicas": tecnicas})

        elif tipo == "cowrie.session.file_download":
            s["eventos"].append({"hora": _hora(e), "texto": texto_descarga(e), "tecnicas": []})

    por_tecnica = Counter()
    for s in sesiones.values():
        if s["fallos"] >= UMBRAL_FUERZA_BRUTA:
            s["tecnicas"].add(FUERZA_BRUTA[0])
        por_tecnica.update(s["tecnicas"])

    lista = sorted(sesiones.values(), key=lambda s: s["inicio"])
    return {
        "atacantes": len({s["ip"] for s in lista}),
        "intentos": intentos,
        "accesos": accesos,
        "comandos": comandos,
        "top_passwords": passwords.most_common(10),
        "top_usuarios": usuarios.most_common(10),
        "tecnicas": [(i, NOMBRES[i], n) for i, n in por_tecnica.most_common()],
        "sesiones": [{"ip": s["ip"], "inicio": s["inicio"], "eventos": s["eventos"],
                      "tecnicas": sorted(s["tecnicas"])} for s in lista],
    }


def _barras(filas: list[tuple[str, int]], enlaces: dict[str, str] | None = None) -> str:
    if not filas:
        return '<p class="vacio">Sin datos</p>'
    maximo = max(n for _, n in filas)
    html = []
    for etiqueta, n in filas:
        texto = escape(etiqueta) or "<i>(vacío)</i>"
        if enlaces and etiqueta in enlaces:
            texto = f'<a href="{escape(enlaces[etiqueta])}">{texto}</a>'
        html.append(f'<div class="fila"><span class="etq">{texto}</span>'
                    f'<span class="barra"><span style="width:{100 * n / maximo:.0f}%"></span></span>'
                    f'<span class="num">{n}</span></div>')
    return "\n".join(html)


def _chip(tecnica: str) -> str:
    return (f'<a class="chip" href="{url_mitre(tecnica)}" title="{escape(NOMBRES.get(tecnica, ""))}">'
            f'{escape(tecnica)}</a>')


ESTILO = """
:root { --fondo:#0f1419; --panel:#182029; --borde:#263241; --texto:#d7dee6; --tenue:#8b98a8;
        --acento:#4fb3d9; --ok:#e5534b; --fallo:#6b7785; }
* { box-sizing:border-box; }
body { margin:0; padding:32px; background:var(--fondo); color:var(--texto);
       font:15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; max-width:1100px; margin-inline:auto; }
h1 { margin:0 0 4px; font-size:26px; } h2 { font-size:16px; margin:0 0 14px; }
small, .sub { color:var(--tenue); font-weight:normal; }
.aviso { display:inline-block; margin:10px 0 24px; padding:4px 10px; border:1px solid #8a6d1f;
         color:#e3b341; border-radius:6px; font-size:13px; }
.cifras { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:12px; }
.cifra, .panel { background:var(--panel); border:1px solid var(--borde); border-radius:10px; padding:16px; }
.cifra b { display:block; font-size:28px; color:var(--acento); } .cifra span { color:var(--tenue); }
.rejilla { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:12px; }
.ancho { grid-column:1 / -1; }
.ancho .fila { grid-template-columns:minmax(200px,50%) 1fr 40px; }
.fila { display:grid; grid-template-columns:minmax(120px,38%) 1fr 40px; gap:10px; align-items:center; margin:5px 0; }
.etq { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-family:ui-monospace, Consolas, monospace; font-size:13px; }
.barra { background:#0f1419; border-radius:4px; height:12px; }
.barra span { display:block; height:100%; background:var(--acento); border-radius:4px; }
.num { text-align:right; color:var(--tenue); }
a { color:var(--acento); text-decoration:none; } a:hover { text-decoration:underline; }
details { border-top:1px solid var(--borde); padding:10px 0; }
summary { cursor:pointer; }
table { width:100%; border-collapse:collapse; margin-top:8px; }
td { padding:3px 8px; vertical-align:top; } td.hora { color:var(--tenue); width:80px; font-family:ui-monospace, Consolas, monospace; }
code { font-family:ui-monospace, Consolas, monospace; font-size:13px; white-space:pre-wrap; word-break:break-all; }
tr.ok code { color:var(--ok); font-weight:600; } tr.fallo code { color:var(--fallo); }
.chip { display:inline-block; font-size:11px; padding:1px 7px; margin:1px 3px 1px 0; border-radius:10px;
        background:#1f3a4a; color:#9fd8ee; font-family:ui-monospace, Consolas, monospace; }
.vacio { color:var(--tenue); }
footer { margin-top:24px; color:var(--tenue); font-size:12px; }
.estado { margin:-12px 0 16px; font-size:13px; color:var(--tenue); }
.vivo { color:#3fb950; font-weight:600; }
table.sims td { padding:8px; border-top:1px solid var(--borde); vertical-align:middle; }
form { display:inline; }
button { background:var(--acento); color:#0f1419; border:0; border-radius:6px; padding:5px 12px;
         font:inherit; font-size:13px; font-weight:600; cursor:pointer; }
button:hover { filter:brightness(1.15); }
@media (max-width:700px) { .rejilla { grid-template-columns:1fr; } body { padding:16px; } }
"""


def cifras_html(r: dict) -> str:
    return "".join(f'<div class="cifra"><b>{v}</b><span>{k}</span></div>' for k, v in [
        ("atacantes", r["atacantes"]), ("intentos de login", r["intentos"]),
        ("accesos", r["accesos"]), ("comandos", r["comandos"]),
        ("técnicas ATT&amp;CK", len(r["tecnicas"])),
    ])


def tecnicas_html(r: dict) -> str:
    filas = [(f"{i} · {n}", c) for i, n, c in r["tecnicas"]]
    return _barras(filas, {f"{i} · {n}": url_mitre(i) for i, n, _ in r["tecnicas"]})


def cuerpo_html(r: dict) -> str:
    """Cifras, rankings, técnicas y línea temporal: lo común al informe y al panel."""
    if not r["sesiones"]:
        return '<p class="vacio">Sin actividad registrada en el honeypot.</p>'
    else:
        cifras = cifras_html(r)
        sesiones = []
        for s in r["sesiones"]:
            filas = []
            for ev in s["eventos"]:
                clase = "ok" if ev.get("exito") else ("fallo" if ev.get("fallos") else "")
                chips = "".join(_chip(i) for i, _ in ev["tecnicas"])
                filas.append(f'<tr class="{clase}"><td class="hora">{escape(ev["hora"])}</td>'
                             f'<td><code>{escape(ev["texto"])}</code></td><td>{chips}</td></tr>')
            sesiones.append(
                f'<details open><summary><b>{escape(s["ip"])}</b> · {escape(s["inicio"][:19].replace("T", " "))}'
                f' <span class="chips">{"".join(_chip(t) for t in s["tecnicas"])}</span></summary>'
                f'<table>{"".join(filas)}</table></details>')
        return f"""
<section class="cifras">{cifras}</section>
<section class="rejilla">
  <div class="panel"><h2>Contraseñas más probadas</h2>{_barras(r["top_passwords"])}</div>
  <div class="panel"><h2>Usuarios más probados</h2>{_barras(r["top_usuarios"])}</div>
  <div class="panel ancho"><h2>Técnicas MITRE ATT&amp;CK <small>(nº de sesiones)</small></h2>{tecnicas_html(r)}</div>
</section>
<section class="panel"><h2>Línea temporal por sesión</h2>{"".join(sesiones)}</section>"""


def pagina(titulo: str, contenido: str, cabeza_extra: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Honeypot SSH · {escape(titulo)}</title>
<link rel="icon" href="data:,">
<style>{ESTILO}</style>{cabeza_extra}</head>
<body>
<h1>Honeypot SSH · {escape(titulo)}</h1>
{contenido}
<footer>Técnicas según <a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a>.</footer>
</body></html>
"""


AVISO = ('<div class="aviso">Datos simulados: los ataques los genera el simulador del proyecto '
         'en una red Docker aislada.</div>')


def render_html(r: dict, titulo: str = "Informe de actividad", detalle: str = "") -> str:
    generado = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sub = f'<div class="sub">{escape(detalle) + " · " if detalle else ""}Generado a partir del log de Cowrie · {generado}</div>'
    return pagina(titulo, sub + AVISO + cuerpo_html(r))


def _instante(evento: dict) -> datetime | None:
    try:
        return datetime.fromisoformat(str(evento.get("timestamp", "")).replace("Z", "+00:00"))
    except ValueError:
        return None


def segmentar(eventos: list[dict], hueco: int = HUECO_SIMULACION) -> list[dict]:
    """Agrupa las sesiones en simulaciones: más de `hueco` segundos sin actividad abre una nueva.

    Cada simulación: n (desde 1), inicio y fin (ISO sin zona, al segundo), sesiones y eventos.
    """
    sesiones: dict[str, dict] = {}
    for e in eventos:
        t = _instante(e)
        if t is None:
            continue
        s = sesiones.setdefault(str(e.get("session", "?")), {"inicio": t, "fin": t, "eventos": []})
        s["inicio"], s["fin"] = min(s["inicio"], t), max(s["fin"], t)
        s["eventos"].append(e)

    simulaciones: list[dict] = []
    for s in sorted(sesiones.values(), key=lambda s: s["inicio"]):
        actual = simulaciones[-1] if simulaciones else None
        if actual and (s["inicio"] - actual["_fin"]).total_seconds() <= hueco:
            actual["_fin"] = max(actual["_fin"], s["fin"])
            actual["sesiones"] += 1
            actual["eventos"] += s["eventos"]
        else:
            simulaciones.append({"n": len(simulaciones) + 1, "_inicio": s["inicio"], "_fin": s["fin"],
                                  "sesiones": 1, "eventos": list(s["eventos"])})
    for sim in simulaciones:
        sim["inicio"] = sim.pop("_inicio").strftime("%Y-%m-%dT%H:%M:%S")
        sim["fin"] = sim.pop("_fin").strftime("%Y-%m-%dT%H:%M:%S")
    return simulaciones


def nombre_informe(sim: dict) -> str:
    return f"simulacion-{sim['n']}-{sim['inicio'][:10]}-{sim['inicio'][11:13]}{sim['inicio'][14:16]}.html"


def generar_informe(eventos: list[dict], n: int, carpeta: str) -> Path:
    """Escribe el informe de la simulación `n` en `carpeta`. LookupError si no existe."""
    sims = segmentar(eventos)
    if not 1 <= n <= len(sims):
        raise LookupError(f"no existe la simulación {n}")
    sim = sims[n - 1]
    detalle = f"{sim['inicio'].replace('T', ' ')} → {sim['fin'][11:]} UTC · {sim['sesiones']} sesiones"
    ruta = Path(carpeta) / nombre_informe(sim)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(render_html(resumir(sim["eventos"]), f"Simulación {n}", detalle), encoding="utf-8")
    return ruta


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    entrada, salida = sys.argv[1], Path(sys.argv[2])
    eventos = leer_eventos(entrada)
    resumen = resumir(eventos)
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text(render_html(resumen), encoding="utf-8")
    print(f"{len(eventos)} eventos · {resumen['atacantes']} atacantes · "
          f"{len(resumen['tecnicas'])} técnicas → {salida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
