<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/banner-dark.svg">
  <img src="docs/img/banner-light.svg" width="100%" alt="Honeypot SSH. Ataques simulados, analizados según MITRE ATT&CK">
</picture>

![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)

Un honeypot SSH ([Cowrie](https://github.com/cowrie/cowrie)) en Docker, un simulador de
bots que lo ataca y un panel web que va clasificando en directo lo que hace cada
atacante según MITRE ATT&CK. De cada tanda de ataques se puede sacar un informe.

Todo corre en local: la red del honeypot no tiene salida a internet y el panel solo
escucha en `127.0.0.1`.

![Panel en directo](docs/img/panel-en-vivo.png)

## Por qué

Un honeypot por sí solo apenas da una lista de contraseñas. Lo interesante es lo que
pasa después del login: qué comandos lanza el atacante, en qué orden y qué busca.
Quería un entorno para ver eso y practicar el análisis como se haría en un SOC, sin
exponer nada a internet, así que el tráfico lo genera un simulador.

## Cómo funciona

```mermaid
flowchart LR
    subgraph honeynet["Red honeynet · sin salida a internet"]
        sim["Simulador<br/>3 bots a demanda"] -- "SSH :2222" --> cowrie["Cowrie<br/>10.66.0.10"]
    end
    cowrie -- "cowrie.json<br/>volumen de solo lectura" --> panel["Panel en directo<br/>Python, biblioteca estándar"]
    panel -- "127.0.0.1:8080" --> nav(["Navegador"])
    panel -- "Generar informe" --> inf[("informes/*.html")]
```

- `cowrie/`: configuración de Cowrie, con un nombre de host creíble y credenciales
  débiles para que los bots consigan entrar.
- `simulador/`: bots en Python (Paramiko) que atacan en bucle con seis perfiles:
  fuerza bruta, reconocimiento, dropper, persistencia, minero y uno que encadena todo.
  Cada ataque cambia usuarios, contraseñas, comandos y *banner* SSH.
- `analizador/`: lee el JSON de Cowrie, asigna técnicas ATT&CK a cada comando y sirve
  el panel. Solo usa la biblioteca estándar.
- `tests/`: pruebas con `unittest`.

El panel agrupa los ataques en simulaciones: si pasan más de 60 segundos sin
actividad, lo siguiente cuenta como una simulación nueva.

## Probarlo

Hace falta Docker con Compose v2.

```bash
docker compose up -d --build                 # honeypot + panel en http://127.0.0.1:8080
docker compose up -d --build simulador       # empiezan los ataques
docker compose stop simulador                # se paran
docker compose --profile simulador down -v   # apagarlo todo y borrar los logs
```

El informe de cada simulación se genera desde el propio panel y se guarda en
`informes/`.

Tests: `python -m unittest discover -s tests`

![Informe de una simulación](docs/img/informe-resumen.png)

## Técnicas que detecta

T1110 (fuerza bruta), T1082, T1033, T1057 y T1016 (descubrimiento), T1105 (descarga de
herramientas), T1222.002 (`chmod`), T1059.004 (ejecución por shell), T1053.003 (cron),
T1098.004 (claves SSH), T1070.003 (borrado del historial) y T1496 (minería).

Las reglas están en [`analizador/tecnicas.py`](analizador/tecnicas.py). Son búsquedas
de texto sobre cada comando, así que un atacante que ofusque lo que ejecuta se las
salta.

## Ejemplo: análisis de una sesión

![Línea temporal de la sesión analizada](docs/img/caso-sesion.png)

Es una sesión del perfil que encadena todo:

| Hora (UTC) | Qué hace | Técnica |
|---|---|---|
| 17:13:17 | 9 contraseñas en 9 segundos sobre la misma conexión | T1110 |
| 17:13:26 | Entra como `root` / `admin123` | T1078 |
| 17:13:26 | `uname -a` y cuenta los núcleos | T1082 |
| 17:13:31 | Descarga `.dbus` en `/tmp` con `wget` | T1105 |
| 17:13:32 | `chmod +x` y lo ejecuta | T1222.002, T1059.004 |
| 17:13:35 | Añade su clave a `/root/.ssh/authorized_keys` | T1098.004 |
| 17:13:37 | Cron que relanza `/tmp/.dbus` cada 10 minutos | T1053.003 |
| 17:13:39 | `history -c` | T1070.003 |

Lo que se saca de aquí:

- Es un bot: 22 segundos de principio a fin, un comando cada 1 o 2 segundos, y el
  cliente es `libssh`, no un OpenSSH o un PuTTY.
- Deja dos formas de volver: la clave SSH, que sirve aunque se cambie la contraseña, y
  el cron, que vuelve a lanzar el binario si alguien lo mata.
- El binario se llama `.dbus`: el punto lo oculta de `ls` y el nombre imita un servicio
  del sistema (*masquerading*, T1036.005). Esto no lo marcan las reglas; sale al
  revisarlo a mano, igual que el uso de credenciales válidas (T1078).
- Cuenta los núcleos antes de instalar nada, algo típico de los mineros.

IOC:

```
IP de origen   10.66.0.129 (red del laboratorio)
Cliente SSH    SSH-2.0-libssh_0.9.6
Credencial     root / admin123
URL            http://cdn-update.invalid/bins/x86_64
Archivo        /tmp/.dbus
Cron           */10 * * * * /tmp/.dbus
SHA-256        da713156fbf0e87ec4722d2903514145608b4ceaa89f71eeddfd2f21f074e342
               (lo escrito en authorized_keys)
```

En un servidor real habría que aislarlo, bloquear la IP y el dominio, quitar la clave y
la entrada de cron, guardar una copia del binario antes de borrarlo, cambiar las
credenciales y buscar los mismos IOC en otras máquinas. Para que no se repita: nada de
login de root ni por contraseña en `sshd`, `fail2ban`, `/tmp` con `noexec` y filtrado
del tráfico de salida.

## Seguridad

Un honeypot está hecho para que lo ataquen, así que el repo viene cerrado por defecto:

- La red del honeypot es `internal`, sin salida a internet. Las descargas de los bots
  fallan y solo quedan en el log.
- Cowrie no publica ningún puerto. El panel solo escucha en `127.0.0.1:8080` y comprueba
  las cabeceras `Host` y `Origin` contra DNS rebinding y CSRF.
- Los contenedores van con `cap_drop: ALL`, `no-new-privileges` y sistema de archivos
  de solo lectura donde se puede.
- El panel no tiene acceso a Docker. El simulador se enciende por comando para no tener
  que montar el *socket*.
- Las URL usan el dominio `.invalid`, la clave SSH y la cartera del minero son falsas, y
  la imagen de Cowrie está fijada por *digest*.

Todo lo que aparece en el panel y en los informes son datos simulados. Si se quiere
exponer a internet, mejor en un VPS desechable, con la SSH de administración en otro
puerto y el tráfico de salida bloqueado.

## Licencia

[MIT](LICENSE)
