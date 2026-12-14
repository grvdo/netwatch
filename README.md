# netwatch

A veces ves una conexión abierta y solo quieres saber qué programa la tiene y a dónde apunta. netwatch cruza los sockets de Windows con sus procesos y pone primero las conexiones que merecen una mirada. No captura paquetes ni decide por ti qué bloquear.

## Por dentro

`psutil` lee los sockets TCP y UDP y sus PID. netwatch busca la ruta del ejecutable, calcula su SHA-256 y, si puede, consulta su firma Authenticode. El analizador puntúa señales como un binario en `Temp` o un socket que sigue apareciendo en varios sondeos. Si ya tienes Sysmon con el evento 3 habilitado, también muestra destinos vistos en el registro: compartir una IP no demuestra que se trate de la misma conexión. Una alerta no confirma que haya malware.

## Instalar

Para el monitoreo real necesitas Windows 10 u 11, Windows PowerShell y Python 3.11 o posterior. Git es necesario para clonar, pero no si descargas y descomprimes el ZIP. No necesitas Sysmon, claves ni un archivo `.env` para empezar. La demo de un solo sondeo también funciona en Linux y macOS.

Si el repositorio ya está publicado en `grvdo/netwatch`, abre PowerShell y clónalo:

```powershell
git clone https://github.com/grvdo/netwatch.git
cd netwatch
```

Si tienes el ZIP, descomprímelo y abre una terminal en la carpeta que contiene `pyproject.toml`. Desde ahí:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\netwatch.exe --once --simulate
```

En Linux o macOS, para probar la demo sin Windows:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/netwatch --once --simulate
```

## Usar

Si el entorno virtual no está activado, usa la ruta completa al comando como en el paso anterior. La demo trae conexiones y alertas de ejemplo; no son datos de tu equipo.

```powershell
netwatch --once --simulate
netwatch --json --simulate --external-only
netwatch --once --no-sysmon
netwatch --external-only --interval 2
```

`--json` implica `--once` y escribe un objeto JSON por línea. En un sondeo, `0` significa que no hubo alertas críticas, `2` que hubo al menos una y `1` que falló la ejecución. La demo devuelve `2` a propósito. Los errores de argumentos también devuelven `2`, con un mensaje en stderr.

En el monitor en vivo, `1`–`9` abre el detalle de una fila, `e` alterna el filtro de IP públicas, `p` pausa, `h` muestra la ayuda y `q` sale. Si una ruta o una firma no es accesible, aparece como desconocida.

El firewall es de solo lectura por defecto. Para cambiar reglas, inicia una sesión elevada con `netwatch --enable-firewall`: `b` propone bloquear el ejecutable y `i` la IP remota; ambos piden `y` para confirmar. `x` propone quitar las reglas con prefijo `Netwatch_Block_`. Las reglas de instalaciones anteriores quedan intactas; si ya no las necesitas, revísalas en el Firewall de Windows. `--simulate` y `--dry-run` no pueden crear ni quitar reglas.

## Estructura

```text
netwatch/
├── src/netwatch/        # CLI, recolector, reglas, UI e integración con Windows
├── tests/               # unitarias y pruebas de CLI con datos simulados
├── .github/workflows/   # verificación en Windows y Linux
├── pyproject.toml       # paquete, dependencias y herramientas
├── README.md
├── .gitignore
└── LICENSE
```

Para trabajar en el código, instala el extra `dev` desde el mismo entorno virtual:

```sh
python -m pip install -e ".[dev]"
python -m pytest
python -m mypy
```

Licencia [MIT](LICENSE).
