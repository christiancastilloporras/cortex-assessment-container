#!/usr/bin/env python3
"""
App local del Assessment de Cortex XDR.
Formulario que pide credenciales + consola de progreso en vivo. El backend
(Python, sin CORS) jala los datos del tenant y devuelve el healthcheck lleno.

Uso:  python3 app.py     → abre http://localhost:8765
"""
import os, sys, json, secrets, time, threading, webbrowser, html, re, shutil
import urllib.parse
from subprocess import Popen, PIPE, STDOUT
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from cortex_api import CortexAPIError, post_json, response_error_detail

ROOT = os.path.dirname(os.path.abspath(__file__))
ENV = os.environ.get("CORTEX_ENV_FILE", os.path.join(ROOT, ".env"))
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8765"))
REPORT_TYPES = {
    "corporate": {"filename": "corporate_report.html", "title": "Reporte corporativo"},
    "healthcheck": {"filename": "healthcheck_prefilled.html", "title": "Healthcheck 81 controles"},
}
RUN_ID_PATTERN = re.compile(r"\d{8}-\d{6}-\d{6}-[0-9a-f]{8}\Z")
REPORT_ARCHIVE = os.path.join(ROOT, "out", "reports")
GENERATION_LOCK = threading.Lock()

FORM = """<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Assessment Cortex XDR</title><style>
:root{--bg:#0d1117;--surface:#161b22;--surface2:#1c2333;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--accent:#00c853}
*{box-sizing:border-box;margin:0;padding:0}body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:36px;max-width:560px;width:100%}
.brand{font-size:10px;letter-spacing:3px;text-transform:uppercase;color:var(--text2);font-weight:600}
h1{font-size:22px;margin:6px 0 4px}h1 span{color:var(--accent)}p.sub{color:var(--text2);font-size:13px;margin-bottom:22px}
label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:1px;color:var(--text2);margin:14px 0 5px}
input,select{width:100%;background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:11px 14px;color:var(--text);font-size:14px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
input[type=checkbox]{width:auto;margin-right:8px}
.checklabel{display:flex;align-items:center;text-transform:none;letter-spacing:0;font-size:13px}
button{width:100%;margin-top:24px;background:var(--accent);color:#03210f;border:none;border-radius:8px;padding:13px;font-size:15px;font-weight:700;cursor:pointer}
button:hover{filter:brightness(1.1)}button:disabled{opacity:.5;cursor:wait}
.note{font-size:11px;color:var(--text2);margin-top:16px;line-height:1.6}
.guidelink{display:inline-block;margin-bottom:16px;color:var(--accent);text-decoration:none;font-size:13px;font-weight:600;border:1px solid rgba(0,200,83,.35);border-radius:8px;padding:8px 12px}
.guidelink:hover{background:rgba(0,200,83,.1)}
.guidelinks{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.guidelinks .guidelink{margin-bottom:0}
#console{display:none;margin-top:20px;background:#000;border:1px solid var(--border);border-radius:10px;padding:14px;height:220px;overflow-y:auto;font-family:'SF Mono',Menlo,monospace;font-size:12px;line-height:1.7;color:#3fb950;white-space:pre-wrap}
#console .err{color:#f85149}#console .ok{color:#38ef7d;font-weight:700}#console .dim{color:#8b949e}
</style></head><body>
<div class="card">
  <div class="brand">Palo Alto Networks · Cortex XDR</div>
  <h1>Assessment de <span>Madurez</span></h1>
  <p class="sub">Ingresa las credenciales de API del tenant. Todo se procesa localmente en tu equipo.</p>
  <div class="guidelinks">
    <a href="/guide" class="guidelink">📖 Guía de uso</a>
    <a href="/reports" class="guidelink">📂 Repositorio de reportes</a>
  </div>
  <form id="f">
    <label>URL / FQDN del tenant</label>
    <input name="fqdn" value="__FQDN__" placeholder="https://api-xxx.xdr.us.paloaltonetworks.com" required>
    <label>API Key ID</label>
    <input name="kid" value="__KID__" placeholder="10" required>
    <label>API Key (Advanced)</label>
    <input name="key" type="password" placeholder="Pega la API key (128 caracteres)" required>
    <label>Nombre del cliente</label>
    <input name="customer" placeholder="Empresa S.A. de C.V." required>
    <label>Volumen de recolección</label>
    <select name="collection_cap">
      <option value="10000" selected>Completo: hasta 10,000 registros por colección</option>
      <option value="1000">Rápido: muestra de hasta 1,000 registros por colección</option>
    </select>
    <label class="checklabel"><input name="reuse_cache" type="checkbox" value="1">Reutilizar datos validados del mismo tenant (hasta 24 horas)</label>
    <button type="submit" id="btn">Generar assessment</button>
  </form>
  <div id="console"></div>
  <div class="note">El navegador no puede llamar la API de Cortex directamente (CORS); por eso esta app usa un backend local en tu equipo. La key no se envía a ningún servidor externo.</div>
</div>
<script>
const f=document.getElementById('f'),btn=document.getElementById('btn'),con=document.getElementById('console');
function log(ln){const d=document.createElement('div');
  if(ln.startsWith('ERROR')){d.className='err';}else if(ln.startsWith('✅')){d.className='ok';}else if(ln.startsWith('  ')||ln.startsWith('#')){d.className='dim';}
  d.textContent=ln;con.appendChild(d);con.scrollTop=con.scrollHeight;}
f.addEventListener('submit',async(e)=>{
  e.preventDefault();btn.disabled=true;con.style.display='block';con.innerHTML='';log('$ iniciando assessment…');
  try{
    const r=await fetch('/generate',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(new FormData(f))});
    const reader=r.body.getReader(),dec=new TextDecoder();let buf='';
    const handle=(ln)=>{if(!ln)return;if(ln.startsWith('@@DONE:')&&ln.endsWith('@@')){const id=ln.slice(7,-2);log('✅ Abriendo el repositorio de reportes…');setTimeout(()=>location.href='/reports?run='+encodeURIComponent(id)+'&report=corporate',600);return;}log(ln);};
    while(true){const {done,value}=await reader.read();if(done)break;buf+=dec.decode(value,{stream:true});
      let parts=buf.split('\\n');buf=parts.pop();for(const p of parts)handle(p);}
    handle(buf);
    if(con.querySelector('.err'))btn.disabled=false;
  }catch(err){log('ERROR Se interrumpió la conexión con la aplicación: '+err.message+'. Revisa la consola del contenedor con docker compose logs -f.');btn.disabled=false;}
});
</script></body></html>"""

GUIDE = """<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Guía de uso — Assessment Cortex XDR</title><style>
:root{--bg:#0d1117;--surface:#161b22;--surface2:#1c2333;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--accent:#00c853}
*{box-sizing:border-box;margin:0;padding:0}body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;padding:0 0 60px}
.cover{background:linear-gradient(135deg,#0c1425,#1a2f52);padding:40px 0;border-bottom:2px solid var(--accent);margin-bottom:28px}
.wrap{max-width:900px;margin:0 auto;padding:0 28px}
.brand{font-size:11px;letter-spacing:4px;text-transform:uppercase;color:var(--accent);font-weight:700}
h1{font-size:28px;font-weight:900;margin:8px 0 4px}.sub{color:var(--text2);font-size:14px}
.back{display:inline-block;margin-top:14px;color:var(--accent);text-decoration:none;font-size:13px;font-weight:600;border:1px solid rgba(0,200,83,.35);border-radius:8px;padding:8px 14px}
.back:hover{background:rgba(0,200,83,.1)}
h2{font-size:19px;margin:30px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--border)}h2 .n{color:var(--accent);margin-right:8px;font-weight:900}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px 24px;margin-bottom:16px}
ol,ul{margin:6px 0 6px 22px}li{margin:7px 0}
.step{display:flex;gap:14px;align-items:flex-start;margin-bottom:14px}
.step .no{flex-shrink:0;width:30px;height:30px;border-radius:50%;background:var(--accent);color:#03210f;font-weight:800;display:flex;align-items:center;justify-content:center}
.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;margin-top:6px}
.tile{background:var(--surface2);border-radius:10px;padding:16px}.tile h4{color:var(--accent);font-size:14px;margin-bottom:6px}.tile p{font-size:12.5px;color:var(--text2)}
.tag{display:inline-block;background:rgba(0,200,83,.15);color:var(--accent);border-radius:6px;padding:2px 8px;font-size:11px;font-weight:700;margin-right:6px}
.note{background:rgba(210,153,34,.1);border:1px solid rgba(210,153,34,.3);border-radius:8px;padding:12px 16px;font-size:12.5px;color:#e3c37a;margin-top:8px}
</style></head><body>
<div class="cover"><div class="wrap">
  <div class="brand">Palo Alto Networks · Cortex XDR</div>
  <h1>Guía de uso</h1>
  <div class="sub">Cómo funciona el assessment de madurez y qué vas a poder hacer y ver</div>
  <a class="back" href="/">← Volver al inicio</a>
</div></div>
<div class="wrap">

<h2><span class="n">¿Qué es?</span></h2>
<div class="card">Es una herramienta que se conecta a la <b>API de tu tenant de Cortex XDR</b>, jala datos reales (endpoints, incidentes, alertas, versiones, políticas asignadas) y genera automáticamente un <b>assessment de madurez</b> alineado a las mejores prácticas de Palo Alto Networks. Sirve para evaluar clientes distintos: solo cambias las credenciales. Todo se procesa <b>localmente en tu equipo</b>; la API key no se envía a ningún servidor externo.</div>

<h2><span class="n">01</span>Cómo usarla</h2>
<div class="card">
  <div class="step"><div class="no">1</div><div><b>Ingresa las credenciales</b> del tenant: URL/FQDN, API Key ID, API Key (Advanced) y el nombre del cliente.</div></div>
  <div class="step"><div class="no">2</div><div>Clic en <b>Generar assessment</b>. Verás una <b>consola de progreso en vivo</b> (conexión, cuántos endpoints/incidentes/alertas jala, generación).</div></div>
  <div class="step"><div class="no">3</div><div>Al terminar, se abre el <b>repositorio de reportes</b> con el informe corporativo dentro de la app. Puedes cambiar al healthcheck o volver a abrir evaluaciones anteriores desde la lista.</div></div>
  <div class="note">¿No tienes las credenciales? En la consola de Cortex: <b>Settings ⚙ → Configurations → Integrations → API Keys → New Key</b> (Security Level: Advanced, Role con permisos de lectura). Copia la <b>Key</b> y su <b>ID</b>.</div>
</div>

<h2><span class="n">02</span>Qué vas a poder ver</h2>
<div class="card">
  <div class="grid">
    <div class="tile"><h4>Reporte corporativo</h4><p>Resumen ejecutivo con gauge de madurez, riesgos priorizados, salud de agentes, incidentes y MTTR, prevención, telemetría multi-fuente, MITRE ATT&CK, ruido de alertas, adopción de licencias, NIST CSF y roadmap de remediación con uplift proyectado. Incluye botón <b>Imprimir/PDF</b>.</p></div>
    <div class="tile"><h4>Healthcheck 81 controles</h4><p>Tu plantilla interactiva pre-llenada con los datos que la API puede determinar (score + comentario), y el resto listo para completar a mano, con dashboard ejecutivo.</p></div>
    <div class="tile"><h4>Repositorio de reportes</h4><p>Conserva cada evaluación con sus reportes corporativo y healthcheck. Selecciona una evaluación anterior para volver a abrir sus resultados.</p></div>
  </div>
</div>

<h2><span class="n">03</span>Qué mide (madurez)</h2>
<div class="card">
  <span class="tag">Cobertura</span> agentes conectados, protegidos, versión y content al día.<br><br>
  <span class="tag">Respuesta</span> incidentes resueltos, críticos abiertos, asignación y MTTR.<br><br>
  <span class="tag">Prevención</span> % de acciones en modo bloqueo (vs solo detección) y alertas críticas.<br><br>
  <span class="tag">Telemetría</span> qué fuentes ingieren datos (endpoints, NGFW, cloud, identidad…).<br><br>
  <span class="tag">Automatización</span> scripts, aislamiento, higiene operativa.
</div>

<h2><span class="n">04</span>Qué puedes hacer</h2>
<div class="card"><ul>
  <li><b>Exportar a PDF</b> el reporte corporativo (botón Imprimir/PDF) para entregarlo al cliente.</li>
  <li><b>Evaluar varios clientes</b>: repite con otras credenciales; cada uno genera su reporte.</li>
  <li><b>Consultar evaluaciones anteriores</b> desde el repositorio de reportes.</li>
  <li><b>Completar el checklist de 81 controles</b> sobre lo que la API no puede ver (config de consola).</li>
</ul></div>

<h2><span class="n">Notas</span></h2>
<div class="card" style="font-size:12.5px;color:var(--text2)">
  El navegador no puede llamar la API de Cortex directamente (CORS); por eso la app usa un backend local en tu máquina.
  La API pública no expone el toggle interno exacto de cada perfil/exclusión; esas áreas se evalúan por su efecto observable (estado por módulo, telemetría, prevención).
  Rota la API key cuando termines si la compartiste.
</div>
<a class="back" href="/">← Volver al inicio</a>
</div></body></html>"""

REPORT_LIBRARY = """<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Repositorio de reportes — Cortex XDR</title><style>
:root{--bg:#0d1117;--surface:#161b22;--surface2:#1c2333;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--accent:#00c853}
*{box-sizing:border-box;margin:0;padding:0}body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
.top{height:74px;padding:14px 22px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);background:var(--surface)}
.brand{font-size:10px;letter-spacing:2px;text-transform:uppercase;color:var(--text2);font-weight:700}
h1{font-size:19px;margin-top:3px}.actions{display:flex;gap:8px}.actions a{color:var(--accent);text-decoration:none;font-size:13px;border:1px solid rgba(0,200,83,.35);border-radius:7px;padding:8px 11px}
.layout{display:grid;grid-template-columns:310px minmax(0,1fr);height:calc(100vh - 74px)}
aside{overflow:auto;border-right:1px solid var(--border);padding:16px}
.intro{color:var(--text2);font-size:12px;line-height:1.5;margin:0 0 16px}
.run{margin:0 0 14px}.run-head{font-size:12px;font-weight:700;margin-bottom:7px}.run-date{font-size:11px;color:var(--text2);font-weight:400;margin-top:2px}
.report-choice{width:100%;text-align:left;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px 11px;margin:4px 0;cursor:pointer}
.report-choice:hover,.report-choice.active{border-color:var(--accent);background:var(--surface2)}
.report-choice strong{display:block;font-size:12px}.report-choice span{display:block;color:var(--text2);font-size:11px;margin-top:3px}
main{min-width:0;padding:14px;background:#090c10}.viewer{width:100%;height:100%;border:1px solid var(--border);border-radius:8px;background:white}
#empty[hidden],#viewer[hidden]{display:none}
.empty{height:100%;display:flex;align-items:center;justify-content:center;text-align:center;color:var(--text2);padding:30px}
.empty h2{color:var(--text);font-size:20px;margin-bottom:8px}.empty p{font-size:13px;line-height:1.6}.empty a{display:inline-block;margin-top:16px;color:var(--accent);text-decoration:none;border:1px solid rgba(0,200,83,.35);border-radius:7px;padding:9px 13px}
@media(max-width:760px){.top{height:auto;align-items:flex-start;gap:12px;flex-direction:column}.layout{height:auto;min-height:calc(100vh - 110px);grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--border);max-height:34vh}main{height:70vh}.actions{flex-wrap:wrap}}
</style></head><body>
<header class="top"><div><div class="brand">Palo Alto Networks · Cortex XDR</div><h1>Repositorio de reportes</h1></div>
<nav class="actions"><a href="/">Nuevo assessment</a><a href="/guide">Guía de uso</a></nav></header>
<div class="layout"><aside><p class="intro">Selecciona una evaluación y un reporte. Se abrirá aquí mismo; las evaluaciones anteriores se conservan en el volumen de reportes.</p>
<div id="report-list">__REPORT_LIST__</div></aside>
<main><div id="empty" class="empty"><div><h2>No hay reportes todavía</h2><p>Genera un assessment para crear y consultar reportes desde aquí.</p><a href="/">Generar assessment</a></div></div>
<iframe id="viewer" class="viewer" title="Vista del reporte" hidden></iframe></main></div>
<script>
const choices=[...document.querySelectorAll('.report-choice')],frame=document.getElementById('viewer'),empty=document.getElementById('empty');
function selectReport(choice,updateUrl){if(!choice)return;choices.forEach(x=>x.classList.toggle('active',x===choice));frame.src=choice.dataset.src;frame.hidden=false;empty.hidden=true;frame.title=choice.dataset.title;
  if(updateUrl){const q=new URLSearchParams({run:choice.dataset.run,report:choice.dataset.report});history.replaceState(null,'','/reports?'+q.toString());}}
const params=new URLSearchParams(location.search);
const initial=choices.find(x=>x.dataset.run===params.get('run')&&x.dataset.report===params.get('report'))||choices[0];
choices.forEach(x=>x.addEventListener('click',()=>selectReport(x,true)));
selectReport(initial,false);
</script></body></html>"""

def archive_reports(customer):
    source_dir = os.path.join(ROOT, "out")
    missing = [
        details["filename"] for details in REPORT_TYPES.values()
        if not os.path.isfile(os.path.join(source_dir, details["filename"]))
    ]
    if missing:
        raise FileNotFoundError("No se generaron todos los reportes: " + ", ".join(missing))

    os.makedirs(REPORT_ARCHIVE, exist_ok=True)
    created = datetime.now().astimezone()
    run_id = created.strftime("%Y%m%d-%H%M%S-%f") + "-" + secrets.token_hex(4)
    staging_dir = os.path.join(REPORT_ARCHIVE, "." + run_id + ".tmp")
    archive_dir = os.path.join(REPORT_ARCHIVE, run_id)
    os.makedirs(staging_dir)
    try:
        for details in REPORT_TYPES.values():
            filename = details["filename"]
            shutil.copy2(os.path.join(source_dir, filename), os.path.join(staging_dir, filename))
        with open(os.path.join(staging_dir, "metadata.json"), "w", encoding="utf-8") as f:
            json.dump(
                {"customer": customer, "created_at": created.strftime("%Y-%m-%d %H:%M:%S")},
                f,
                ensure_ascii=False,
            )
        os.replace(staging_dir, archive_dir)
    finally:
        if os.path.isdir(staging_dir):
            shutil.rmtree(staging_dir)
    return run_id

def report_path(run_id, report_type):
    details = REPORT_TYPES.get(report_type)
    if not details:
        return None
    if run_id == "current":
        report_dir = os.path.join(ROOT, "out")
    elif RUN_ID_PATTERN.fullmatch(run_id):
        report_dir = os.path.join(REPORT_ARCHIVE, run_id)
    else:
        return None
    root = os.path.realpath(report_dir)
    path = os.path.realpath(os.path.join(root, details["filename"]))
    if os.path.commonpath((root, path)) != root:
        return None
    return path

def list_report_runs():
    runs = []
    if os.path.isdir(REPORT_ARCHIVE):
        for run_id in sorted(os.listdir(REPORT_ARCHIVE), reverse=True):
            if not RUN_ID_PATTERN.fullmatch(run_id):
                continue
            run_dir = os.path.join(REPORT_ARCHIVE, run_id)
            metadata_path = os.path.join(run_dir, "metadata.json")
            try:
                with open(metadata_path, encoding="utf-8") as f:
                    metadata = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                print(f"ERROR No se pudo leer metadata de {run_id}: {e}")
                continue
            if not isinstance(metadata, dict) or not isinstance(metadata.get("customer"), str):
                print(f"ERROR Metadata inválida para el reporte {run_id}.")
                continue
            available = [
                key for key in REPORT_TYPES
                if os.path.isfile(report_path(run_id, key))
            ]
            if available:
                runs.append({
                    "id": run_id,
                    "customer": metadata["customer"],
                    "created_at": str(metadata.get("created_at", "")),
                    "reports": available,
                })

    if not runs:
        current_reports = [
            key for key in REPORT_TYPES
            if os.path.isfile(report_path("current", key))
        ]
        if current_reports:
            modified = max(
                os.path.getmtime(report_path("current", key))
                for key in current_reports
            )
            runs.append({
                "id": "current",
                "customer": "Reportes actuales",
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(modified)),
                "reports": current_reports,
            })
    return runs

def render_report_library():
    entries = []
    for run in list_report_runs():
        entries.append(
            '<section class="run"><div class="run-head">'
            + html.escape(run["customer"])
            + '<div class="run-date">'
            + html.escape(run["created_at"])
            + "</div></div>"
        )
        for report_type in run["reports"]:
            details = REPORT_TYPES[report_type]
            entries.append(
                '<button class="report-choice" type="button"'
                f' data-run="{html.escape(run["id"], quote=True)}"'
                f' data-report="{html.escape(report_type, quote=True)}"'
                f' data-src="/reports/view/{html.escape(run["id"], quote=True)}/{html.escape(report_type, quote=True)}"'
                f' data-title="{html.escape(details["title"], quote=True)}">'
                f'<strong>{html.escape(details["title"])}</strong>'
                "<span>Abrir en este panel</span></button>"
            )
        entries.append("</section>")
    return REPORT_LIBRARY.replace("__REPORT_LIST__", "".join(entries))

def read_env():
    d = {}
    if os.path.exists(ENV):
        for l in open(ENV):
            l = l.strip()
            if l and "=" in l and not l.startswith("#"):
                k, v = l.split("=", 1); d[k.strip()] = v.strip()
    return d

def test_conn(base, kid, key, logger=None):
    try:
        options = {"timeout": 30}
        if logger is not None:
            options["logger"] = logger
        status, response = post_json(
            base,
            kid,
            key,
            "/public_api/v1/endpoints/get_endpoints/",
            {"request_data": {}},
            **options,
        )
    except CortexAPIError as error:
        return False, str(error)
    if status == 200:
        return True, ""
    if status in (401, 403):
        return False, f"No autorizado (HTTP {status}). Revisa ID, key completa (128 chars) y rol/IP."
    return False, f"Cortex API devolvió HTTP {status}: {response_error_detail(response)}"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        print(f"[http] {self.address_string()} {a[0] % a[1:]}", flush=True)

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        request = urllib.parse.urlsplit(self.path)
        path = request.path
        if path in ("/", "/index.html"):
            cur = read_env()
            self._send(200, FORM.replace("__FQDN__", cur.get("CORTEX_FQDN", "")).replace("__KID__", cur.get("CORTEX_API_KEY_ID", "")))
        elif path == "/guide":
            self._send(200, GUIDE)
        elif path in ("/reports", "/result"):
            self._send(200, render_report_library())
        elif path.startswith("/reports/view/"):
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                self._send(404, "not found"); return
            report_file = report_path(parts[2], parts[3])
            if report_file and os.path.isfile(report_file):
                with open(report_file, encoding="utf-8") as f:
                    self._send(200, f.read())
            else:
                self._send(404, "Reporte no encontrado.")
        elif path in ("/corporate", "/healthcheck", "/fleet"):
            fmap = {"/corporate": "corporate_report.html", "/healthcheck": "healthcheck_prefilled.html", "/fleet": "fleet.html"}
            report_file = os.path.join(ROOT, "out", fmap[path])
            if os.path.isfile(report_file):
                with open(report_file, encoding="utf-8") as f:
                    self._send(200, f.read())
            else:
                self._send(404, "Aún no se ha generado esta vista.")
        else:
            self._send(404, "not found")

    def do_POST(self):
        if self.path != "/generate":
            self._send(404, "not found"); return
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        g = lambda k: (form.get(k, [""])[0]).strip()
        fqdn, kid, key, customer = g("fqdn"), g("kid"), g("key"), g("customer")
        collection_cap = g("collection_cap") or "10000"
        reuse_cache = g("reuse_cache") == "1"

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        client_connected = True

        def emit(line):
            nonlocal client_connected
            print(f"[assessment] {line}", flush=True)
            if not client_connected:
                return
            try:
                self.wfile.write((line + "\n").encode()); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                client_connected = False
                print(
                    "[assessment] Browser progress stream disconnected; "
                    "continuing and logging to container console.",
                    flush=True,
                )

        if not (fqdn and kid and key):
            emit("ERROR Faltan datos (URL, ID o Key)."); return
        if collection_cap not in ("1000", "10000"):
            emit("ERROR El volumen de recolección debe ser 1,000 o 10,000 registros."); return
        if not GENERATION_LOCK.acquire(blocking=False):
            emit("ERROR Ya hay un assessment en proceso. Intenta de nuevo cuando termine.")
            return
        assessment_started = time.monotonic()
        try:
            emit("Conectando al tenant…")
            ok, err = test_conn(
                fqdn,
                kid,
                key,
                logger=lambda message: emit("[Cortex API] " + message),
            )
            if not ok:
                emit("ERROR " + err); return
            emit("✅ Conexión OK.")
            try:
                with open(ENV, "w") as fp:
                    fp.write(f"CORTEX_API_KEY={key}\nCORTEX_API_KEY_ID={kid}\nCORTEX_FQDN={fqdn}\n")
            except OSError as error:
                emit(f"ERROR No se pudieron guardar las credenciales: {error}")
                return
            env = os.environ.copy()
            env["CLIENTE"] = customer or "Cliente"
            env["ASSESSMENT_CAP"] = collection_cap
            steps = ["corporate_report.py", "generate_healthcheck_json.py", "inject_prefilled.py"]
            for index, script in enumerate(steps):
                e2 = dict(env)
                if reuse_cache or index > 0:
                    e2["USE_CACHE"] = "1"
                else:
                    e2.pop("USE_CACHE", None)
                emit(f"$ {script}")
                script_started = time.monotonic()
                try:
                    p = Popen([sys.executable, script], cwd=ROOT, env=e2, stdout=PIPE, stderr=STDOUT, text=True, bufsize=1)
                except OSError as error:
                    emit(f"ERROR No se pudo iniciar {script}: {error}")
                    return
                for line in p.stdout:
                    emit(line.rstrip())
                p.wait()
                if p.returncode != 0:
                    emit(
                        f"ERROR fallo en {script} (exit code {p.returncode}) "
                        f"después de {time.monotonic() - script_started:.2f}s"
                    ); return
                emit(f"Completed {script} in {time.monotonic() - script_started:.2f}s.")
            try:
                run_id = archive_reports(customer or "Cliente")
            except OSError as e:
                emit("ERROR No se pudo guardar el assessment en el repositorio de reportes: " + str(e))
                return
            emit(f"Assessment completed in {time.monotonic() - assessment_started:.2f}s.")
            emit(f"@@DONE:{run_id}@@")
        finally:
            GENERATION_LOCK.release()

if __name__ == "__main__":
    url = f"http://localhost:{PORT}"
    print(
        f"\n=== App Assessment Cortex XDR ===\n"
        f"Build: {os.environ.get('BUILD_REVISION', 'unknown')}\n"
        f"Abre: {url}\n(Ctrl+C para detener)\n"
    )
    if os.environ.get("OPEN_BROWSER", "1") != "0":
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
