"""Crea una copia de la plantilla Healthcheck v2.0 con el state ya embebido
(datos reales de la API), para abrirla pre-llenada sin usar 'Cargar JSON'."""
import json, os, re

ROOT = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.environ.get(
    "HEALTHCHECK_TEMPLATE",
    os.path.join(ROOT, "healthcheck_template.html"),
)
DATA = os.path.join(ROOT, "out", "healthcheck_autofilled.json")
OUT = os.path.join(ROOT, "out", "healthcheck_prefilled.html")

html = open(TEMPLATE, encoding="utf-8").read()
d = json.load(open(DATA, encoding="utf-8"))

# 1) Reemplazar el state inicial por el state con datos reales.
pat = re.compile(r"let state = MODULES\.map\([^;]*;")
new_state = "let state = " + json.dumps(d["state"], ensure_ascii=False) + ";"
html, n = pat.subn(new_state, html, count=1)
assert n == 1, f"No se encontró el state inicial (n={n})"

# 2) Inyectar los campos de cliente/tenant y recalcular al cargar.
fields = {"inp-customer": d.get("customer", ""), "inp-date": d.get("date", ""),
          "inp-license": d.get("license", ""), "inp-endpoints": d.get("endpoints", ""),
          "inp-tenant": d.get("tenant", ""), "inp-engineer": d.get("engineer", "")}
inject = ("<script>document.addEventListener('DOMContentLoaded',function(){var f="
          + json.dumps(fields, ensure_ascii=False)
          + ";for(var k in f){var el=document.getElementById(k);if(el)el.value=f[k];}"
          "if(typeof buildModules==='function')buildModules();"
          "if(typeof recalc==='function')recalc();});</script>\n</body>")
html = html.replace("</body>", inject, 1)

open(OUT, "w", encoding="utf-8").write(html)
print("✅ Generado:", OUT)
