"""Arabic RTL dark HTML report. Self-contained: no CDN, no external assets."""

from __future__ import annotations

import html
import urllib.parse
from pathlib import Path

from .findings import CONFIDENCE_AR, SEVERITY_AR, SEVERITY_ORDER, Finding
from .util import write_json

CSS = """
:root{
  --bg:#0a0e13; --card:#121a23; --card2:#0f161e; --line:#1e2b38; --text:#e6edf3;
  --muted:#8b98a5; --accent:#4da3ff; --critical:#ff4d5e; --high:#ff8a3d;
  --medium:#ffd166; --low:#4da3ff; --info:#93a1b0;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font-family:"Noto Naskh Arabic","Segoe UI",system-ui,-apple-system,sans-serif;
  line-height:1.7;font-size:16px}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:18px 14px 80px}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;
  border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:18px}
.brand{font-size:22px;font-weight:700;letter-spacing:.5px}
.brand span{color:var(--accent)}
.meta{color:var(--muted);font-size:13px}
h2{font-size:18px;margin:30px 0 12px;border-right:3px solid var(--accent);padding-right:10px}
.hero{background:linear-gradient(135deg,#101923,#0c1218);border:1px solid var(--line);
  border-radius:14px;padding:16px;display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}
.hero div{font-size:14px}
.hero b{display:block;color:var(--muted);font-weight:400;font-size:12px;margin-bottom:2px}
.summary{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));margin-top:14px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;text-align:center}
.stat .n{font-size:26px;font-weight:700;line-height:1.2}
.stat .l{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:12px;overflow:hidden;font-size:14px}
th,td{padding:9px 10px;text-align:right;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--card2);color:var(--muted);font-weight:600;font-size:12px}
tr:last-child td{border-bottom:none}
td code,pre,d.code{direction:ltr;text-align:left;font-family:"JetBrains Mono",ui-monospace,monospace}
pre{background:#070b10;border:1px solid var(--line);border-radius:10px;padding:12px;
  overflow:auto;font-size:12.5px;white-space:pre-wrap;word-break:break-word;max-height:320px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}
.chip{background:var(--card);border:1px solid var(--line);color:var(--text);border-radius:999px;
  padding:6px 14px;font-size:13px;cursor:pointer}
.chip.on{border-color:var(--accent);background:#12293f}
input.search{flex:1;min-width:180px;background:var(--card);border:1px solid var(--line);
  border-radius:999px;padding:8px 14px;color:var(--text);font-size:14px;outline:none}
.finding{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;
  margin-bottom:14px;border-right:4px solid var(--info)}
.finding.critical{border-right-color:var(--critical)}
.finding.high{border-right-color:var(--high)}
.finding.medium{border-right-color:var(--medium)}
.finding.low{border-right-color:var(--low)}
.finding.info{border-right-color:var(--info)}
.fhead{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
.ftitle{font-size:16px;font-weight:700;flex:1;min-width:200px}
.pill{font-size:11px;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.pill.sev-critical{background:rgba(255,77,94,.15);color:var(--critical);border-color:rgba(255,77,94,.4)}
.pill.sev-high{background:rgba(255,138,61,.15);color:var(--high);border-color:rgba(255,138,61,.4)}
.pill.sev-medium{background:rgba(255,209,102,.13);color:var(--medium);border-color:rgba(255,209,102,.35)}
.pill.sev-low{background:rgba(77,163,255,.13);color:var(--low);border-color:rgba(77,163,255,.35)}
.pill.sev-info{background:rgba(147,161,176,.12);color:var(--info);border-color:rgba(147,161,176,.3)}
.fid{font-family:ui-monospace,monospace;font-size:12px;color:var(--muted)}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0;font-size:13px;color:var(--muted)}
.url{direction:ltr;text-align:left;word-break:break-all;font-family:ui-monospace,monospace;font-size:12.5px}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.btn{display:inline-block;background:#12293f;border:1px solid #1d4b74;color:#cfe6ff;
  border-radius:9px;padding:7px 13px;font-size:13px;cursor:pointer}
.btn.primary{background:#12432c;border-color:#1c6b46;color:#c9f5dd}
.btn:hover{filter:brightness(1.15)}
label.lbl{display:block;color:var(--muted);font-size:12px;margin:10px 0 4px}
.note{background:#161109;border:1px solid #3d2f12;color:#e8d9b5;border-radius:12px;
  padding:12px;font-size:13.5px;margin-top:14px}
.ok{color:#5bd39b}.bad{color:#ff7b7b}
.ltr{direction:ltr;text-align:left}
.cmd .btn{padding:4px 12px;font-size:12px;margin-bottom:6px}
.foot{color:var(--muted);font-size:12px;margin-top:34px;border-top:1px solid var(--line);padding-top:14px}
@media print{body{background:#fff;color:#000}.btn,.filters{display:none}}
"""

JS = """
function applyFilters(){
  var active = document.querySelector('.chip.on').dataset.sev;
  var q = (document.getElementById('search').value||'').toLowerCase();
  document.querySelectorAll('.finding').forEach(function(card){
    var sev = card.dataset.sev;
    var text = card.innerText.toLowerCase();
    var okSev = (active === 'all') || (active === sev);
    var okText = !q || text.indexOf(q) !== -1;
    card.style.display = (okSev && okText) ? '' : 'none';
  });
}
document.querySelectorAll('.chip').forEach(function(chip){
  chip.addEventListener('click', function(){
    document.querySelectorAll('.chip').forEach(function(c){c.classList.remove('on');});
    chip.classList.add('on'); applyFilters();
  });
});
function copyCmd(btn){
  var text = btn.parentElement.querySelector('code').innerText;
  if (navigator.clipboard) { navigator.clipboard.writeText(text); }
  var old = btn.innerText; btn.innerText = 'تم النسخ'; setTimeout(function(){btn.innerText = old;}, 1200);
}
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _stat(label: str, value, color: str = "") -> str:
    style = ' style="color:%s"' % color if color else ""
    return '<div class="stat"><div class="n"%s>%s</div><div class="l">%s</div></div>' % (
        style, esc(value), esc(label))


def _sev_pill(sev: str) -> str:
    return '<span class="pill sev-%s">%s</span>' % (esc(sev), esc(SEVERITY_AR.get(sev, sev)))


def _finding_card(f: Finding) -> str:
    conf = CONFIDENCE_AR.get(f.confidence, f.confidence)
    parts = ['<div class="finding %s" data-sev="%s" id="%s">' % (esc(f.severity), esc(f.severity), esc(f.id))]
    parts.append('<div class="fhead"><div class="ftitle">%s</div>%s<span class="pill">%s</span>'
                 '<span class="fid">%s</span></div>'
                 % (esc(f.title), _sev_pill(f.severity), esc(conf), esc(f.id)))
    host = esc(f.host)
    url = esc(f.url)
    parts.append('<div class="row"><span>الأصل: <b>%s</b></span></div>' % host)
    parts.append('<div class="url"><a href="%s" target="_blank" rel="noopener">%s</a></div>' % (url, url))
    if f.cvss or f.cvss_score:
        parts.append('<div class="row"><span>CVSS %s</span><span class="url">%s</span></div>'
                     % (esc(f.cvss_score or "-"), esc(f.cvss or "-")))
    if f.why:
        parts.append('<label class="lbl">ليه ده مهم</label><div>%s</div>' % esc(f.why))
    if f.evidence:
        parts.append('<label class="lbl">الدليل</label><pre>%s</pre>' % esc(f.evidence))
    if f.reproduce:
        parts.append('<label class="lbl">أمر التأكيد</label>'
                     '<div class="cmd"><button class="btn" onclick="copyCmd(this)">انسخ الأمر</button>'
                     '<pre><code>%s</code></pre></div>'
                     % esc(f.reproduce))
    if f.remediation:
        parts.append('<label class="lbl">الإصلاح</label><div>%s</div>' % esc(f.remediation))
    actions = ['<div class="actions">']
    if f.url.startswith(("http://", "https://")):
        actions.append('<a class="btn primary" href="%s" target="_blank" rel="noopener">افتح الصفحة في المتصفح ↗</a>'
                       % esc(f.url))
    actions.append('<span class="btn" onclick="copyCmd(this)">انسخ أمر التأكيد</span>')
    actions.append('<span class="fid">huntkit open %s</span>' % esc(f.id))
    actions.append('</div>')
    parts.append("".join(actions))
    parts.append('</div>')
    return "".join(parts)


def build_html(run: dict, findings: list, hosts: list, stages: list, tools: list,
               blocked: list) -> str:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    sev_color = {"critical": "var(--critical)", "high": "var(--high)", "medium": "var(--medium)",
                 "low": "var(--low)", "info": "var(--info)"}

    out = ['<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           '<title>huntkit - تقرير %s</title>' % esc(run.get("target", "")),
           '<style>%s</style></head><body><div class="wrap">' % CSS]

    out.append('<header><div class="brand">hunt<span>kit</span></div>'
               '<div class="meta">تقرير فحص · <bdi>%s</bdi> · <bdi>%s</bdi></div></header>'
               % (esc(run.get("run_id", "")), esc(run.get("started", ""))))

    out.append('<div class="hero">')
    for label, value in (("الهدف", run.get("target", "")),
                         ("البرنامج", run.get("program", "") or "-"),
                         ("الباحث", run.get("handle", "")),
                         ("الاسكوب", run.get("scope", "")),
                         ("المدة", run.get("duration", "")),
                         ("عدد الريكوستات", run.get("requests", 0)),
                         ("الأصول الحية", len(hosts)),
                         ("البروفايل", run.get("profile", ""))):
        out.append('<div><b>%s</b><bdi>%s</bdi></div>' % (esc(label), esc(value)))
    out.append('</div>')

    out.append('<div class="summary">%s</div>' % "".join([
        _stat("إجمالي النتائج", len(findings)),
        _stat("حرج", counts.get("critical", 0), sev_color["critical"]),
        _stat("عالي", counts.get("high", 0), sev_color["high"]),
        _stat("متوسط", counts.get("medium", 0), sev_color["medium"]),
        _stat("منخفض", counts.get("low", 0), sev_color["low"]),
        _stat("معلومات", counts.get("info", 0), sev_color["info"]),
    ]))

    # ---- stages
    out.append('<h2>المراحل اللي اشتغلت</h2><table><tr><th>المرحلة</th><th>الحالة</th><th>النتيجة</th></tr>')
    for st in stages:
        status = st.get("status", "")
        cls = {"ok": "ok", "skipped": "", "failed": "bad", "blocked": "bad"}.get(status, "")
        label = {"ok": "تم", "skipped": "متخطى", "failed": "فشل", "blocked": "مرفوض"}.get(status, status)
        out.append('<tr><td class="ltr">%s</td><td class="%s">%s</td><td class="ltr">%s</td></tr>'
                   % (esc(st.get("stage", "")), cls, esc(label), esc(st.get("detail", ""))))
    out.append('</table>')

    # ---- tools
    missing = [t for t in tools if not t.get("found")]
    if missing:
        out.append('<h2>أدوات مش متثبتة (الخطوات اللي اتخطت بسببها)</h2>'
                   '<table><tr><th>الأداة</th><th>بتعمل ايه</th><th>أمر التثبيت</th></tr>')
        for t in missing:
            out.append('<tr><td>%s</td><td>%s</td><td class="url">%s</td></tr>'
                       % (esc(t["name"]), esc(t.get("purpose", "")), esc(t.get("install", ""))))
        out.append('</table>')
        out.append('<div class="note">الفحوصات اللي فوق دي مبنية على بايثون بس، '
                   'فلو ثبّت nuclei أو ffuf هتزيد التغطية.</div>')

    # ---- hosts
    if hosts:
        out.append('<h2>الأصول الحية</h2><table><tr><th>الأصل</th><th>الحالة</th><th>العنوان</th>'
                   '<th>التقنيات</th></tr>')
        for h in hosts:
            out.append('<tr><td class="url">%s</td><td class="ltr">%s</td><td>%s</td><td>%s</td></tr>' % (
                esc(h.get("host", "")), esc(h.get("status", "")), esc(h.get("title", "") or "-"),
                esc(", ".join(h.get("tech", []) or []) or "-")))
        out.append('</table>')

    # ---- discovered paths
    discovered = run.get("discovered") or []
    if discovered:
        out.append('<h2>مسارات مكتشفة (%d)</h2><table><tr><th>المسار</th><th>الحالة</th><th>الحجم</th></tr>'
                   % len(discovered))
        for row in discovered[:120]:
            out.append('<tr><td class="url"><a href="%s" target="_blank" rel="noopener">%s</a></td>'
                       '<td class="ltr">%s</td><td class="ltr">%s</td></tr>'
                       % (esc(row.get("url", "")), esc(row.get("url", "")),
                          esc(row.get("status", "")), esc(row.get("size", ""))))
        out.append('</table>')

    # ---- findings
    out.append('<h2>النتائج</h2>')
    out.append('<div class="filters">')
    out.append('<input class="search" id="search" placeholder="دور بالاسم أو الدومين..." '
               'oninput="applyFilters()">')
    out.append('<span class="chip on" data-sev="all">الكل</span>')
    for sev in SEVERITY_ORDER:
        out.append('<span class="chip" data-sev="%s">%s (%d)</span>'
                   % (sev, esc(SEVERITY_AR[sev]), counts.get(sev, 0)))
    out.append('</div>')
    if not findings:
        out.append('<div class="note">مفيش نتائج في الفحص ده. جرّب بروفايل full أو ثبّت nuclei.</div>')
    for f in findings:
        out.append(_finding_card(f))

    if blocked:
        out.append('<h2>محاولات اترفضت (خارج الاسكوب)</h2><table><tr><th>الوقت</th><th>الهدف</th>'
                   '<th>السبب</th></tr>')
        for row in blocked[:30]:
            out.append('<tr><td class="ltr">%s</td><td class="url">%s</td><td>%s</td></tr>'
                       % (esc(row.get("at", "")), esc(row.get("target", "")), esc(row.get("reason", ""))))
        out.append('</table>')

    out.append('<h2>الخطوة الجاية</h2>'
               '<div class="note">1) راجع كل نتيجة عالي/حرج يدوياً قبل ما تبعت أي حاجة. '
               '2) شغّل أمر التأكيد اللي في الكارت وشوف الدليل بنفسك. '
               '3) لو النتيجة ثابتة، حوّلها لتقرير على البرنامج مع خطوات إعادة وتأثير. '
               '4) النتائج اللي مكتوب عليها "محتاج تأكيد يدوي" مش جاهزة للإرسال.</div>')
    out.append('<div class="foot">huntkit v%s · اشتغل على %s · الفحص ده محصور في الاسكوب المكتوب فوق. '
               'ما تفحصش نطاق مش مسموح لك بيه في برنامج مكتوب.</div>'
               % (esc(run.get("version", "1.0")), esc(run.get("target", ""))))
    out.append('</div><script>%s</script></body></html>' % JS)
    return "".join(out)


def write_report(path: Path, run: dict, findings: list, hosts: list, stages: list,
                 tools: list, blocked: list) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_html(run, findings, hosts, stages, tools, blocked), encoding="utf-8")
    return path


def write_json_report(path: Path, run: dict, findings: list) -> Path:
    write_json(path, {"run": run, "findings": [f.to_dict() if hasattr(f, "to_dict") else f
                                               for f in findings]})
    return path
