package report

import (
	"encoding/json"
	"html/template"
	"io"
	"time"

	"github.com/theLabXHQ/jsift/core/finding"
)

// HTML writes a self-contained report: one file, no network requests,
// findings embedded as JSON and filtered in the page (kind, severity,
// detector, live status, text search).
func HTML(w io.Writer, fs []finding.Finding, sum Summary, version string) error {
	data, err := json.Marshal(fs)
	if err != nil {
		return err
	}
	return htmlTmpl.Execute(w, map[string]any{
		"Version":  version,
		"When":     time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		"Sources":  sum.Sources,
		"Bytes":    human(sum.Bytes),
		"Dropped":  sum.Dropped,
		"Errors":   sum.Errors,
		"Rules":    shortHash(sum.RulesHash),
		"Engine":   sum.Engine,
		"Findings": template.JS(data), // json.Marshal escapes <, >, & for script context
	})
}

var htmlTmpl = template.Must(template.New("r").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>jsift report</title>
<style>
:root{--bg:#fbfbf9;--fg:#1d1d1b;--mut:#6b6b66;--line:#e4e3de;--card:#fff;--crit:#b3261e;--high:#c2410c;--med:#a16207;--low:#4d7c0f;--info:#57534e;--live:#047857}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecebe6;--mut:#a3a29c;--line:#2e2e2b;--card:#1e1e1c;--crit:#f2b8b5;--high:#fdba74;--med:#fde047;--low:#bef264;--info:#d6d3d1;--live:#6ee7b7}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:20px 24px 8px}h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut)}
.bar{position:sticky;top:0;background:var(--bg);padding:10px 24px;border-bottom:1px solid var(--line);display:flex;flex-wrap:wrap;gap:8px;align-items:center;z-index:1}
input,select{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 8px}
input[type=search]{min-width:240px;flex:1}
.stats{display:flex;gap:16px;padding:8px 24px;color:var(--mut);flex-wrap:wrap}.stats b{color:var(--fg)}
main{padding:8px 24px 40px}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:10px 0}
.top{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.sev{font-weight:600;text-transform:uppercase;font-size:12px;letter-spacing:.04em}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--info)}
.kind{font-size:12px;border:1px solid var(--line);border-radius:999px;padding:0 8px;color:var(--mut)}
.score{font-weight:700;font-variant-numeric:tabular-nums;min-width:2.2em}.name{font-weight:600}.det{color:var(--mut);font-size:12px}
code{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.secret{display:block;margin:6px 0;padding:6px 8px;background:var(--bg);border-radius:6px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:6px 0 0}dt{color:var(--mut)}dd{margin:0;word-break:break-all}
.live{color:var(--live);font-weight:600}.note{color:var(--mut);margin-top:6px}
.empty{color:var(--mut);padding:40px 0;text-align:center}
</style></head><body>
<header><h1>jsift report</h1>
<div class="sub">jsift {{.Version}} · {{.When}} · {{.Sources}} sources, {{.Bytes}} scanned · {{.Dropped}} placeholders dropped{{if .Rules}} · rules {{.Rules}}{{end}}{{if .Engine}} · regexp engine {{.Engine}}{{end}}</div>
{{range .Errors}}<div class="sub">error: {{.}}</div>{{end}}
</header>
<div class="bar">
<input type="search" id="q" placeholder="Search value, file, key, detector…" aria-label="Search">
<select id="kind" aria-label="Kind"><option value="">All kinds</option><option>secret</option><option>review</option><option>suspicious</option><option>public-by-design</option><option>intel</option></select>
<label><input type="checkbox" id="hidedrop" checked> hide dropped</label>
<select id="sev" aria-label="Minimum severity"><option value="0">Any severity</option><option value="5">critical</option><option value="4">high+</option><option value="3">medium+</option><option value="2">low+</option></select>
<select id="det" aria-label="Detector"><option value="">All detectors</option></select>
<label><input type="checkbox" id="live"> live only</label>
</div>
<div class="stats" id="stats"></div>
<main id="list"></main>
<script>
const F={{.Findings}}||[];
const R={critical:5,high:4,medium:3,low:2,info:1};
const $=id=>document.getElementById(id);
const dets=[...new Set(F.map(f=>f.detector))].sort();
for(const d of dets){const o=document.createElement('option');o.textContent=d;$('det').appendChild(o)}
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function where(l){let s=l.source;if(l.line)s+=':'+l.line+(l.column?':'+l.column:'');return s}
function row(dl,k,v){if(!v)return;dl.appendChild(el('dt',null,k));dl.appendChild(el('dd',null,v))}
function render(){
 const q=$('q').value.toLowerCase(),kind=$('kind').value,sev=+$('sev').value,det=$('det').value,live=$('live').checked,nodrop=$('hidedrop').checked;
 const list=$('list');list.textContent='';
 const shown=F.filter(f=>(!kind||f.kind===kind)&&(R[f.severity]||0)>=sev&&(!det||f.detector===det)&&(!live||(f.verification&&f.verification.status==='live'))&&(!nodrop||!f.dropped)&&
  (!q||JSON.stringify(f).toLowerCase().includes(q)));
 shown.sort((a,b)=>((b.score||0)-(a.score||0))||((R[b.severity]||0)-(R[a.severity]||0)));
 const by={};for(const f of shown)by[f.kind]=(by[f.kind]||0)+1;
 $('stats').innerHTML='';$('stats').appendChild(el('span',null,shown.length+' of '+F.length+' findings'));
 for(const k of Object.keys(by)){const s=el('span');s.appendChild(el('b',null,by[k]));s.append(' '+k);$('stats').appendChild(s)}
 if(!shown.length){list.appendChild(el('div','empty','No findings match.'));return}
 for(const f of shown.slice(0,2000)){
  const c=el('section','f');const t=el('div','top');
  t.appendChild(el('span','score',String(f.score||0)));t.appendChild(el('span','sev '+f.severity,f.severity));t.appendChild(el('span','name',f.name));
  t.appendChild(el('span','kind',f.kind));t.appendChild(el('span','det',f.detector));
  if(f.dropped)t.appendChild(el('span','kind','dropped'));c.appendChild(t);
  c.appendChild(el('code','secret',f.secret));
  const dl=el('dl');row(dl,'at',where(f.location));
  if(f.location.original)row(dl,'original',f.location.original.file+':'+f.location.original.line);
  const cx=f.context||{};row(dl,'key',cx.key);row(dl,'path',cx.path!==cx.key?cx.path:'');row(dl,'call',cx.call);
  if(f.recovery&&f.recovery.length>1)row(dl,'built by',f.recovery.join(' → '));
  row(dl,'risk',[(f.score_reasons||[]).join(', '),f.confidence&&f.confidence+' confidence'].filter(Boolean).join(' - '));
  if(f.verification){const v=f.verification;row(dl,'verified',v.status+(v.reason?' ('+v.reason+')':''));row(dl,'acts as',v.identity)}
  const x=f.extra||{};row(dl,'commit',x.commit&&(x.commit+' '+(x.author||'')+' '+(x.commit_date||'')));row(dl,'removed in',x.removed_in);
  for(const k of Object.keys(x))if(!['commit','author','author_email','commit_date','removed_in','removed_date','blob','history'].includes(k))row(dl,k,x[k]);
  if(f.also&&f.also.length)row(dl,'also in',f.also.slice(0,5).map(where).join('  ')+(f.also.length>5?' …':''));
  c.appendChild(dl);if(f.dropped)c.appendChild(el('div','note','dropped: '+f.dropped));if(f.note)c.appendChild(el('div','note',f.note));
  if(f.verification&&f.verification.status==='live')t.appendChild(el('span','live','LIVE'));
  list.appendChild(c)}
}
for(const id of ['q','kind','sev','det','live','hidedrop'])$(id).addEventListener('input',render);
render();
</script></body></html>
`))
