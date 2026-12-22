/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Built-in loopback dashboard. Reads happen on the metrics thread.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dashboard.h"

static const char PAGE[] =
	"<!DOCTYPE html>\n"
	"<html lang=\"en\"><head><meta charset=\"utf-8\">"
	"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
	"<title>entropy-guard</title>\n"
	"<style>\n"
	"body{font:14px/1.4 sans-serif;margin:1.2rem;color:#1a1a1a;background:#f6f6f4;}\n"
	"h1{font-size:1.3rem;margin:0 0 .3rem;}\n"
	"h2{font-size:1.05rem;margin:1.2rem 0 .4rem;}\n"
	"p.note{color:#444;max-width:52rem;}\n"
	"table{border-collapse:collapse;width:100%;background:#fff;margin:.3rem 0 0;}\n"
	"th,td{border:1px solid #ccc;padding:.28rem .45rem;text-align:left;vertical-align:top;}\n"
	"th{background:#ecece8;font-weight:600;}\n"
	"td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;}\n"
	"code,td.mono{font-family:ui-monospace,monospace;font-size:12px;}\n"
	".muted{color:#666;}\n"
	".warn{color:#8a4b00;}\n"
	".bad{color:#8a1c1c;}\n"
	"nav a{margin-right:.8rem;}\n"
	"</style></head><body>\n"
	"<h1>entropy-guard</h1>\n"
	"<p class=\"note\">Loopback dashboard on this metrics port. It reads "
	"<a href=\"/status\">/status</a>, recent JSONL, and the observe-only file "
	"ledger so you can see who is rewriting files. Prometheus stays on "
	"<a href=\"/metrics\">/metrics</a>. Freeze and deny stay off unless the "
	"daemon was started with explicit flags. Host identity is binary, parent, "
	"uid, and cgroup; container name and image are labels when the writer is "
	"in a container.</p>\n"
	"<nav class=\"muted\"><a href=\"/status\">status</a>"
	"<a href=\"/events\">events.jsonl</a><a href=\"/ledger\">ledger.jsonl</a>"
	"<a href=\"/metrics\">metrics</a> <span id=\"stamp\"></span></nav>\n"
	"<h2>Counters</h2>\n"
	"<table id=\"counters\"><thead><tr>"
	"<th>windows</th><th>warn</th><th>action</th><th>canary</th>"
	"<th>magic</th><th>freeze dry-run</th><th>freeze real</th>"
	"<th>allowlisted</th><th>ring drops</th><th>ring lag</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<h2>Hot processes</h2>\n"
	"<p class=\"muted\">Host identity first: binary, parent, uid, cgroup. "
	"Container name and image are labels when the writer is in a container. "
	"Open and read counts are the current tgid window. Match is the allowlist "
	"or policy rule. Freeze and deny stay off unless the daemon was started "
	"with explicit flags.</p>\n"
	"<table id=\"hot\"><thead><tr>"
	"<th>tgid</th><th>comm</th><th>binary</th><th>parent</th>"
	"<th>uid</th><th>cgroup</th><th>container</th>"
	"<th class=\"num\">entropy</th><th class=\"num\">warn</th>"
	"<th class=\"num\">action</th><th class=\"num\">magic</th>"
	"<th>match</th><th class=\"num\">open</th><th class=\"num\">read</th>"
	"<th>last op</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<h2>Ledger ops by process</h2>\n"
	"<table id=\"ledger_top\"><thead><tr>"
	"<th>tgid</th><th>comm</th><th class=\"num\">ops</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<h2>Recent ledger</h2>\n"
	"<p class=\"muted\">From <code>ledger.jsonl</code> when the file is on, "
	"otherwise the in-memory examples on <code>/status</code>.</p>\n"
	"<table id=\"ledger\"><thead><tr>"
	"<th>tgid</th><th>op</th><th>path</th><th>inode</th><th>dev</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<h2>Recent JSONL</h2>\n"
	"<table id=\"events\"><thead><tr>"
	"<th>kind</th><th>tgid</th><th>binary</th><th>parent</th>"
	"<th>uid</th><th>detail</th><th>container</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<h2>Magic flips</h2>\n"
	"<table id=\"magic\"><thead><tr>"
	"<th>tgid</th><th>comm</th><th>inode</th><th>from</th><th>to</th>"
	"</tr></thead><tbody></tbody></table>\n"
	"<script>\n"
	"function esc(s){return String(s==null?'':s).replace(/[&<>\"']/g,function(c){"
	"return {'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c];});}\n"
	"function rows(id,html){document.querySelector('#'+id+' tbody').innerHTML=html||"
	"'<tr><td class=\"muted\" colspan=\"12\">none</td></tr>';}\n"
	"function bits(m){m=Number(m)||0;var f=String(m%1000);while(f.length<3)f='0'+f;"
	"return Math.floor(m/1000)+'.'+f;}\n"
	"function identMap(list){var o={};(list||[]).forEach(function(i){if(i&&i.tgid)o[i.tgid]=i;});return o;}\n"
	"function parseJsonl(text){var out=[];if(!text)return out;"
	"text.split(/\\n/).forEach(function(line){line=line.trim();if(!line||line.charAt(0)==='#')return;"
	"try{out.push(JSON.parse(line));}catch(e){}});return out;}\n"
	"function ctrLabel(o,fromIdent){if(!o)return '';"
	"var n=fromIdent?(o.name||''):(o.container_name||''),"
	"img=fromIdent?(o.image||''):(o.container_image||''),"
	"id=fromIdent?(o.container||''):(o.container_id||'');"
	"if((!id||id==='-')&&(!n||n==='-'))return '';"
	"return esc((n&&n!=='-'?n:id)+(img&&img!=='-'?' / '+img:''));}\n"
	"function identOf(st,tgid,fromJson){var i=st.ident[tgid]||{};"
	"if(fromJson){if(!i.exe)i.exe=fromJson.exe;"
	"if(!i.ppid)i.ppid=fromJson.ppid;if(i.uid==null||i.uid==='')i.uid=fromJson.uid;"
	"if(!i.cgroup)i.cgroup=fromJson.cgroup_id;"
	"if(!i.container){i.container=fromJson.container_id;"
	"i.name=fromJson.container_name;i.image=fromJson.container_image;}}"
	"return i;}\n"
	"function lastByTgid(events){var m={};events.forEach(function(e){"
	"if(e&&e.tgid)m[e.tgid]=e;});return m;}\n"
	"function detail(e){if(!e)return '';"
	"if(e.kind==='window')return 'entropy_max='+(e.entropy_max||'')+' writes='+(e.writes||'');"
	"if(e.kind==='ledger')return (e.op||'')+' '+(e.path||'');"
	"if(e.kind==='lsm')return (e.op||'')+' '+(e.name||'');"
	"if(e.kind==='score')return (e.level||'')+' score='+(e.score||'')+' '+(e.signals||'');"
	"if(e.kind==='canary')return e.path||'canary';"
	"if(e.kind==='magic')return (e.from||'')+' -> '+(e.to||'');"
	"if(e.kind==='freeze')return (e.mode||'')+' '+(e.reason||'');"
	"return e.kind||'';}\n"
	"function load(){Promise.all(["
	"fetch('/dashboard.json',{cache:'no-store'}).then(function(r){return r.json();}),"
	"fetch('/events',{cache:'no-store'}).then(function(r){return r.text();}),"
	"fetch('/ledger',{cache:'no-store'}).then(function(r){return r.text();})"
	"]).then(function(parts){"
	"var st=parts[0]||{},events=parseJsonl(parts[1]),ledger=parseJsonl(parts[2]);"
	"st.ident=identMap(st.ident);st.hot=st.hot||[];st.ledger_top=st.ledger_top||[];"
	"st.ledger_ex=st.ledger_ex||[];st.magic=st.magic||[];"
	"var last=lastByTgid(events),c=st;"
	"document.getElementById('stamp').textContent='updated '+(new Date()).toLocaleTimeString();"
	"rows('counters','<tr><td>'+esc(c.windows)+'</td><td>'+esc(c.warns)+'</td><td>'+"
	"esc(c.actions)+'</td><td>'+esc(c.canary_trips)+'</td><td>'+esc(c.magic_flips)+'</td><td>'+"
	"esc(c.freezes_dry_run)+'</td><td>'+esc(c.freezes_real)+'</td><td>'+"
	"esc(c.freezes_allowlisted)+'</td><td>'+esc(c.ringbuf_drops)+'</td><td>'+"
	"esc(c.ringbuf_lag_bytes)+'</td></tr>');"
	"rows('hot',st.hot.map(function(h){var i=identOf(st,h.tgid,last[h.tgid]);"
	"var cls=Number(h.actions)>0?'bad':(Number(h.warns)>0?'warn':'');"
	"var led=(h.ledger&&h.ledger.length)?h.ledger[h.ledger.length-1]:null;"
	"var parent=esc(i.ppid||h.ppid||'-');"
	"var pexe=i.pexe||h.pexe; if(pexe) parent+=' '+esc(pexe);"
	"return '<tr class=\"'+cls+'\"><td>'+esc(h.tgid)+'</td><td>'+esc(h.comm)+'</td><td class=\"mono\">'+"
	"esc(h.exe||i.exe||'-')+'</td><td>'+parent+'</td><td>'+esc(i.uid||h.uid||'-')+'</td><td>'+"
	"esc(i.cgroup||h.cgroup||'-')+'</td><td>'+(ctrLabel(i,1)||'<span class=\"muted\">host</span>')+"
	"'</td><td class=\"num\">'+esc(bits(h.entropy_max_mbit))+'</td><td class=\"num\">'+esc(h.warns)+'</td><td class=\"num\">'+"
	"esc(h.actions)+'</td><td class=\"num\">'+esc(h.magic_flips)+'</td><td class=\"mono\">'+esc(h.match||'-')+"
	"'</td><td class=\"num\">'+esc(h.opens||0)+'</td><td class=\"num\">'+esc(h.reads||0)+'</td><td class=\"mono\">'+"
	"(led?esc(led.op)+' '+esc(led.path||'-'):'<span class=\"muted\">-</span>')+'</td></tr>';}).join(''));"
	"rows('ledger_top',st.ledger_top.map(function(r){return '<tr><td>'+esc(r.tgid)+'</td><td>'+"
	"esc(r.comm)+'</td><td class=\"num\">'+esc(r.ops)+'</td></tr>';}).join(''));"
	"var led=ledger.length?ledger.slice(-32).reverse():st.ledger_ex;"
	"rows('ledger',led.map(function(r){return '<tr><td>'+esc(r.tgid)+'</td><td>'+esc(r.op)+'</td><td class=\"mono\">'+"
	"esc(r.path||'-')+(r.path2?' -> '+esc(r.path2):'')+'</td><td>'+esc(r.inode)+'</td><td>'+"
	"esc(r.dev||'')+'</td></tr>';}).join(''));"
	"rows('events',events.slice(-40).reverse().map(function(e){return '<tr><td>'+esc(e.kind)+'</td><td>'+"
	"esc(e.tgid||'')+'</td><td class=\"mono\">'+esc(e.exe||'-')+'</td><td>'+esc(e.ppid||'')+'</td><td>'+"
	"esc(e.uid==null?'':e.uid)+'</td><td class=\"mono\">'+esc(detail(e))+'</td><td>'+"
	"(ctrLabel(e,0)||'<span class=\"muted\">host</span>')+'</td></tr>';}).join(''));"
	"rows('magic',st.magic.map(function(m){return '<tr><td>'+esc(m.tgid)+'</td><td>'+esc(m.comm)+'</td><td>'+"
	"esc(m.ino)+'</td><td>'+esc(m.from)+'</td><td>'+esc(m.to)+'</td></tr>';}).join(''));"
	"}).catch(function(err){document.getElementById('stamp').textContent=String(err);});}\n"
	"load();setInterval(load,2000);\n"
	"</script></body></html>\n";

const char *dashboard_html(void)
{
	return PAGE;
}

size_t dashboard_tail_file(const char *path, char *buf, size_t cap)
{
	struct stat st;
	off_t sz, start;
	char tmp[DASH_TAIL_BYTES + 1];
	char *nl;
	size_t n, got = 0;
	int fd;

	if (!buf || cap == 0)
		return 0;
	buf[0] = '\0';
	if (!path || !path[0])
		return 0;
	fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return 0;
	}
	sz = st.st_size;
	if (sz < 0) {
		close(fd);
		return 0;
	}
	start = 0;
	if (sz > (off_t)DASH_TAIL_BYTES)
		start = sz - (off_t)DASH_TAIL_BYTES;
	while (got < DASH_TAIL_BYTES) {
		ssize_t r = pread(fd, tmp + got, DASH_TAIL_BYTES - got,
				  start + (off_t)got);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	if (got == 0)
		return 0;
	tmp[got] = '\0';
	nl = tmp;
	if (start > 0) {
		nl = strchr(tmp, '\n');
		if (!nl)
			return 0;
		nl++;
	}
	n = strlen(nl);
	if (n + 1 > cap)
		n = cap - 1;
	memcpy(buf, nl, n);
	buf[n] = '\0';
	return n;
}
