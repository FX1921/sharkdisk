#!/usr/bin/env python3
"""UI button audit regression (Shark 2026-12-17): no decorative/dead
controls. Every button/card that looks clickable must be bound to a
real handler; settings/help/logs/disk-pill are real panels backed by
/api/settings + /api/logs in BOTH editions.

1) Static audit of the shared page: inline handlers reference defined
   functions; every <button> has onclick or a JS-assigned handler;
   every input/select/textarea id is referenced by the script;
   cursor:pointer classes are all known-bound.
2) Settings/logs backend round-trip (Python) + endpoint presence in
   Rust server/core.
3) Headless-Chromium click-through with mocked API (skipped if no
   chromium): clicks tabs, settings save, help, logs, disk pill,
   partition segments/details, all 16 feature cards, slider, scan,
   health, surface confirm/cancel, super list/search/sort/tick,
   rogue scan/tick, gates. Dangerous calls are mocked, never real.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import app  # noqa: E402

PAGE = (HERE / "index.html").read_text(encoding="utf-8")
SCRIPT = re.search(r"<script>(.*)</script>", PAGE, re.S).group(1)
STATIC = PAGE.split("<script>")[0]


def test_pages_identical_and_handlers_defined():
    assert PAGE == (ROOT / "rust/src/page.html").read_text(encoding="utf-8")
    defined = set(re.findall(r"(?:async\s+)?function\s+(\w+)\s*\(", SCRIPT))
    defined |= set(re.findall(r"const\s+(\w+)\s*=", SCRIPT))
    called = set()
    for attr in re.findall(r'on(?:click|change|input|keydown)="([^"]*)"', PAGE):
        called |= set(re.findall(r"(?<![\w$.])(\w+)\s*\(", attr))
    called -= {"if", "Math", "event"}
    missing = called - defined
    assert not missing, f"inline handlers call undefined functions: {missing}"


def test_every_button_bound():
    # static + template buttons in the whole page source
    for m in re.finditer(r"<button\b([^>]*)>", PAGE):
        attrs = m.group(1)
        assert ("onclick=" in attrs or "data-panel-btn" in attrs), \
            f"button without handler: <button{attrs}>"
    # panel buttons get onclick assigned in showPanel
    assert "data-panel-btn" in PAGE and "el.onclick" in SCRIPT
    # role=button elements must have onclick or JS click binding
    for m in re.finditer(r'<(\w+)\b([^>]*role="button"[^>]*)>', STATIC):
        attrs = m.group(2)
        assert ("onclick=" in attrs or "data-t=" in attrs), \
            f"role=button without handler: {m.group(0)}"
    assert "querySelectorAll('.tab')" in SCRIPT  # tabs bound in JS
    assert "s.onclick" in SCRIPT  # partition segments bound in JS


def test_every_input_referenced():
    for m in re.finditer(r'<(input|select|textarea)\b([^>]*)>', STATIC):
        attrs = m.group(2)
        idm = re.search(r'id="([^"]+)"', attrs)
        if idm:
            i = idm.group(1)
            assert (f"$('{i}')" in SCRIPT or f'"{i}"' in SCRIPT
                    or f"'{i}'" in SCRIPT), f"control #{i} never referenced"
        else:
            # unnamed controls must be in a named radio group the
            # script queries, or carry an inline handler
            assert ("onchange=" in attrs or "oninput=" in attrs
                    or re.search(r'name="(mode|surfaceMode)"', attrs)), \
                f"anonymous control: {m.group(0)}"


def test_cursor_pointer_classes_are_bound():
    bound = {".tab", ".sidelink", "button", ".modecard", ".drivecard",
             "details.fold summary", ".expandrow input[type=range]",
             ".featcard", ".statusbar .log", "button.diskpill", ".seg",
             ".legend button"}
    for m in re.finditer(r"([^{}]+)\{[^{}]*cursor:pointer[^{}]*\}", PAGE):
        for sel in m.group(1).split(","):
            sel = sel.strip().split("\n")[-1].strip()
            assert sel in bound, f"cursor:pointer on unknown selector {sel!r}"


def test_no_static_fake_panels():
    # the old decorative popups must be gone
    for dead in ("showWarn('设置'", "showWarn('帮助中心'", "showWarn('操作日志'"):
        assert dead not in PAGE, dead
    for real in ("openSettings()", "openHelp()", "openLogs()", "diskPill()",
                 "partDetails()", "/api/settings", "/api/logs"):
        assert real in PAGE, real
    assert "location.reload()" not in PAGE  # refresh must not nuke state


def test_settings_logs_backend_python():
    old = app.DATA
    try:
        with tempfile.TemporaryDirectory() as td:
            app.DATA = Path(td)
            assert app.do_settings_get()["settings"] == app.DEFAULT_SETTINGS
            bad = app.do_settings_save({"settings": {"default_scan_mode": "x"}})
            assert "error" in bad
            bad = app.do_settings_save({"settings": {"auto_health": "yes"}})
            assert "error" in bad
            ok = app.do_settings_save({"settings": {
                "default_scan_mode": "deep", "default_expand_gb": 20,
                "auto_health": True, "show_system_components": False,
                "confirm_cleanup": False, "log_tail_lines": 50}})
            assert ok["ok"] and ok["settings"]["default_scan_mode"] == "deep"
            assert app.load_settings()["default_expand_gb"] == 20
            assert app.do_logs()["files"] == []
            (app.DATA / "cleanup.log").write_text(
                "\n".join(f"line{i}" for i in range(80)), encoding="utf-8")
            logs = app.do_logs()
            assert logs["files"][0]["name"] == "cleanup.log"
            assert logs["files"][0]["total_lines"] == 80
            assert len(logs["files"][0]["lines"]) == 50  # tail setting
            assert logs["files"][0]["lines"][-1] == "line79"
    finally:
        app.DATA = old


def test_settings_logs_backend_rust_present():
    server = (ROOT / "rust/src/server.rs").read_text(encoding="utf-8")
    core = (ROOT / "rust/src/core.rs").read_text(encoding="utf-8")
    for s in ('"/api/settings" => respond_json(stream, 200, &core::settings_get())',
              '"/api/logs" => respond_json(stream, 200, &core::logs_list())',
              '"/api/settings" => core::settings_save(&body)'):
        assert s in server, s
    for s in ("pub fn settings_get", "pub fn settings_save",
              "pub fn logs_list", "settings.json"):
        assert s in core, s


MOCK_JS = r"""
window.__calls=[];window.__errors=[];
window.addEventListener('error',e=>window.__errors.push(String(e.message)));
const __disk=(n,model)=>({number:n,model,size_bytes:512e9,partition_style:'GPT',partitions:[
 {ref:'disk'+n+'p1',number:1,drive_letter:'C',label:'Windows',role:'basic',size_gb:160,used_gb:98},
 {ref:'disk'+n+'p2',number:2,drive_letter:'D',label:'Data',role:'basic',size_gb:340,used_gb:270},
 {ref:'disk'+n+'p3',number:3,drive_letter:'',label:'Recovery',role:'recovery',size_gb:1,used_gb:.5}]});
const __resp=u=>{
 if(u==='/api/drives')return{drives:[{root:'C:\\',total:160e9,free:62e9},{root:'D:\\',total:340e9,free:70e9}]};
 if(u==='/api/settings')return{settings:{default_scan_mode:'quick',default_expand_gb:50,auto_health:false,show_system_components:true,confirm_cleanup:true,log_tail_lines:200},path:'mock/settings.json',ok:true};
 if(u==='/api/logs')return{data_dir:'mock',tail_lines:200,files:[{name:'cleanup.log',path:'mock/cleanup.log',bytes:20,total_lines:2,lines:['deleted a','skipped b']}]};
 if(u==='/api/partition/layout')return{disks:[__disk(0,'UMIS'),__disk(1,'USB')]};
 if(u==='/api/health')return{disks:[{disk_number:0,friendly_name:'UMIS',size_bytes:512e9,partition_style:'GPT',media_type:'SSD',bus_type:'NVMe',health_status:'Healthy',operational_status:'OK',firmware_version:'1',verdict:'OK',score:100,grade:'A',temperature_c:38,temperature_max_c:80,wear_percent:3,power_on_hours:18361,start_stop_cycles:1705,load_unload_cycles:null,logical_sector_bytes:512,physical_sector_bytes:4096,smart:{supported:false,note:'NVMe',predict_failure:false},score_deductions:[],event_errors:{days:30,count:0},recommendations:['ok'],notes:[]}]};
 if(u==='/api/installed-software')return{supported:true,software:[
  {name:'Docker Desktop',publisher:'Docker',version:'1',size_kb:3600000,install_location:'C:\\Docker',system_component:false},
  {name:'Edge',publisher:'Microsoft',version:'1',size_kb:3000000,install_location:'C:\\Edge',system_component:true}]};
 if(u==='/api/scan')return{file_count:2,total_bytes:3000,error_count:0,duplicate_groups:0,safe_count:1,safe_bytes:1000,listed:2,by_verdict:{SAFE_CACHE_CANDIDATE:{count:1,bytes:1000},KEEP:{count:1,bytes:2000}},rows:[
  {path:'C:\\tmp\\a.tmp',size:1000,verdict:'SAFE_CACHE_CANDIDATE',reason:'cache'},
  {path:'C:\\docs\\b.docx',size:2000,verdict:'KEEP',reason:'doc'}]};
 if(u==='/api/cleanup/options')return{options:[]};
 if(u==='/api/cleanup')return{deleted:1,freed_bytes:1000,skipped:[],log:'mock'};
 if(u==='/api/partition/plan')return{ops:[{op:'shrink',name:'D',amount_gb:10}],note:'ok',gate_failures:[]};
 if(u==='/api/partition/feature-plan')return{steps:['step1'],script:['diskpart'],gate_failures:[],note:'plan only'};
 if(u==='/api/super-cleanup/plan')return{would_delete:[],would_free_bytes:0,refused:[],admin:false};
 if(u==='/api/rogue-scan')return{items:[{kind:'file',path:'C:\\360\\x.exe',size:10,detail:'hit'}],file_count:1,total_bytes:10,by_kind:{file:1}};
 if(u.startsWith('/api/health/surface'))return{job_id:'j1',state:'cancelled',verdict:'cancelled',disk_number:0,mode:'quick',percent:0,blocks_done:0,blocks_total:10,scanned_bytes:0,total_bytes:512e9,speed_mbps:0,elapsed_s:0,eta_s:null,current_offset:0,histogram:{},bad_blocks:[],slow_blocks:[]};
 return{ok:true};};
window.fetch=(u,o)=>{window.__calls.push(u);
 let r=__resp(u);
 if(u==='/api/settings'&&o&&o.method==='POST'){
  const b=JSON.parse(o.body);r={ok:true,settings:b.settings,path:'mock/settings.json'};}
 return Promise.resolve({json:()=>Promise.resolve(r)});};
"""

DRIVE_JS = r"""
(async()=>{
 const R={checks:[],calls:window.__calls,errors:window.__errors};
 const ok=(name,cond)=>R.checks.push([name,!!cond]);
 const wait=ms=>new Promise(r=>setTimeout(r,ms));
 const $=id=>document.getElementById(id);
 await wait(300);
 ok('drives rendered',document.querySelectorAll('.drv').length===2);
 // refresh on scan page re-fetches drives, no reload
 const n0=window.__calls.filter(u=>u==='/api/drives').length;
 document.querySelector('[data-action="refresh"]').click();await wait(150);
 ok('refresh refetches drives',window.__calls.filter(u=>u==='/api/drives').length>n0);
 // mode cards + drive tick + folder enter
 document.querySelector('input[name=mode][value=deep]').click();
 ok('mode deep',document.querySelector('input[name=mode]:checked').value==='deep');
 document.querySelector('.drv').click();
 $('folder').value='D:\\dl';$('folder').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
 ok('folder added', $('picked').textContent.includes('D:'));
 // scan + rows + filters + tick safe + cleanup confirm cancel
 $('scanBtn').click();await wait(250);
 ok('scan rows',document.querySelectorAll('.pick').length===2);
 $('catFilter').value='safe';$('catFilter').dispatchEvent(new Event('change'));
 ok('cat filter',document.querySelectorAll('.pick').length===1);
 $('catFilter').value='all';$('catFilter').dispatchEvent(new Event('change'));
 $('pathSearch').value='a.tmp';$('pathSearch').dispatchEvent(new Event('input'));
 ok('path search',document.querySelectorAll('.pick').length===1);
 $('pathSearch').value='';$('pathSearch').dispatchEvent(new Event('input'));
 // settings panel save
 document.querySelector('[data-action="open-settings"]').click();await wait(200);
 ok('settings panel',!$('panelBg').classList.contains('hide')&&!!$('setMode'));
 $('setMode').value='full';$('setGb').value='20';
 [...$('panelBtns').querySelectorAll('button')].find(b=>b.textContent.includes('保存')).click();
 await wait(200);
 ok('settings saved+applied',window.__calls.includes('/api/settings')&&
    document.querySelector('input[name=mode]:checked').value==='full'&&$('amount').value==='20');
 if(!$('warnBg').classList.contains('hide'))$('warnBtns').querySelector('button').click();
 // help panel + goto
 document.querySelector('[data-action="open-help"]').click();await wait(100);
 ok('help panel',!$('panelBg').classList.contains('hide'));
 document.querySelector('[data-action="help-goto-health"]').click();await wait(100);
 ok('help goto health',curTab==='health');
 // health + surface
 $('healthBtn').click();await wait(250);
 ok('health rendered',$('healthCards').textContent.includes('100'));
 ok('surface card visible',!$('surfaceCard').classList.contains('hide'));
 $('surfaceStart').click();await wait(100);
 ok('surface confirm dialog',!$('warnBg').classList.contains('hide'));
 [...$('warnBtns').querySelectorAll('button')].find(b=>b.textContent==='取消').click();
 // partition tab: segments, slider, details, disk pill, 16 feats
 document.querySelector('.tab[data-t="part"]').click();await wait(250);
 ok('segments',document.querySelectorAll('.seg').length===3);
 document.querySelectorAll('.seg')[1].click();
 ok('seg selects target',$('target').value==='disk0p2');
 const sl=$('amountSlider');sl.value=11;sl.dispatchEvent(new Event('input',{bubbles:true}));
 ok('slider syncs amount',$('amount').value==='11');
 document.querySelector('[data-action="part-details"]').click();await wait(100);
 ok('part details panel',!$('panelBg').classList.contains('hide')&&
    $('panelBody').textContent.includes('Windows'));
 closePanel();
 $('topDisk').click();await wait(150);
 ok('disk pill panel',!$('panelBg').classList.contains('hide')&&
    $('panelBody').textContent.includes('磁盘 1'));
 document.querySelector('[data-action="disk-select-1"]').click();await wait(100);
 ok('disk switched',curDisk.number===1);
 $('topDisk').click();await wait(100);
 document.querySelector('[data-action="disk-select-0"]').click();await wait(100);
 ok('disk switched back',curDisk.number===0);
 let feats=0;
 for(const card of document.querySelectorAll('.featcard')){
   card.click();await wait(30);
   if(!$('featBg').classList.contains('hide'))feats++;
   $('featPlanBtn').click();await wait(60);
   if(!$('featResult').textContent)ok('feat plan '+card.dataset.feat,false);
   closeFeat();}
 ok('16 feat dialogs+plans',feats===16);
 // expand plan + gates
 [...document.querySelectorAll('#tab-part button')].find(b=>b.textContent==='一键扩盘').click();
 await wait(200);ok('expand plan',$('plan').textContent.includes('shrink'));
 $('gateBackup').click();$('gateClean').click();
 $('gatePhrase').value='执行分区';$('gatePhrase').dispatchEvent(new Event('input'));
 ok('gate status ok',$('gateMsg').textContent.includes('已全部满足'));
 // super tab
 document.querySelector('.tab[data-t="super"]').click();await wait(300);
 ok('sw list',document.querySelectorAll('.swpick').length===2);
 $('swFilter').value='docker';$('swFilter').dispatchEvent(new Event('input'));
 ok('sw search',document.querySelectorAll('.swpick').length===1);
 $('swFilter').value='';$('swFilter').dispatchEvent(new Event('input'));
 $('swSort').value='name';$('swSort').dispatchEvent(new Event('change'));
 $('swAll').click();
 ok('sw select visible',swItems.every(x=>x._checked));
 [...document.querySelectorAll('#tab-super button')].find(b=>b.textContent==='取消选择').click();
 ok('sw cancel select',swItems.every(x=>!x._checked));
 $('superPaths').value='C:\\x.tmp';
 [...document.querySelectorAll('#tab-super button')].find(b=>b.textContent.includes('先看计划')).click();
 await wait(150);ok('super plan',$('superResult').textContent.includes('计划'));
 $('superGrant').click();$('superSecond').click();
 $('superPhrase').value='超级清理';$('superPhrase').dispatchEvent(new Event('input'));
 ok('super gate status',$('superGateMsg').textContent.includes('已全部满足'));
 $('rogueScanBtn').click();await wait(200);
 ok('rogue rows',document.querySelectorAll('.roguepick').length===1);
 document.querySelector('.roguepick').click();
 ok('rogue tick',$('rogueSel').textContent.includes('已勾 1'));
 // logs panel
 document.querySelector('[data-action="open-logs"]').click();await wait(250);
 ok('logs panel',!$('panelBg').classList.contains('hide')&&
    $('panelBody').textContent.includes('cleanup.log'));
 ok('log lines rendered',($('logPre')||{}).textContent?.includes('deleted a'));
 closePanel();
 R.pass=R.checks.every(c=>c[1])&&R.errors.length===0;
 const pre=document.createElement('pre');pre.id='audit-result';
 pre.textContent=JSON.stringify(R);document.body.appendChild(pre);
 document.title='AUDIT_DONE';
})();
"""


def _chromium():
    for name in ("chromium", "chromium-browser", "google-chrome"):
        p = shutil.which(name)
        if p:
            return p
    for pat in ("~/.cache/ms-playwright/chromium_headless_shell-*/"
                "chrome-headless-shell-linux64/chrome-headless-shell",
                "~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome"):
        hits = sorted(Path.home().glob(pat.replace("~/", "")))
        if hits:
            return str(hits[-1])
    return None


def test_click_through_headless():
    chrome = _chromium()
    if not chrome:
        print("SKIP click-through: no chromium")
        return
    html = PAGE.replace("__DM_TOKEN__", "test-token")
    html = html.replace("<script>", "<script>" + MOCK_JS + "</script><script>", 1)
    html = html.replace("</body>", "<script>" + DRIVE_JS + "</script></body>")
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "audit.html"
        f.write_text(html, encoding="utf-8")
        out = subprocess.run(
            [chrome, "--headless", "--disable-gpu", "--no-sandbox",
             "--virtual-time-budget=20000", "--dump-dom", f.as_uri()],
            capture_output=True, text=True, timeout=120)
    m = re.search(r'id="audit-result">(.*?)</pre>', out.stdout, re.S)
    assert m, "click-through did not finish:\n" + out.stdout[-2000:] + out.stderr[-1000:]
    import html as html_mod
    result = json.loads(html_mod.unescape(m.group(1)))
    failed = [c for c in result["checks"] if not c[1]]
    assert not result["errors"], result["errors"]
    assert not failed, f"dead/unbound controls: {failed}\ncalls={result['calls']}"
    print(f"click-through: {len(result['checks'])} checks pass")


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
    print("ALL PASS")
