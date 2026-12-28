"""把 maction-system.html 加密成需要密码才能打开的 index.html。

用法：
    python build.py            # 运行后输入两个密码
    MACTION_PW=xxx MACTION_PC_PW=yyy python build.py

两层密码：
- MACTION_PW：整个页面的登入密码
- MACTION_PC_PW：P&C 机密章节（源文件里带 data-lock="pc" 的 <section>，如佣金、资料库）
  的第二道密码。这些章节在登入后仍然显示为锁定，输入第二道密码才解开。

只把生成的 index.html 上传到 GitHub；maction-system.html（明文）已在 .gitignore 里。
"""
import base64
import getpass
import json
import os
import re
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 310_000
ROOT = Path(__file__).parent
SRC = ROOT / "maction-system.html"
OUT = ROOT / "index.html"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def encrypt(password: str, plaintext: str) -> dict:
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS).derive(
        password.encode("utf-8")
    )
    ct = AESGCM(key).encrypt(iv, plaintext.encode("utf-8"), None)
    return {"s": b64(salt), "i": b64(iv), "c": b64(ct), "n": ITERATIONS}


def lock_pc_sections(src: str, pc_password: str) -> str:
    """把 data-lock="pc" 的章节内容换成第二层加密的锁定卡片。"""
    pattern = re.compile(r'(<section [^>]*data-lock="pc"[^>]*>)(.*?)(</section>)', re.S)
    count = 0

    def repl(m: re.Match) -> str:
        nonlocal count
        count += 1
        open_tag, inner, close_tag = m.groups()
        heading = re.search(r"<h2>.*?</h2>", inner, re.S)
        payload = b64(json.dumps(encrypt(pc_password, inner)).encode("utf-8"))
        return (
            open_tag
            + '\n  <span class="eyebrow">P&amp;C · 机密</span>\n  '
            + (heading.group(0) if heading else "")
            + PC_CARD.replace("__PAYLOAD__", payload).replace("__N__", str(count))
            + close_tag
        )

    out = pattern.sub(repl, src)
    print(f"P&C 锁定章节：{count} 个")
    return out + PC_SCRIPT if count else out


def main() -> None:
    password = os.environ.get("MACTION_PW") or getpass.getpass("页面密码: ")
    pc_password = os.environ.get("MACTION_PC_PW") or getpass.getpass("P&C 机密章节密码: ")
    src = lock_pc_sections(SRC.read_text(encoding="utf-8"), pc_password)

    # 登录页也要显示 logo 和 favicon，从源文件里取出来
    logo = re.search(r'class="brand-logo" src="([^"]+)"', src).group(1)
    fav = re.search(r'<link rel="icon" type="image/png" href="([^"]+)"', src).group(1)

    payload = json.dumps(encrypt(password, src))

    page = TEMPLATE.replace("__FAV__", fav).replace("__LOGO__", logo).replace("__PAYLOAD__", payload)
    OUT.write_text(page, encoding="utf-8")
    print(f"已生成 {OUT.name}（{OUT.stat().st_size // 1024} KB）")


TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Maction 企业运营系统</title>
<link rel="icon" href="favicon.ico" sizes="64x64">
<link rel="icon" type="image/png" href="__FAV__">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Noto+Sans+SC:wght@400;700;900&display=swap">
<style>
:root{--red:#E60012;--gold:#FFD000;--ink:#1A1414;--muted:#6B5E5E;--line:#F0DCDC}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:#fff;color:var(--ink);font-family:"Noto Sans SC",-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;display:grid;place-items:center;padding:24px 16px}
.box{width:100%;max-width:380px;border:1px solid var(--line);border-top:5px solid var(--red);border-radius:14px;padding:32px 28px;box-shadow:0 8px 32px rgba(230,0,18,.08)}
.box img{display:block;width:100%;max-width:240px;height:auto;margin:0 auto 10px}
.tag{display:table;margin:0 auto 26px;font-size:12px;font-weight:700;letter-spacing:.2em;color:var(--gold);background:var(--red);padding:2px 10px;border-radius:4px}
label{display:block;font-size:14px;font-weight:700;margin-bottom:6px}
input{width:100%;font:inherit;font-size:16px;padding:11px 14px;border:1.5px solid var(--line);border-radius:9px}
input:focus{outline:none;border-color:var(--red)}
button{width:100%;margin-top:14px;font:inherit;font-size:16px;font-weight:900;padding:12px;border:0;border-radius:9px;background:var(--red);color:var(--gold);cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
.err{min-height:1.5em;margin:10px 0 0;font-size:13px;color:var(--red)}
.foot{margin-top:18px;font-size:12px;color:var(--muted);text-align:center}
body{background:#f7f5f2;min-height:100%;height:auto;padding:24px 16px}
.box{background:white;border-color:#e8e4e1;border-top-color:#c71424;box-shadow:0 16px 48px #38211b0d;max-width:408px;padding:clamp(22px,6vw,36px)}
.box button{background:#c71424;color:white}
.box input:focus-visible{outline:3px solid #ffe4df;outline-offset:2px}
body{background:linear-gradient(120deg,#fff 0 52%,#fff1f2 52% 74%,#ffe4e8 74%);color:#242124}
.box{border:0;border-radius:22px;box-shadow:0 20px 60px #061d2f33}
.box .tag{color:#ac0015;background:#ffedef;border-radius:6px;padding:5px 12px}
.box button{background:#d50019}
.box input:focus{border-color:#d50019;outline:3px solid #ffe0e5}
</style>
</head>
<body>
<form class="box" id="f">
  <img src="__LOGO__" alt="MACTION 连锁 | 绩效 | 资本">
  <span class="tag">企业运营系统</span>
  <label for="pw">请输入密码</label>
  <input id="pw" type="password" autocomplete="current-password" required autofocus>
  <button id="go" type="submit">登入</button>
  <p class="err" id="err" role="alert"></p>
  <p class="foot">仅限 Maction 内部同事使用</p>
</form>
<script>
const P=__PAYLOAD__;
const u=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function unlock(pw){
  const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(pw),"PBKDF2",false,["deriveKey"]);
  const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt:u(P.s),iterations:P.n,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["decrypt"]);
  const html=new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:u(P.i)},key,u(P.c)));
  try{sessionStorage.setItem("maction-pw",pw)}catch(e){}
  document.open();
  document.write('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><style>body{margin:0}img{max-width:100%}[hidden]{display:none!important}</style></head><body>'+html+'</body></html>');
  document.close();
}
const f=document.getElementById("f"),go=document.getElementById("go"),err=document.getElementById("err");
f.addEventListener("submit",async e=>{
  e.preventDefault();go.disabled=true;go.textContent="验证中…";err.textContent="";
  try{await unlock(document.getElementById("pw").value)}
  catch(x){go.disabled=false;go.textContent="登入";err.textContent="密码不正确，请重新输入。"}
});
let saved=null;try{saved=sessionStorage.getItem("maction-pw")}catch(e){}
if(saved)unlock(saved).catch(()=>{try{sessionStorage.removeItem("maction-pw")}catch(e){}});
</script>
</body>
</html>
"""

PC_CARD = """
  <div class="pc-lock" data-pc="__PAYLOAD__">
    <form class="pc-form">
      <b>此部分为 P&amp;C 机密资料</b>
      <p>仅限管理层与相关同事查看。请输入 P&amp;C 密码解锁。</p>
      <div class="pc-row">
        <label class="pc-sr" for="pc-pw-__N__">P&amp;C 密码</label>
        <input id="pc-pw-__N__" type="password" autocomplete="off" placeholder="P&amp;C 密码" required>
        <button type="submit">解锁</button>
      </div>
      <p class="pc-err" role="alert"></p>
    </form>
  </div>
"""

PC_SCRIPT = """
<style>
.pc-close{float:right;position:sticky;top:76px;z-index:3;background:var(--red);color:white;border:0;border-radius:8px;padding:10px 16px;cursor:pointer;font-weight:700}
.pc-lock{margin-top:16px;border:2px dashed var(--red);border-radius:12px;padding:22px;background:var(--surface-2)}
.pc-form b{display:block;font-size:16px;font-weight:900;color:var(--red)}
.pc-form p{margin:6px 0 0;font-size:14px;color:var(--muted)}
.pc-row{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}
.pc-row input{flex:1 1 200px;min-width:0;font:inherit;font-size:15px;padding:9px 12px;border:1.5px solid var(--line);border-radius:8px;background:#fff}
.pc-row input:focus{outline:none;border-color:var(--red)}
.pc-row button{font:inherit;font-weight:900;padding:9px 20px;border:0;border-radius:8px;background:var(--red);color:var(--gold);cursor:pointer}
.pc-row button:disabled{opacity:.6;cursor:wait}
.pc-err{color:var(--red)!important;min-height:1.4em}
.pc-sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
</style>
<script>
(function(){
  var u=function(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)})};
  try{sessionStorage.removeItem('maction-pc')}catch(e){}
  document.querySelectorAll('.pc-lock').forEach(function(lock){
    const sec=lock.closest('section'), original=sec.innerHTML;
    let generation=0;
    function reset(){
      generation++;
      sec.innerHTML=original;
      sec.querySelector('input').value='';
    }
    if(sec.id==='commission'){
      document.addEventListener('commission-lock',reset);
      window.addEventListener('pagehide',reset);
    }
    sec.addEventListener('submit',async function(e){
      const f=e.target;
      if(!f.matches('.pc-form'))return;
      e.preventDefault();
      const request=++generation,btn=f.querySelector('button'),err=f.querySelector('.pc-err');
      btn.disabled=true;btn.textContent='验证中…';err.textContent='';
      try{
        const P=JSON.parse(new TextDecoder().decode(u(f.closest('.pc-lock').dataset.pc)));
        const input=f.querySelector('input');
        const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(input.value),'PBKDF2',false,['deriveKey']);
        input.value='';
        const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:u(P.s),iterations:P.n,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
        const html=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u(P.i)},key,u(P.c)));
        if(request!==generation)return;
        sec.innerHTML=html;
        const close=document.createElement('button');
        close.type='button';close.className='pc-close';close.textContent='立即上锁';
        close.onclick=()=>{reset();sec.querySelector('input').focus()};
        sec.prepend(close);
      }catch(x){btn.disabled=false;btn.textContent='解锁';err.textContent='P&C 密码不正确，请重新输入。'}
    });
  });
})();
</script>
"""

if __name__ == "__main__":
    main()
