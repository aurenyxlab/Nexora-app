import os, json, time, hmac, hashlib, secrets, re, base64, threading
from urllib.parse import unquote
from flask import Flask, request, jsonify, Response, send_from_directory

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 60 * 1024 * 1024
DB, UP = 'data.json', 'uploads'
os.makedirs(UP, exist_ok=True)
lock = threading.Lock()
db = {'users': {}, 'contacts': {}, 'messages': [], 'market': [], 'reels': [], 'secret': secrets.token_hex(32)}
if os.path.exists(DB):
    db.update(json.load(open(DB, encoding='utf8')))
sessions = {}

def save():
    with lock:
        json.dump(db, open(DB, 'w', encoding='utf8'), ensure_ascii=False)

# ---------- التشفير (مكتبات بايثون الأساسية فقط، بدون تثبيت إضافي) ----------
def K(tag): return hmac.new(bytes.fromhex(db['secret']), tag, hashlib.sha256).digest()
def stream(key, nonce, n):
    out, i = b'', 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, 'big'), hashlib.sha256).digest(); i += 1
    return out[:n]
def enc(t):
    d = t.encode(); nonce = secrets.token_bytes(16)
    c = bytes(a ^ b for a, b in zip(d, stream(K(b'enc'), nonce, len(d))))
    tag = hmac.new(K(b'mac'), nonce + c, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + c).decode()
def dec(s):
    try:
        r = base64.b64decode(s); nonce, tag, c = r[:16], r[16:48], r[48:]
        if not hmac.compare_digest(tag, hmac.new(K(b'mac'), nonce + c, hashlib.sha256).digest()): return '?'
        return bytes(a ^ b for a, b in zip(c, stream(K(b'enc'), nonce, len(c)))).decode()
    except Exception:
        return '?'
def vip(ph):
    h = hmac.new(bytes.fromhex(db['secret']), (ph + str(int(time.time() // 120))).encode(), hashlib.sha256).digest()
    return f"{h[0] % 223 + 1}.{h[1]}.{h[2]}.{h[3]}"
def left(): return 120 - int(time.time() % 120)
def clean(p): return re.sub(r'[^\d+]', '', str(p or ''))
def hpw(p, salt): return hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), 120000).hex()
def me(): return sessions.get(request.headers.get('Authorization', '').replace('Bearer ', ''))
def err(m, c=400): return jsonify(error=m), c

@app.before_request
def gate():
    if request.path.startswith('/api/') and request.path not in ('/api/login', '/api/register') and not me():
        return err('سجّل الدخول', 401)

@app.route('/')
def index(): return Response(HTML, mimetype='text/html')

# ---------- المصادقة ----------
@app.post('/api/register')
def register():
    b = request.get_json(silent=True) or {}; ph = clean(b.get('phone'))
    if len(ph) < 6 or not b.get('name') or len(str(b.get('password', ''))) < 4: return err('بيانات غير صالحة')
    if ph in db['users']: return err('الرقم مسجل مسبقاً', 409)
    salt = secrets.token_hex(16)
    db['users'][ph] = {'name': str(b['name'])[:40], 'salt': salt, 'pass': hpw(str(b['password']), salt)}
    db['contacts'][ph] = []; save(); return jsonify(ok=True)

@app.post('/api/login')
def login():
    b = request.get_json(silent=True) or {}; ph = clean(b.get('phone')); u = db['users'].get(ph)
    if not u or not hmac.compare_digest(hpw(str(b.get('password', '')), u['salt']), u['pass']): return err('رقم أو كلمة سر خاطئة', 401)
    t = secrets.token_hex(24); sessions[t] = ph; return jsonify(token=t)

@app.get('/api/me')
def whoami():
    m = me(); return jsonify(phone=m, name=db['users'][m]['name'], ip=vip(m), left=left())

# ---------- جهات الاتصال ----------
@app.get('/api/contacts')
def contacts():
    return jsonify([{'phone': n, 'name': db['users'].get(n, {}).get('name'), 'ip': vip(n)} for n in db['contacts'].get(me(), [])])

@app.post('/api/contacts')
def add_contact():
    m = me(); ph = clean((request.get_json(silent=True) or {}).get('phone'))
    if ph == m: return err('لا يمكنك إضافة نفسك')
    if ph not in db['users']: return err('هذا الرقم غير موجود في الموقع', 404)
    if ph not in db['contacts'][m]: db['contacts'][m].append(ph); save()
    return jsonify(ok=True, name=db['users'][ph]['name'])

# ---------- الرسائل (مشفرة) ----------
@app.route('/api/messages/<o>', methods=['GET', 'POST'])
def messages(o):
    m = me()
    if o not in db['users']: return err('الرقم غير موجود', 404)
    if o not in db['contacts'][m] and m not in db['contacts'].get(o, []): return err('أضف الرقم أولاً', 403)
    if request.method == 'POST':
        t = str((request.get_json(silent=True) or {}).get('text', ''))[:2000]
        if not t: return err('فارغ')
        db['messages'].append({'from': m, 'to': o, 'c': enc(t), 't': time.time()}); save(); return jsonify(ok=True)
    l = [x for x in db['messages'] if (x['from'] == m and x['to'] == o) or (x['from'] == o and x['to'] == m)][-200:]
    return jsonify([{'mine': x['from'] == m, 'text': dec(x['c']), 't': x['t']} for x in l])

# ---------- الماركت ----------
@app.get('/api/market')
def market():
    m = me(); return jsonify([dict(i, mine=i['seller'] == m) for i in reversed(db['market'])])

@app.post('/api/market')
def sell():
    m = me(); b = request.get_json(silent=True) or {}
    try: price = float(b.get('price'))
    except Exception: price = -1
    if not b.get('title') or price < 0: return err('عنوان وسعر مطلوبان')
    img = b.get('image') or ''
    if img and (not img.startswith('data:image/') or len(img) > 3_000_000): return err('صورة غير صالحة أو كبيرة')
    db['market'].append({'id': secrets.token_hex(6), 'seller': m, 'sellerName': db['users'][m]['name'],
        'title': str(b['title'])[:80], 'desc': str(b.get('desc', ''))[:500], 'price': price, 'image': img, 't': time.time()})
    save(); return jsonify(ok=True)

@app.post('/api/market/<id>/buy')
def buy(id):
    m = me(); it = next((i for i in db['market'] if i['id'] == id), None)
    if not it: return err('غير موجود', 404)
    if it['seller'] != m and it['seller'] not in db['contacts'][m]: db['contacts'][m].append(it['seller']); save()
    return jsonify(seller=it['seller'], name=it['sellerName'])

@app.delete('/api/market/<id>')
def del_item(id):
    m = me(); it = next((i for i in db['market'] if i['id'] == id), None)
    if it and it['seller'] == m: db['market'].remove(it); save()
    return jsonify(ok=True)

# ---------- الريلز ----------
@app.get('/api/reels')
def reels():
    m = me()
    return jsonify([{'id': r['id'], 'file': r['file'], 'caption': r['caption'],
        'name': db['users'].get(r['user'], {}).get('name'), 'mine': r['user'] == m, 't': r['t']} for r in reversed(db['reels'])])

@app.post('/api/reels')
def up_reel():
    ext = {'video/mp4': '.mp4', 'video/webm': '.webm', 'video/quicktime': '.mov'}.get(request.mimetype)
    if not ext: return err('استخدم mp4 أو webm')
    fn = secrets.token_hex(10) + ext; path = os.path.join(UP, fn)
    try:
        with open(path, 'wb') as f:
            while True:
                c = request.stream.read(65536)
                if not c: break
                f.write(c)
    except Exception:
        if os.path.exists(path): os.remove(path)
        return err('الحد 60MB', 413)
    db['reels'].append({'id': fn, 'file': fn, 'user': me(), 'caption': unquote(request.headers.get('X-Caption', ''))[:200], 't': time.time()})
    save(); return jsonify(ok=True)

@app.delete('/api/reels/<id>')
def del_reel(id):
    r = next((x for x in db['reels'] if x['id'] == id), None)
    if r and r['user'] == me():
        db['reels'].remove(r)
        p = os.path.join(UP, os.path.basename(r['file']))
        if os.path.exists(p): os.remove(p)
        save()
    return jsonify(ok=True)

@app.route('/media/<path:f>')   # يدعم Range تلقائياً، وهذا يحل مشكلة تشغيل الريلز
def media(f): return send_from_directory(UP, os.path.basename(f), conditional=True)

# ---------- الواجهة ----------
HTML = r'''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>موقع التواصل</title>
<style>
:root{--cyan:#13eafa}
*{box-sizing:border-box}
body{margin:0;background:#0b0715;color:#fff;font-family:system-ui,sans-serif}
.wrap{max-width:720px;margin:auto;padding:14px 14px 90px}
h2{color:var(--cyan)}
input,textarea{width:100%;padding:12px;margin:8px 0;background:#0b0715;color:#fff;border:1px solid #563477;border-radius:10px;font:inherit}
button{background:#241039;color:#fff;border:1px solid var(--cyan);border-radius:10px;padding:10px 16px;font:inherit;cursor:pointer}
button:hover{box-shadow:0 0 12px #13eafa55}
nav{position:fixed;bottom:0;left:0;right:0;display:flex;background:#160d25;border-top:1px solid #563477}
nav button{flex:1;border:0;border-radius:0;background:none;padding:16px 4px}
nav button.on{color:var(--cyan);border-top:2px solid var(--cyan)}
.sec{display:none}.sec.on{display:block}
.secure{background:#100a1c;border:1px solid var(--cyan);border-radius:14px;padding:12px;margin-bottom:14px;font-size:14px}
.secure b{color:var(--cyan);direction:ltr;display:inline-block}
.market-options{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:18px 0}
.market-option{background:#160d25;border:1px solid var(--cyan);border-radius:14px;padding:20px;color:white;text-align:center}
.market-option:hover{background:#241039;box-shadow:0 0 12px #13eafa55}
.market-option strong{display:block;color:var(--cyan);font-size:18px;margin-bottom:8px}
.market-card{background:#100a1c;border:1px solid #563477;border-radius:14px;padding:15px;margin:14px 0}
.market-card img{width:100%;max-height:220px;object-fit:contain;border-radius:10px;margin-top:10px}
.market-card button{margin-top:10px}
.market-contact{display:none;background:#100a1c;border:1px solid var(--cyan);border-radius:14px;padding:16px;margin-top:15px}
.market-contact button{margin:6px}
.market-form input,.market-form textarea{width:100%;padding:12px;margin:8px 0;background:#0b0715;color:white;border:1px solid #563477;border-radius:10px}
.market-status{color:var(--cyan);margin-top:10px;overflow-wrap:anywhere}
@media(max-width:500px){.market-options{grid-template-columns:1fr}}
.contact{display:flex;justify-content:space-between;align-items:center;background:#100a1c;border:1px solid #563477;border-radius:14px;padding:12px;margin:8px 0;cursor:pointer}
.contact small{color:#9a86b8;direction:ltr;display:block}
#chat{height:50vh;overflow:auto;background:#100a1c;border:1px solid #563477;border-radius:14px;padding:10px;margin:10px 0}
.msg{max-width:78%;padding:8px 12px;border-radius:12px;margin:6px 0;overflow-wrap:anywhere}
.msg.me{background:#3a1a63;margin-right:auto}
.msg.ot{background:#1b2a3a;margin-left:auto}
.reel{background:#100a1c;border:1px solid #563477;border-radius:14px;padding:12px;margin:14px 0}
.reel video{width:100%;max-height:70vh;border-radius:10px;background:#000}
</style>
</head>
<body>
<div class="wrap">

<div id="auth" class="sec on">
  <h2>🔐 الدخول</h2>
  <input id="aName" placeholder="الاسم (للتسجيل فقط)">
  <input id="aPhone" placeholder="رقم الهاتف" inputmode="tel">
  <input id="aPass" type="password" placeholder="كلمة السر">
  <button onclick="login()">دخول</button>
  <button onclick="register()">إنشاء حساب</button>
  <div class="market-status" id="aSt"></div>
</div>

<div id="app" style="display:none">
  <div class="secure">🛡️ جلسة مشفّرة · عنوان IP الافتراضي: <b id="vip">-</b> · يتغير بعد <b id="cd">120</b>ث · <a href="#" onclick="logout()" style="color:var(--cyan)">خروج</a></div>

  <div id="home" class="sec on"><h2 id="hello"></h2><p>مرحباً بك. استخدم الشريط السفلي للتنقل بين التواصل والماركت والريلز.</p></div>

  <div id="talk" class="sec">
    <h2>💬 التواصل</h2>
    <div id="talkList">
      <input id="newNum" placeholder="أضف رقماً موجوداً في الموقع" inputmode="tel">
      <button onclick="addContact()">➕ إضافة</button>
      <div class="market-status" id="cSt"></div>
      <div id="contacts"></div>
    </div>
    <div id="talkChat" style="display:none">
      <button onclick="closeChat()">⬅ رجوع</button> <b id="chatName"></b>
      <div id="chat"></div>
      <input id="msgIn" placeholder="اكتب رسالة..." onkeydown="if(event.key==='Enter')sendMsg()">
      <button onclick="sendMsg()">إرسال 🔒</button>
    </div>
  </div>

  <div id="market" class="sec">
    <h2>🛒 الماركت</h2>
    <div class="market-options">
      <button class="market-option" onclick="mk('buy')"><strong>🛍️ شراء</strong>تصفح المنتجات</button>
      <button class="market-option" onclick="mk('sell')"><strong>💰 بيع</strong>أضف منتجاً</button>
    </div>
    <div id="mBuy" style="display:none"><div id="mList"></div></div>
    <div id="mSell" class="market-form" style="display:none">
      <input id="sTitle" placeholder="اسم المنتج">
      <input id="sPrice" type="number" placeholder="السعر">
      <textarea id="sDesc" rows="3" placeholder="الوصف"></textarea>
      <input id="sImg" type="file" accept="image/*">
      <button onclick="sell()">نشر المنتج</button>
    </div>
    <div class="market-contact" id="mContact">
      <b>تواصل مع البائع:</b>
      <div class="market-status" id="mSeller"></div>
      <button onclick="chatSeller()">💬 راسل البائع</button>
      <button onclick="this.parentNode.style.display='none'">إغلاق</button>
    </div>
    <div class="market-status" id="mSt"></div>
  </div>

  <div id="reels" class="sec">
    <h2>🎬 الريلز</h2>
    <input id="rCap" placeholder="وصف الريل">
    <input id="rFile" type="file" accept="video/mp4,video/webm,video/quicktime">
    <button onclick="upReel()">رفع</button>
    <div class="market-status" id="rSt"></div>
    <div id="rList"></div>
  </div>

  <nav>
    <button class="on" onclick="go('home',this)">🏠</button>
    <button onclick="go('talk',this)">💬 تواصل</button>
    <button onclick="go('market',this)">🛒 ماركت</button>
    <button onclick="go('reels',this)">🎬 ريلز</button>
  </nav>
</div>
</div>

<script>
let T=localStorage.tok||'',ME=null,cur=null,sellerPhone=null,timer=null,poll=null,left=120;
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(u,m='GET',b,h={}){
  const o={method:m,headers:{...h,...(T?{Authorization:'Bearer '+T}:{})}};
  if(b!==undefined){if(b instanceof File){o.body=b}else{o.body=JSON.stringify(b);o.headers['Content-Type']='application/json'}}
  const r=await fetch(u,o);const d=await r.json().catch(()=>({}));
  if(r.status===401&&T){logout();}
  if(!r.ok)throw new Error(d.error||'خطأ');return d;
}
async function register(){try{await api('/api/register','POST',{name:$('aName').value,phone:$('aPhone').value,password:$('aPass').value});$('aSt').textContent='تم التسجيل، سجّل الدخول الآن';}catch(e){$('aSt').textContent=e.message}}
async function login(){try{const d=await api('/api/login','POST',{phone:$('aPhone').value,password:$('aPass').value});T=d.token;localStorage.tok=T;start()}catch(e){$('aSt').textContent=e.message}}
function logout(){localStorage.tok='';T='';clearInterval(timer);clearInterval(poll);$('app').style.display='none';$('auth').className='sec on'}
async function start(){
  try{ME=await api('/api/me')}catch{return}
  $('auth').className='sec';$('app').style.display='block';$('hello').textContent='أهلاً '+ME.name+' 👋 ('+ME.phone+')';
  left=ME.left;tick();clearInterval(timer);timer=setInterval(tick,1000);loadContacts();
}
async function tick(){
  if(left<=0){try{ME=await api('/api/me');left=ME.left}catch{}}else left--;
  $('vip').textContent=ME.ip;$('cd').textContent=left;
}
function go(id,b){
  document.querySelectorAll('#app .sec').forEach(s=>s.classList.remove('on'));$(id).classList.add('on');
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
  if(id==='talk')loadContacts();if(id==='reels')loadReels();
}
async function loadContacts(){
  try{const l=await api('/api/contacts');
  $('contacts').innerHTML=l.map(c=>`<div class="contact" onclick="openChat('${esc(c.phone)}','${esc(c.name)}')"><div>${esc(c.name)}<small>${esc(c.phone)}</small></div><small>🔒 ${esc(c.ip)}</small></div>`).join('')||'<p>لا توجد جهات اتصال بعد</p>'}catch{}
}
async function addContact(){try{const d=await api('/api/contacts','POST',{phone:$('newNum').value});$('cSt').textContent='✅ تمت إضافة '+d.name;$('newNum').value='';loadContacts()}catch(e){$('cSt').textContent='❌ '+e.message}}
function openChat(ph,name){cur=ph;$('chatName').textContent=name+' ('+ph+')';$('talkList').style.display='none';$('talkChat').style.display='block';loadMsgs();clearInterval(poll);poll=setInterval(loadMsgs,3000)}
function closeChat(){cur=null;clearInterval(poll);$('talkChat').style.display='none';$('talkList').style.display='block'}
async function loadMsgs(){if(!cur)return;try{const l=await api('/api/messages/'+cur);const c=$('chat');const down=c.scrollTop+c.clientHeight>=c.scrollHeight-30;
  c.innerHTML=l.map(m=>`<div class="msg ${m.mine?'me':'ot'}">${esc(m.text)}</div>`).join('');if(down)c.scrollTop=c.scrollHeight}catch{}}
async function sendMsg(){const t=$('msgIn').value.trim();if(!t||!cur)return;$('msgIn').value='';try{await api('/api/messages/'+cur,'POST',{text:t});loadMsgs()}catch(e){alert(e.message)}}
function mk(w){$('mBuy').style.display=w==='buy'?'block':'none';$('mSell').style.display=w==='sell'?'block':'none';$('mContact').style.display='none';if(w==='buy')loadMarket()}
async function loadMarket(){
  try{const l=await api('/api/market');
  $('mList').innerHTML=l.map(i=>`<div class="market-card"><strong>${esc(i.title)}</strong> — <span style="color:var(--cyan)">${esc(i.price)}</span><p>${esc(i.desc)}</p><small>البائع: ${esc(i.sellerName)}</small>${i.image?`<img src="${esc(i.image)}">`:''}<br>${i.mine?`<button onclick="delItem('${i.id}')">🗑️ حذف</button>`:`<button onclick="buy('${i.id}')">🛍️ شراء</button>`}</div>`).join('')||'<p>لا توجد منتجات</p>'}catch(e){$('mSt').textContent=e.message}
}
async function buy(id){try{const d=await api('/api/market/'+id+'/buy','POST',{});sellerPhone=d.seller;$('mSeller').textContent=d.name+' — '+d.seller;$('mContact').style.display='block';$('mContact').scrollIntoView()}catch(e){$('mSt').textContent=e.message}}
function chatSeller(){go('talk',document.querySelectorAll('nav button')[1]);openChat(sellerPhone,'البائع')}
async function delItem(id){await api('/api/market/'+id,'DELETE');loadMarket()}
async function sell(){
  try{let img='';const f=$('sImg').files[0];
  if(f){img=await new Promise(r=>{const x=new FileReader();x.onload=()=>{const im=new Image();im.onload=()=>{const k=Math.min(1,800/im.width),c=document.createElement('canvas');c.width=im.width*k;c.height=im.height*k;c.getContext('2d').drawImage(im,0,0,c.width,c.height);r(c.toDataURL('image/jpeg',.7))};im.src=x.result};x.readAsDataURL(f)})}
  await api('/api/market','POST',{title:$('sTitle').value,price:$('sPrice').value,desc:$('sDesc').value,image:img});
  $('mSt').textContent='✅ تم النشر';['sTitle','sPrice','sDesc','sImg'].forEach(i=>$(i).value='');mk('buy')}catch(e){$('mSt').textContent='❌ '+e.message}
}
async function upReel(){
  const f=$('rFile').files[0];if(!f)return $('rSt').textContent='اختر فيديو';
  $('rSt').textContent='⏳ جاري الرفع...';
  try{await api('/api/reels','POST',f,{'Content-Type':f.type||'video/mp4','X-Caption':encodeURIComponent($('rCap').value)});
  $('rSt').textContent='✅ تم الرفع';$('rCap').value='';$('rFile').value='';loadReels()}catch(e){$('rSt').textContent='❌ '+e.message}
}
async function loadReels(){
  try{const l=await api('/api/reels');
  $('rList').innerHTML=l.map(r=>`<div class="reel"><b>${esc(r.name)}</b><p>${esc(r.caption)}</p><video src="/media/${esc(r.file)}" controls playsinline preload="metadata"></video>${r.mine?`<br><button onclick="delReel('${esc(r.id)}')">🗑️ حذف</button>`:''}</div>`).join('')||'<p>لا توجد ريلز بعد</p>';
  const io=new IntersectionObserver(es=>es.forEach(e=>{if(!e.isIntersecting)e.target.pause()}),{threshold:.3});document.querySelectorAll('#rList video').forEach(v=>io.observe(v))}catch(e){$('rSt').textContent=e.message}
}
async function delReel(id){await api('/api/reels/'+id,'DELETE');loadReels()}
if(T)start();
</script>
</body>
</html>'''

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000, threaded=True)

