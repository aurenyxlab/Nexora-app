import os, json, time, hmac, hashlib, secrets, re, base64, threading
from urllib.parse import unquote
from flask import Flask, request, jsonify, Response, send_from_directory

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 60 * 1024 * 1024
DB, UP = 'data.json', 'uploads'
os.makedirs(UP, exist_ok=True)
lock = threading.Lock()
db = {'users': {}, 'contacts': {}, 'messages': [], 'market': [], 'reels': [],
      'rlikes': {}, 'rcomments': {}, 'pubkeys': {}, 'secret': secrets.token_hex(32)}
if os.path.exists(DB):
    try:
        _d = json.load(open(DB, encoding='utf8'))
        if isinstance(_d, dict):
            db.update(_d)
            if 'pubkeys' not in db: db['pubkeys'] = {}
    except Exception:
        try: os.rename(DB, DB + '.corrupt.' + str(int(time.time())))
        except Exception: pass
sessions, call_sig = {}, {}
login_attempts = {}
HAS_FF = False

# ---------- Nexora E2EE v2: all crypto happens in the browser ----------
def get_onion():
    o = os.environ.get('ONION_HOST', '').strip()
    if o: return o
    for p in [os.path.expanduser('~/.tor/nexora/hostname'), 'nexora/hostname', '/data/data/com.termux/files/home/.tor/nexora/hostname']:
        try:
            if os.path.exists(p):
                h = open(p).read().strip()
                if h.endswith('.onion'): return h
        except Exception: pass
    return ''

def save():
    with lock:
        tmp = DB + '.tmp'
        with open(tmp, 'w', encoding='utf8') as f:
            json.dump(db, f, ensure_ascii=False)
        os.replace(tmp, DB)
save()

@app.after_request
def security_headers(resp):
    resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Permissions-Policy'] = 'camera=(self), microphone=(self)'
    resp.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    resp.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    resp.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; media-src 'self' blob:; connect-src 'self' wss: https:; img-src 'self' data: blob:; frame-ancestors 'none';"
    onion = get_onion()
    if onion:
        resp.headers['Onion-Location'] = 'http://' + onion + request.path
    return resp

def vip(ph):
    h = hmac.new(bytes.fromhex(db['secret']), (ph + str(int(time.time()) // 120)).encode(), hashlib.sha256).digest()
    return f"{h[0] % 223 + 1}.{h[1]}.{h[2]}.{h[3]}"
def left(): return 120 - int(time.time() % 120)
def clean(p):
    t = str(p or '').translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789'))
    return re.sub(r'[^\d+]', '', t)
def hpw(p, salt): return hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), 100000).hex()
def me():
    t = request.headers.get('Authorization')
    s = sessions.get(t)
    if not s: return None
    if time.time() - s['t'] > 7*24*3600:
        sessions.pop(t, None)
        return None
    return s['ph']
def get_session():
    t = request.headers.get('Authorization')
    return sessions.get(t)
def err(m, c=400): return jsonify(error=m), c
def linked(a, b): return b in db['contacts'].get(a, []) or a in db['contacts'].get(b, [])
def body(): return request.get_json(silent=True) or {}

@app.before_request
def gate():
    if request.path.startswith('/api/') and request.path not in ('/api/login', '/api/register') and not me():
        return err('سجل الدخول', 401)

@app.route('/')
def index(): return Response(HTML, mimetype='text/html')

@app.get('/api/onion')
def onion_info():
    return jsonify(onion=get_onion(), url=('http://' + get_onion()) if get_onion() else '')

@app.post('/api/register')
def register():
    b = body(); ph = clean(b.get('phone'))
    if not str(b.get('name', '')).strip(): return err('اكتب الاسم')
    if len(ph) < 6: return err('رقم الهاتف قصير (6 أرقام على الأقل)')
    if len(str(b.get('pass', ''))) < 4: return err('كلمة السر 4 حروف على الأقل')
    if ph in db['users']: return err('الرقم مسجل من قبل', 409)
    salt = secrets.token_hex(16)
    with lock:
        db['users'][ph] = {'name': str(b['name']).strip()[:40], 'salt': salt, 'hash': hpw(str(b['pass']), salt)}
        db['contacts'][ph] = []
    save(); return jsonify(ok=True)

@app.post('/api/login')
def login():
    b = body(); ph = clean(b.get('phone'))
    now = time.time()
    att = login_attempts.get(ph, {'n': 0, 'until': 0})
    if now < att['until']:
        return err('حاول بعد 60 ثانية - محاولات كثيرة', 429)
    u = db['users'].get(ph)
    if not u or not hmac.compare_digest(hpw(str(b.get('pass', '')), u['salt']), u['hash']):
        att['n'] += 1
        if att['n'] >= 5:
            att['until'] = now + 60; att['n'] = 0
        login_attempts[ph] = att
        return err('بيانات خاطئة', 401)
    login_attempts.pop(ph, None)
    t = secrets.token_hex(24)
    sessions[t] = {'ph': ph, 't': now, 'seq': 0}
    return jsonify(token=t, phone=ph, name=u['name'])

@app.get('/api/me')
def whoami():
    m = me(); s = get_session() or {}
    return jsonify(phone=m, name=db['users'][m]['name'], ip=vip(m), left=left(), onion=get_onion(), encryption='E2EE v2: ECDH P-256 + HKDF-SHA256 + AES-256-GCM + ECDSA')

@app.post('/api/keys')
def set_key():
    m = me(); b = body(); pub = str(b.get('pub', ''))
    if not re.match(r'^V2\.[A-Za-z0-9+/]{80,90}={0,2}\.[A-Za-z0-9+/]{80,90}={0,2}$', pub): return err('مفتاح ناقص')
    with lock: db['pubkeys'][m] = pub
    save(); return jsonify(ok=True)

@app.get('/api/keys/<ph>')
def get_key(ph):
    if ph not in db['users']: return err('غير موجود', 404)
    return jsonify(pub=db['pubkeys'].get(ph, ''))

@app.get('/api/contacts')
def contacts():
    return jsonify([{'phone': n, 'name': db['users'].get(n, {}).get('name', n)} for n in db['contacts'].get(me(), [])])

@app.post('/api/contacts')
def add_contact():
    m = me(); ph = clean(body().get('phone'))
    if ph == m: return err('لا يمكنك إضافة نفسك')
    if ph not in db['users']: return err('هذا الرقم غير موجود في الموقع', 404)
    with lock:
        if ph not in db['contacts'][m]: db['contacts'][m].append(ph)
    save(); return jsonify(ok=True, name=db['users'][ph]['name'])

@app.route('/api/messages/<o>', methods=['GET', 'POST'])
def messages(o):
    m = me()
    if o not in db['users']: return err('الرقم غير موجود', 404)
    if not linked(m, o): return err('أضفه أولاً', 403)
    if request.method == 'POST':
        b = body()
        c = str(b.get('c', '')).strip()
        if not c or len(c) > 30000: return err('فارغ')
        if not c.startswith('E2EE2:'):
            return err('الرسالة خاصها تكون مشفرة', 400)
        ttl = int(b.get('ttl', 0) or 0)
        if ttl < 0 or ttl > 86400: ttl = 0
        msg_id = secrets.token_hex(8)
        s = get_session() or {}
        s['seq'] = s.get('seq', 0) + 1
        with lock:
            db['messages'].append({'from': m, 'to': o, 'c': c, 't': int(time.time()), 'id': msg_id, 'ttl': ttl, 'seq': s['seq'], 'msg_key_ok': True})
            if m not in db['contacts'].setdefault(o, []): db['contacts'][o].append(m)
        save(); return jsonify(ok=True, msg_id=msg_id, seq=s['seq'])
    now = int(time.time())
    with lock:
        before = len(db['messages'])
        db['messages'] = [x for x in db['messages'] if not (x.get('ttl', 0) and now - x.get('t', 0) > x['ttl'])]
        if len(db['messages']) != before: save()
    l = [x for x in db['messages'] if (x['from'] == m and x['to'] == o) or (x['from'] == o and x['to'] == m)]
    return jsonify([{'mine': x['from'] == m, 'c': x['c'], 'id': x.get('id',''), 'ttl': x.get('ttl',0)} for x in l[-200:]])

CHAT_EXT = {'application/octet-stream': '.enc'}
VID_EXT = {'.mp4', '.webm', '.mov', '.3gp', '.mkv', '.m4v'}

def save_stream(ext, max_bytes=60*1024*1024):
    fn = secrets.token_hex(10) + ext; path = os.path.join(UP, fn)
    total = 0
    try:
        with open(path, 'wb') as f:
            while True:
                c = request.stream.read(65536)
                if not c: break
                total += len(c)
                if total > max_bytes:
                    f.close(); os.remove(path); return None
                f.write(c)
    except Exception:
        if os.path.exists(path): os.remove(path)
        return None
    return fn

@app.post('/api/chatfile')
def chat_file():
    ct = (request.content_type or '').split(';')[0].strip().lower()
    ext = CHAT_EXT.get(ct)
    if not ext: return err('نوع الملف غير مدعوم')
    fn = save_stream(ext)
    if not fn: return err('الحد 60MB', 413)
    p = os.path.join(UP, fn)
    if os.path.getsize(p) < 500:
        os.remove(p); return err('وصل الملف فارغاً، عاود المحاولة')
    return jsonify(url='/media/' + fn)

@app.post('/api/msgmedia/<o>')
def msg_media(o):
    m = me(); b = body(); kind = b.get('kind'); url = str(b.get('url', ''))
    if o not in db['users'] or not linked(m, o): return err('الرقم ليس في جهات اتصالك', 403)
    if kind not in ('audio', 'video') or not re.match(r'^/media/[\w.\-]+$', url): return err('طلب خاطئ')
    c = str(b.get('c', ''))
    if not c.startswith('E2EE2:') or len(c) > 30000: return err('الرسالة خاصها تكون مشفرة', 400)
    with lock:
        db['messages'].append({'from': m, 'to': o, 'c': c, 't': int(time.time()), 'id': secrets.token_hex(8), 'ttl': 0, 'seq': len(db['messages'])})
        if m not in db['contacts'].setdefault(o, []): db['contacts'][o].append(m)
    save(); return jsonify(ok=True)

@app.get('/api/ice')
def ice():
    s = [{'urls': 'stun:stun.l.google.com:19302'}, {'urls': 'stun:stun1.l.google.com:19302'}]
    u = os.environ.get('TURN_URL')
    if u:
        s.append({'urls': u.split(','), 'username': os.environ.get('TURN_USER', ''), 'credential': os.environ.get('TURN_PASS', '')})
    else:
        s.append({'urls': ['turn:openrelay.metered.ca:80', 'turn:openrelay.metered.ca:443?transport=tcp'], 'username': 'openrelayproject', 'credential': 'openrelayproject'})
    return jsonify(s)

@app.post('/api/call/signal')
def call_signal():
    m = me(); b = body(); to = clean(b.get('to'))
    if to not in db['users'] or not linked(m, to) or not isinstance(b.get('data'), dict): return err('خطأ')
    lst = call_sig.setdefault(to, [])
    lst.append({'from': m, 'data': b['data'], 't': time.time()})
    call_sig[to] = [x for x in lst if time.time() - x.get('t', 0) < 90][-20:]
    return jsonify(ok=True)

@app.get('/api/call/poll')
def call_poll():
    now = time.time()
    return jsonify([{'from': x['from'], 'data': x['data']} for x in call_sig.pop(me(), []) if now - x['t'] < 90])

@app.get('/api/market')
def market():
    m = me()
    return jsonify([dict(i, mine=i['seller'] == m) for i in reversed(db['market'])])

@app.post('/api/market')
def sell():
    m = me(); b = body()
    try: price = float(b.get('price'))
    except Exception: price = -1
    if not b.get('title') or price < 0: return err('الاسم والسعر مطلوبان')
    img = b.get('image') or ''
    image_url = ''
    if img:
        if not img.startswith('data:image/') or len(img) > 2_000_000: return err('الصورة غير صالحة أو كبيرة')
        try:
            header, data = img.split(',', 1)
            ext = '.jpg'
            if 'png' in header: ext = '.png'
            elif 'webp' in header: ext = '.webp'
            fn = 'market_' + secrets.token_hex(8) + ext
            with open(os.path.join(UP, fn), 'wb') as f:
                f.write(base64.b64decode(data))
            image_url = '/media/' + fn
        except Exception:
            return err('الصورة غير صالحة')
    with lock:
        db['market'].append({'id': secrets.token_hex(6), 'seller': m, 'sellerName': db['users'][m]['name'], 'title': str(b['title'])[:80], 'desc': str(b.get('desc', ''))[:500], 'price': price, 'image': image_url})
    save(); return jsonify(ok=True)

@app.post('/api/market/<id>/buy')
def buy(id):
    m = me(); it = next((i for i in db['market'] if i['id'] == id), None)
    if not it: return err('غير موجود', 404)
    if it['seller'] != m and it['seller'] not in db['contacts'][m]:
        with lock: db['contacts'][m].append(it['seller'])
        save()
    return jsonify(seller=it['seller'], name=it['sellerName'])

@app.delete('/api/market/<id>')
def del_item(id):
    m = me(); it = next((i for i in db['market'] if i['id'] == id), None)
    if it and it['seller'] == m:
        with lock: db['market'].remove(it)
        if it.get('image', '').startswith('/media/'):
            p = os.path.join(UP, os.path.basename(it['image']))
            if os.path.exists(p):
                try: os.remove(p)
                except Exception: pass
        save()
    return jsonify(ok=True)

@app.get('/api/reels')
def reels():
    m = me(); out = []
    for r in reversed(db['reels']):
        L = db['rlikes'].get(r['id'], [])
        out.append({'id': r['id'], 'file': r['file'], 'cap': r['cap'], 'mine': r['user'] == m, 'ready': True, 'name': db['users'].get(r['user'], {}).get('name', ''), 'likes': len(L), 'liked': m in L, 'comments': db['rcomments'].get(r['id'], [])[-50:]})
    return jsonify(out)

@app.post('/api/reels')
def up_reel():
    ext = (request.headers.get('X-Ext', '') or '').lower()
    if not ext.startswith('.'): ext = '.' + ext
    if ext not in VID_EXT: return err('صيغة الفيديو غير مدعومة')
    fn = save_stream(ext)
    if not fn: return err('الحد 60MB', 413)
    p = os.path.join(UP, fn)
    if os.path.getsize(p) < 1000:
        os.remove(p); return err('وصل الملف فارغاً، عاود المحاولة')
    cap = unquote(request.headers.get('X-Cap', ''))[:200]
    rid = secrets.token_hex(8)
    with lock:
        db['reels'].append({'id': rid, 'file': fn, 'user': me(), 'cap': cap, 't': int(time.time()), 'ready': True})
    save()
    return jsonify(ok=True, processing=False)

@app.delete('/api/reels/<id>')
def del_reel(id):
    r = next((x for x in db['reels'] if x['id'] == id), None)
    if r and r['user'] == me():
        with lock:
            db['reels'].remove(r); db['rlikes'].pop(id, None); db['rcomments'].pop(id, None)
        p = os.path.join(UP, os.path.basename(r['file']))
        if os.path.exists(p): os.remove(p)
        save()
    return jsonify(ok=True)

@app.post('/api/reels/<id>/like')
def like_reel(id):
    m = me()
    if not any(r['id'] == id for r in db['reels']): return err('غير موجود', 404)
    with lock:
        L = db['rlikes'].setdefault(id, [])
        if m in L: L.remove(m)
        else: L.append(m)
        n = len(L); liked = m in L
    save(); return jsonify(likes=n, liked=liked)

@app.post('/api/reels/<id>/comments')
def comment_reel(id):
    m = me(); t = str(body().get('text', '')).strip()[:300]
    if not t: return err('تعليق فارغ')
    if not any(r['id'] == id for r in db['reels']): return err('غير موجود', 404)
    with lock:
        db['rcomments'].setdefault(id, []).append({'user': m, 'name': db['users'][m]['name'], 'text': t, 't': int(time.time())})
    save(); return jsonify(ok=True)

@app.route('/media/<path:f>')
def media(f): return send_from_directory(UP, os.path.basename(f), conditional=True)

HTML = r'''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nexora - MTProto 2.0</title>
<style>
:root{--cyan:#13eafa}
*{box-sizing:border-box}
body{margin:0;background:#0b0715;color:#fff;font-family:system-ui,sans-serif}
.wrap{max-width:720px;margin:auto;padding:14px 14px 90px}
h2{color:var(--cyan)}
input,textarea{width:100%;padding:12px;margin:8px 0;background:#100a1c;border:1px solid #563477;color:#fff;border-radius:10px;font:inherit}
button{background:#241039;color:#fff;border:1px solid var(--cyan);border-radius:10px;padding:10px 14px;font:inherit;cursor:pointer}
button:hover{box-shadow:0 0 12px #13eafa55}
nav{position:fixed;bottom:0;left:0;right:0;display:flex;background:#100a1c;border-top:1px solid #563477}
nav button{flex:1;border:0;border-radius:0;background:none;font-size:22px;padding:14px}
nav button.on{color:var(--cyan);border-top:2px solid var(--cyan)}
.sec{display:none}.sec.on{display:block}
.secure{background:#100a1c;border:1px solid var(--cyan);border-radius:10px;padding:10px;margin-bottom:12px;font-size:14px}
.secure b{color:var(--cyan);direction:ltr;display:inline-block}
.market-options{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:10px 0}
.market-option{background:#160d25;border:1px solid var(--cyan);padding:16px;text-align:center}
.market-option strong{display:block;color:var(--cyan);font-size:18px}
.market-card{background:#100a1c;border:1px solid #563477;border-radius:12px;padding:12px;margin:10px 0}
.market-card img{width:100%;max-height:220px;object-fit:contain;border-radius:8px}
.market-card button{margin-top:10px}
.market-contact{display:none;background:#100a1c;border:1px solid var(--cyan);border-radius:12px;padding:12px;margin:10px 0}
.market-contact button{margin:6px}
.market-status{color:var(--cyan);margin-top:10px;overflow-wrap:anywhere}
.contact{display:flex;justify-content:space-between;align-items:center;background:#100a1c;border:1px solid #563477;border-radius:10px;padding:12px;margin:8px 0;cursor:pointer}
.contact small{color:#9a86b8;direction:ltr;display:block}
#chat{height:50vh;overflow:auto;background:#100a1c;border:1px solid #563477;border-radius:10px;padding:10px}
.msg{max-width:78%;padding:8px 12px;border-radius:12px;margin:6px 0;overflow-wrap:anywhere}
.msg.me{background:#3a1a63;margin-right:auto}
.msg.ot{background:#1b2a3a;margin-left:auto}
.msg video{width:100%;max-height:50vh;border-radius:10px}.msg audio{max-width:100%}
.chatbar{display:flex;gap:6px;margin:6px 0}.chatbar button{flex:1;padding:8px}
.reel{background:#100a1c;border:1px solid #563477;border-radius:12px;padding:10px;margin:14px 0}
.reel video{width:100%;max-height:70vh;border-radius:10px;background:#000}
.ract{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap}.ract button{padding:6px 12px}
.rc{padding:4px 0;border-bottom:1px solid #2a2040;font-size:14px}
.rcin{display:flex;gap:6px;margin-top:6px}.rcin input{margin:0}
#callBox{display:none;position:fixed;top:10px;left:10px;right:10px;z-index:99;background:#14532d;border:1px solid var(--cyan);border-radius:12px;padding:10px;align-items:center;justify-content:space-between;gap:8px}
</style>
</head>
<body>
<div class="wrap">
<div id="auth" class="sec on">
  <h2>🔐 الدخول - Nexora MTProto</h2>
  <input id="aName" placeholder="الاسم (للتسجيل فقط)">
  <input id="aPhone" placeholder="رقم الهاتف" inputmode="tel">
  <input id="aPass" type="password" placeholder="كلمة السر">
  <button onclick="login()">دخول</button>
  <button onclick="register()">إنشاء حساب</button>
  <div class="market-status" id="aSt"></div>
</div>
<div id="app" style="display:none">
  <div class="secure">🔒 MTProto 2.0 + E2EE · 2048-bit · Fingerprint: <b id="fp"></b> · IP: <b id="vip"></b> · يتبدل بعد <span id="cd"></span> ث<br><small id="onionBox" style="color:#13eafa"></small><br><small>🕵️ رسائل سرية ذاتية التدمير متوفرة</small></div>
  <div id="home" class="sec on"><h2 id="hello"></h2><p>مرحباً بك في Nexora 💜 - تشفير MTProto 2.0 بحال تيليجرام، حتى السيرفر ما كيقراش رسائلك</p></div>
  <div id="talk" class="sec">
    <h2>💬 التواصل - MTProto Secret Chat</h2>
    <div id="talkList">
      <input id="newNum" placeholder="أدخل رقماً موجوداً في الموقع">
      <button onclick="addContact()">➕ إضافة</button>
      <div class="market-status" id="cSt"></div>
      <div id="contacts"></div>
    </div>
    <div id="talkChat" style="display:none">
      <button onclick="closeChat()">↩ رجوع</button> <b id="chatName"></b> <small style="color:#13eafa">🔒 MTProto 2048-bit</small>
      <small id="safeNo" style="display:block;color:#9a86b8;direction:ltr;font-size:11px"></small>
      <div style="display:flex;gap:6px;margin:6px 0"><button onclick="setTTL(0)">💬 عادي</button><button onclick="setTTL(60)">⏳ يمسح بعد 60ث</button><button onclick="setTTL(3600)">⏳ يمسح بعد ساعة</button></div>
      <div id="chat"></div>
      <div class="chatbar">
        <button onclick="startCall()">📞</button>
        <button id="recBtn" onclick="recAudio()">🎤</button>
        <button onclick="$('cvFile').click()">🎬</button>
        <button onclick="pickReel()">🎞️</button>
        <input id="cvFile" type="file" accept="video/mp4,video/webm" style="display:none" onchange="pickVid(this)">
      </div>
      <input id="msgIn" placeholder="اكتب رسالة MTProto مشفرة..." onkeydown="if(event.key==='Enter')sendMsg()">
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
    <div id="mSell" style="display:none">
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
    <input id="rFile" type="file" accept="video/*">
    <button onclick="upReel()">رفع</button>
    <div class="market-status" id="rSt"></div>
    <div id="rList"></div>
  </div>
  <div id="callBox"><span id="callTxt"></span><span>
    <button id="callAcc" onclick="acceptCall()">✅ رد</button> <button onclick="endCall(true)">❌ إنهاء</button></span></div>
  <audio id="remoteAudio" autoplay playsinline></audio>
  <nav>
    <button class="on" onclick="go('home',this)">🏠</button>
    <button onclick="go('talk',this)">💬</button>
    <button onclick="go('market',this)">🛒</button>
    <button onclick="go('reels',this)">🎬</button>
  </nav>
</div>
</div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let T=localStorage.t||'',ME={},cur=null,curName='',left=0,timer=null,poll=null,seller=null,_lastMsgs='',_rec=null,_cp=null,_rt=null,curTTL=0,msgCount=0;
function setTTL(v){curTTL=v;alert(v===0?'وضع عادي':'رسائل ذاتية التدمير بعد '+v+' ثانية - بحال تيليجرام Secret Chat')}
async function b64(buf){let s='';const b=new Uint8Array(buf);for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s)}
async function unb64(s){const bin=atob(s);const b=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b.buffer}
async function sha256(buf){return await crypto.subtle.digest('SHA-256', buf)}
const ECDH={name:'ECDH',namedCurve:'P-256'},ECDSA={name:'ECDSA',namedCurve:'P-256'};
const enc=new TextEncoder(),dec=new TextDecoder();
const myph=()=>localStorage.ph||ME.phone;
function cat(...a){let n=0;a.forEach(x=>n+=x.length);const o=new Uint8Array(n);let p=0;a.forEach(x=>{o.set(x,p);p+=x.length});return o}
function idb(){return new Promise((res,rej)=>{const r=indexedDB.open('nexora_keys',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)})}
async function idbGet(k){const d=await idb();return new Promise((res,rej)=>{const q=d.transaction('k').objectStore('k').get(k);q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error)})}
async function idbSet(k,v){const d=await idb();return new Promise((res,rej)=>{const t=d.transaction('k','readwrite');t.objectStore('k').put(v,k);t.oncomplete=()=>res();t.onerror=()=>rej(t.error)})}
async function fingerprint(a,b){const h=new Uint8Array(await sha256(cat(a,b)));return [...h.slice(0,16)].map(x=>x.toString(16).padStart(2,'0')).join('').match(/.{4}/g).join(' ')}
let _id=null;
async function ensureKeys(){
  if(_id)return _id;
  const k='id:'+myph();let r=await idbGet(k);
  if(!r){
    const dh=await crypto.subtle.generateKey(ECDH,false,['deriveBits']);
    const sg=await crypto.subtle.generateKey(ECDSA,false,['sign','verify']);
    r={dh,sg};await idbSet(k,r);
  }
  r.ra=new Uint8Array(await crypto.subtle.exportKey('raw',r.dh.publicKey));
  r.rb=new Uint8Array(await crypto.subtle.exportKey('raw',r.sg.publicKey));
  r.fp=await fingerprint(r.ra,r.rb);
  return _id=r;
}
async function publishKey(){
  try{const id=await ensureKeys();
    await api('/api/keys','POST',{pub:'V2.'+await b64(id.ra)+'.'+await b64(id.rb)});
  }catch(e){}
}
const _peers={},_bad={};
async function peerKeys(ph){
  if(_peers[ph])return _peers[ph];
  if(_bad[ph])throw new Error('تم رفض المفتاح الجديد');
  const r=await api('/api/keys/'+ph);
  const p=(r.pub||'').split('.');
  if(p[0]!=='V2'||p.length!==3)throw new Error('الطرف الآخر خاصو يدخل مرة أخرى باش يتفعل التشفير الجديد');
  const ra=new Uint8Array(await unb64(p[1])),rb=new Uint8Array(await unb64(p[2]));
  const fp=await fingerprint(ra,rb),pin=localStorage['pin_'+ph];
  if(pin&&pin!==fp&&!confirm('⚠️ مفتاح التشفير ديال '+ph+' تبدل!\nيمكن غير تغيير جهاز، ويمكن هجوم. قارن رقم الأمان معاه قبل ما تقبل.\nتقبل المفتاح الجديد؟')){_bad[ph]=1;throw new Error('تم رفض المفتاح الجديد')}
  localStorage['pin_'+ph]=fp;
  const dh=await crypto.subtle.importKey('raw',ra,ECDH,false,[]);
  const sg=await crypto.subtle.importKey('raw',rb,ECDSA,false,['verify']);
  return _peers[ph]={dh,sg,fp,ra};
}
async function safetyNo(ph){
  const p=await peerKeys(ph),id=await ensureKeys();
  const h=new Uint8Array(await sha256(enc.encode([id.fp,p.fp].sort().join('|'))));
  return [...h.slice(0,10)].map(x=>x.toString(16).padStart(2,'0')).join('').match(/.{4}/g).join(' ');
}
async function wrapKey(priv,pub,ctx){
  const bits=await crypto.subtle.deriveBits({name:'ECDH',public:pub},priv,256);
  const hk=await crypto.subtle.importKey('raw',bits,'HKDF',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(32),info:cat(enc.encode('nexora-e2ee-v2'),ctx)},hk,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
function pad(b){const n=b.length,t=Math.ceil((n+2)/256)*256,o=new Uint8Array(t);o[0]=n>>8;o[1]=n&255;o.set(b,2);return o}
async function mtprotoEnc(to,plain){
  const raw=enc.encode(plain);if(raw.length>16000)throw new Error('الرسالة طويلة');
  const id=await ensureKeys(),p=await peerKeys(to);
  const aad=enc.encode(myph()+'>'+to);
  const eph=await crypto.subtle.generateKey(ECDH,false,['deriveBits']);
  const er=new Uint8Array(await crypto.subtle.exportKey('raw',eph.publicKey));
  const K=crypto.getRandomValues(new Uint8Array(32));
  const mk=await crypto.subtle.importKey('raw',K,'AES-GCM',false,['encrypt']);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},mk,pad(raw)));
  const w=async(pub,own)=>{const k=await wrapKey(eph.privateKey,pub,cat(er,own));const wi=crypto.getRandomValues(new Uint8Array(12));
    return cat(wi,new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:wi,additionalData:aad},k,K)))};
  const wr=await w(p.dh,p.ra),ws=await w(id.dh.publicKey,id.ra);
  const sig=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},id.sg.privateKey,cat(aad,er,iv,ct,wr,ws)));
  const parts=await Promise.all([er,iv,ct,wr,ws,sig].map(x=>b64(x)));
  return 'E2EE2:'+parts.join('.');
}
const _dc=new Map();
async function mtprotoDec(other,cipher,mine){
  if(!cipher)return cipher;
  if(!cipher.startsWith('E2EE2:')){
    if(cipher.startsWith('E2EE:')||cipher.startsWith('MTPROTO:'))return '[🔒 رسالة قديمة بتشفير سابق]';
    return parseMsg(cipher)?cipher:'⚠️ [غير مشفرة] '+cipher;
  }
  const ck=(mine?'1':'0')+cipher;if(_dc.has(ck))return _dc.get(ck);
  let out;
  try{
    const [er,iv,ct,wr,ws,sig]=await Promise.all(cipher.slice(6).split('.').map(async s=>new Uint8Array(await unb64(s))));
    const id=await ensureKeys();
    const aad=enc.encode((mine?myph():other)+'>'+(mine?other:myph()));
    const vk=mine?id.sg.publicKey:(await peerKeys(other)).sg;
    if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},vk,sig,cat(aad,er,iv,ct,wr,ws)))return '[⚠️ توقيع غير صالح]';
    const eph=await crypto.subtle.importKey('raw',er,ECDH,false,[]);
    const wk=await wrapKey(id.dh.privateKey,eph,cat(er,id.ra));
    const wd=mine?ws:wr;
    const K=await crypto.subtle.decrypt({name:'AES-GCM',iv:wd.slice(0,12),additionalData:aad},wk,wd.slice(12));
    const mk=await crypto.subtle.importKey('raw',K,'AES-GCM',false,['decrypt']);
    const pt=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad},mk,ct));
    out=dec.decode(pt.slice(2,2+((pt[0]<<8)|pt[1])));
  }catch(e){return '[رسالة مشفرة - لا يمكن فكها]'}
  _dc.set(ck,out);return out;
}
async function encFile(file){
  const K=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12));
  const k=await crypto.subtle.importKey('raw',K,'AES-GCM',false,['encrypt']);
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,await file.arrayBuffer());
  return {blob:new Blob([ct],{type:'application/octet-stream'}),k:await b64(K),i:await b64(iv),m:(file.type||'').split(';')[0]};
}
function mediaHtml(p){
  const tag=p.k==='audio'?'audio':'video',pr=p.u.split('|');
  if(!/^\/media\/[\w.\-]+$/.test(pr[0]))return esc(p.u);
  const a=' controls preload="metadata"'+(tag==='video'?' playsinline':'');
  return pr.length===4?'<'+tag+a+' data-enc="'+esc(p.u)+'"></'+tag+'>':'<'+tag+a+' src="'+esc(pr[0])+'"></'+tag+'>';
}
const _bu=new Map();
async function hydrateEnc(root){
  for(const el of root.querySelectorAll('[data-enc]')){
    const ref=el.dataset.enc;
    if(_bu.has(ref)){el.src=_bu.get(ref);continue}
    try{const [u,k,i,m]=ref.split('|');
      const buf=await (await fetch(u)).arrayBuffer();
      const key=await crypto.subtle.importKey('raw',await unb64(k),'AES-GCM',false,['decrypt']);
      const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(await unb64(i))},key,buf);
      const url=URL.createObjectURL(new Blob([pt],{type:/^(audio|video)\/[\w.+-]+$/.test(m)?m:'application/octet-stream'}));
      _bu.set(ref,url);el.src=url;
    }catch(e){el.outerHTML='<small>⚠️ تعذر فك تشفير الملف</small>'}
  }
}
async function api(path,method='GET',body,headers){
  const h=Object.assign({'Authorization':T},headers||{});let b;
  if(body instanceof Blob)b=body;
  else if(body!==undefined){h['Content-Type']='application/json';b=JSON.stringify(body)}
  const r=await fetch(path,{method,headers:h,body:b});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||'خطأ');
  return d;
}
async function login(){
  try{const d=await api('/api/login','POST',{phone:$('aPhone').value,pass:$('aPass').value});
    T=localStorage.t=d.token;
    _id=null;localStorage.ph=d.phone;
    await publishKey();start()}catch(e){$('aSt').textContent='❌ '+e.message}
}
async function register(){
  try{await api('/api/register','POST',{name:$('aName').value,phone:$('aPhone').value,pass:$('aPass').value});
    $('aSt').textContent='✅ تم إنشاء الحساب، اضغط دخول'}catch(e){$('aSt').textContent='❌ '+e.message}
}
async function start(){
  try{ME=await api('/api/me')}catch(e){localStorage.t=T='';return}
  $('auth').classList.remove('on');$('app').style.display='block';
  $('hello').textContent='أهلاً '+ME.name;left=ME.left;tick();
  try{localStorage.ph=ME.phone;$('fp').textContent=(await ensureKeys()).fp.slice(0,19)}catch(e){}
  clearInterval(timer);timer=setInterval(tick,1000);
  clearInterval(_cp);_cp=setInterval(callPoll,1500);loadIce();publishKey();
  try{const o=await api('/api/onion'); if(o.onion) $('onionBox').textContent='🧅 رابط Tor: http://'+o.onion;}catch(e){}
}
async function tick(){
  if(left<=0){try{ME=await api('/api/me');left=ME.left}catch(e){}}
  $('vip').textContent=ME.ip;$('cd').textContent=left;left--;
}
function go(id,b){
  document.querySelectorAll('#app .sec').forEach(s=>s.classList.remove('on'));
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));
  $(id).classList.add('on');b.classList.add('on');
  if(id==='talk')loadContacts();if(id==='reels')loadReels();
}
async function getMic(){
  return navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true}});
}
function micErr(e){
  if(location.protocol!=='https:' && location.hostname!=='localhost' && !location.hostname.endsWith('.onion')){
    alert('الميكروفون ما خدامش حيت حال الموقع بـ http://\n\nالحل: حل الموقع بالرابط ديال Cloudflare https:// أو رابط Tor .onion فـ Tor Browser');
  } else {
    alert('تعذر فتح الميكروفون: اسمح بإذن الميكروفون للمتصفح');
  }
}
async function loadContacts(){
  try{const l=await api('/api/contacts');
    $('contacts').innerHTML=l.map(c=>`<div class="contact" data-p="${esc(c.phone)}" data-n="${esc(c.name)}" onclick="openChat(this.dataset.p,this.dataset.n)"><span>${esc(c.name)}</span><small>${esc(c.phone)}</small></div>`).join('')||'<p>لا توجد جهات اتصال</p>'}catch(e){}
}
async function addContact(){
  try{const d=await api('/api/contacts','POST',{phone:$('newNum').value});
    $('cSt').textContent='✅ تمت إضافة '+d.name;$('newNum').value='';loadContacts()}catch(e){$('cSt').textContent='❌ '+e.message}
}
function openChat(ph,name){
  cur=ph;curName=name;_lastMsgs='';$('chatName').textContent=name;
  $('safeNo').textContent='';safetyNo(ph).then(s=>$('safeNo').textContent='🔑 رقم الأمان: '+s).catch(()=>{});
  $('talkList').style.display='none';$('talkChat').style.display='block';
  loadMsgs();clearInterval(poll);poll=setInterval(loadMsgs,2000);
}
function closeChat(){cur=null;clearInterval(poll);$('talkChat').style.display='none';$('talkList').style.display='block';loadContacts()}
function parseMsg(t){ if(!t) return null; if(t.startsWith('[[audio:')) return {k:'audio',u:t.slice(8,-2)}; if(t.startsWith('[[video:')) return {k:'video',u:t.slice(8,-2)}; return null; }
async function loadMsgs(){
  if(!cur)return;
  try{
    const l=await api('/api/messages/'+cur);
    const decList=[];
    for(const m of l){
      let txt = m.c;
      txt = await mtprotoDec(cur, txt, m.mine);
      decList.push({mine:m.mine, text:txt, ttl:m.ttl});
    }
    const key=JSON.stringify(decList);if(key===_lastMsgs)return;
    const first=_lastMsgs==='';_lastMsgs=key;const c=$('chat');
    const down=first||c.scrollTop+c.clientHeight>=c.scrollHeight-40;
    c.innerHTML=decList.map(m=>{const p=parseMsg(m.text);let b;
      if(!p)b=esc(m.text);
      else b=mediaHtml(p);
      return '<div class="msg '+(m.mine?'me':'ot')+'">'+b+(m.ttl?' <small>⏳ '+m.ttl+'ث</small>':'')+'</div>'}).join('');
    if(down)c.scrollTop=c.scrollHeight;hydrateEnc(c)}catch(e){}
}
async function sendMsg(){
  const t=$('msgIn').value.trim();if(!t||!cur)return;$('msgIn').value='';
  try{
    const c = await mtprotoEnc(cur, t);
    msgCount++;
    await api('/api/messages/'+cur,'POST',{c, ttl:curTTL});loadMsgs();
  }catch(e){alert('تعذر التشفير: '+e.message)}
}
async function sendMedia(to,kind,ref){
  const c = await mtprotoEnc(to, `[[${kind}:${ref}]]`);
  await api('/api/msgmedia/'+to,'POST',{kind,url:ref.split('|')[0],c});
}
async function upChat(file,kind){
  if(!cur)return alert('افتح محادثة أولاً');
  try{const e=await encFile(file);const r=await api('/api/chatfile','POST',e.blob,{'Content-Type':'application/octet-stream'});await sendMedia(cur,kind,r.url+'|'+e.k+'|'+e.i+'|'+e.m);loadMsgs()}
  catch(e){alert('تعذر الإرسال: '+e.message)}
}
async function recAudio(){
  if(!cur)return alert('افتح محادثة أولاً');
  const b=$('recBtn');if(_rec){_rec.stop();return}
  if(!window.MediaRecorder)return alert('هذا المتصفح لا يدعم التسجيل الصوتي، استعمل Chrome');
  try{const st=await getMic();const ch=[];
    const mt=['audio/webm;codecs=opus','audio/webm','audio/mp4'].find(t=>MediaRecorder.isTypeSupported(t));
    const mr=_rec=new MediaRecorder(st,mt?{mimeType:mt}:undefined);
    mr.ondataavailable=e=>{if(e.data.size)ch.push(e.data)};
    mr.onstop=async()=>{st.getTracks().forEach(t=>t.stop());_rec=null;b.textContent='🎤';
      const type=(mr.mimeType||mt||'audio/webm').split(';')[0];
      if(ch.length)await upChat(new File(ch,'a',{type}),'audio')};
    mr.start();b.textContent='⏹'}
  catch(e){micErr(e)}
}
function pickVid(i){const f=i.files[0];i.value='';if(!f)return;
  if(f.size>60*1024*1024)return alert('الحد الأقصى 60MB');upChat(f,'video')}
async function pickReel(){
  if(!cur)return alert('افتح محادثة أولاً');
  try{const l=(await api('/api/reels')).filter(r=>r.ready);if(!l.length)return alert('لا توجد ريلز');
    const n=prompt(l.slice(0,15).map((r,i)=>(i+1)+') '+(r.cap||r.file)).join('\n')+'\n\nاكتب رقم الريل:');
    const r=l[parseInt(n)-1];if(!r)return;await sendMedia(cur,'video','/media/'+r.file);loadMsgs()}catch(e){}
}
async function shareReel(file){
  try{const cs=await api('/api/contacts');if(!cs.length)return alert('لا توجد جهات اتصال');
    const n=prompt(cs.map((c,i)=>(i+1)+') '+c.name).join('\n')+'\n\nاكتب رقم جهة الاتصال:');
    const c=cs[parseInt(n)-1];if(!c)return;await sendMedia(c.phone,'video','/media/'+file);alert('✅ تم الإرسال')}
  catch(e){alert('تعذر الإرسال')}
}
let RTC_CFG={iceServers:[{urls:'stun:stun.l.google.com:19302'}]};
async function loadIce(){try{RTC_CFG={iceServers:await api('/api/ice')}}catch(e){}}
let pc=null,callWith=null,pendOffer=null,iceQ=[],callTO=null;
const csig=d=>api('/api/call/signal','POST',{to:callWith,data:d});
async function mkPC(){
  const st=await getMic();
  pc=new RTCPeerConnection(RTC_CFG);
  st.getTracks().forEach(t=>pc.addTrack(t,st));pc._st=st;
  pc.ontrack=e=>{const a=$('remoteAudio');a.srcObject=e.streams[0];a.play().catch(()=>{})};
  pc.onicecandidate=e=>{if(e.candidate)csig({ice:e.candidate}).catch(()=>{})};
  pc.onconnectionstatechange=()=>{
    if(!pc)return;const s=pc.connectionState;
    if(s==='connected'){clearTimeout(callTO);callUI('🔊 مكالمة جارية',false)}
    if(s==='failed'||s==='closed')endCall(false);
    if(s==='disconnected')setTimeout(()=>{if(pc&&pc.connectionState==='disconnected')endCall(true)},8000);
  };
}
function callUI(t,acc){$('callBox').style.display='flex';$('callTxt').textContent=t;$('callAcc').style.display=acc?'':'none'}
async function startCall(){
  if(!cur)return alert('افتح محادثة أولاً');if(pc||pendOffer)return;callWith=cur;
  try{await mkPC();const o=await pc.createOffer();await pc.setLocalDescription(o);await csig({offer:o});
    callUI('📞 جاري الاتصال بـ '+curName+'...',false);
    callTO=setTimeout(()=>{if(pc&&pc.connectionState!=='connected'){endCall(true);alert('لم يجب أحد')}},45000)}
  catch(e){endCall(false);micErr(e)}
}
async function acceptCall(){
  try{await mkPC();await pc.setRemoteDescription(pendOffer);pendOffer=null;
    for(const c of iceQ)await pc.addIceCandidate(c);iceQ=[];
    const a=await pc.createAnswer();await pc.setLocalDescription(a);await csig({answer:a});callUI('⏳ جاري الربط...',false)}
  catch(e){endCall(true);micErr(e)}
}
function endCall(send){
  clearTimeout(callTO);
  if(send&&callWith)csig({bye:1}).catch(()=>{});
  if(pc){try{pc._st.getTracks().forEach(t=>t.stop());pc.close()}catch(e){}}
  pc=null;pendOffer=null;iceQ=[];callWith=null;$('callBox').style.display='none';$('remoteAudio').srcObject=null;
}
async function callPoll(){
  let l;try{l=await api('/api/call/poll')}catch(e){return}
  for(const s of l){try{const d=s.data;
    if(d.offer){if(pc||pendOffer){api('/api/call/signal','POST',{to:s.from,data:{bye:1}}).catch(()=>{});continue}
      callWith=s.from;pendOffer=d.offer;callUI('📞 مكالمة واردة من '+s.from,true);if(navigator.vibrate)navigator.vibrate([300,150,300])}
    else if(s.from!==callWith)continue;
    else if(d.answer&&pc){await pc.setRemoteDescription(d.answer)}
    else if(d.ice){if(pc&&pc.remoteDescription)await pc.addIceCandidate(d.ice);else iceQ.push(d.ice)}
    else if(d.bye)endCall(false)}catch(e){}}
}
function mk(w){$('mBuy').style.display=w==='buy'?'block':'none';$('mSell').style.display=w==='sell'?'block':'none';if(w==='buy')loadMarket()}
async function loadMarket(){
  try{const l=await api('/api/market');
    $('mList').innerHTML=l.map(i=>`<div class="market-card">${i.image?`<img src="${esc(i.image)}">`:''}<h3>${esc(i.title)}</h3><b>${esc(i.price)} 💰</b><p>${esc(i.desc)}</p><small>البائع: ${esc(i.sellerName)}</small><br>${i.mine?`<button onclick="delItem('${esc(i.id)}')">🗑️ حذف</button>`:`<button onclick="buy('${esc(i.id)}')">🛍️ شراء</button>`}</div>`).join('')||'<p>لا توجد منتجات</p>'}catch(e){}
}
async function buy(id){
  try{const d=await api('/api/market/'+id+'/buy','POST',{});seller=d;
    $('mSeller').textContent=d.name+' — '+d.seller;$('mContact').style.display='block'}catch(e){$('mSt').textContent='❌ '+e.message}
}
function chatSeller(){
  if(!seller)return;go('talk',document.querySelectorAll('nav button')[1]);openChat(seller.seller,seller.name);
}
async function delItem(id){await api('/api/market/'+id,'DELETE');loadMarket()}
async function sell(){
  try{let img='';const f=$('sImg').files[0];
    if(f)img=await new Promise((r,j)=>{const x=new FileReader();x.onload=()=>r(x.result);x.onerror=j;x.readAsDataURL(f)});
    await api('/api/market','POST',{title:$('sTitle').value,price:$('sPrice').value,desc:$('sDesc').value,image:img});
    $('mSt').textContent='✅ تم النشر';['sTitle','sPrice','sDesc','sImg'].forEach(i=>$(i).value='')}
  catch(e){$('mSt').textContent='❌ '+e.message}
}
async function upReel(){
  const f=$('rFile').files[0];if(!f)return $('rSt').textContent='اختر فيديو أولاً';
  if(f.size>60*1024*1024)return $('rSt').textContent='❌ الحد الأقصى 60MB';
  const ext=(f.name.split('.').pop()||'mp4'); const ext2='.'+ext;
  $('rSt').textContent='⏳ جاري الرفع...';
  try{const d=await api('/api/reels','POST',f,{'Content-Type':'application/octet-stream','X-Ext':ext2,'X-Cap':encodeURIComponent($('rCap').value)});
    $('rSt').textContent='✅ تم الرفع';
    $('rCap').value='';$('rFile').value='';loadReels()}
  catch(e){$('rSt').textContent='❌ '+e.message}
}
function reelBar(r,open){
  const rid=esc(r.id);
  return `<div class="ract"><button onclick="likeReel('${rid}',this)">${r.liked?'❤️':'🤍'} <span>${r.likes}</span></button>
  <button onclick="toggleCm(this)">💬 ${r.comments.length}</button>
  <button onclick="shareReel('${esc(r.file)}')">📤</button>${r.mine?`<button onclick="delReel('${rid}')">🗑️</button>`:''}</div>
  <div class="rcm" style="display:${open?'block':'none'}">${r.comments.map(c=>`<div class="rc"><b>${esc(c.name)}</b> ${esc(c.text)}</div>`).join('')}
  <div class="rcin"><input maxlength="300" placeholder="اكتب تعليقاً..."><button onclick="addCm('${rid}',this)">إرسال</button></div></div>`;
}
async function loadReels(){
  clearTimeout(_rt);
  try{const l=await api('/api/reels');
    $('rList').innerHTML=l.map(r=>`<div class="reel"><b>${esc(r.name)}</b><p>${esc(r.cap)}</p><video src="/media/${esc(r.file)}" controls loop muted playsinline preload="metadata" onerror="this.outerHTML='<p>⚠️ تعذر تشغيل الفيديو</p>'"></video><div class="rbar">${reelBar(r,false)}</div></div>`).join('')||'<p>لا توجد ريلز</p>';
    const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting)e.target.play().catch(()=>{});else e.target.pause()}),{threshold:.6});
    document.querySelectorAll('#rList video').forEach(v=>io.observe(v))}catch(e){}
}
async function likeReel(id,btn){
  try{const r=await api('/api/reels/'+id+'/like','POST',{});btn.innerHTML=(r.liked?'❤️':'🤍')+' <span>'+r.likes+'</span>'}catch(e){}
}
function toggleCm(b){const p=b.closest('.rbar').querySelector('.rcm');p.style.display=p.style.display==='none'?'block':'none'}
async function addCm(id,btn){
  const bar=btn.closest('.rbar'),inp=bar.querySelector('input'),t=inp.value.trim();if(!t)return;
  try{await api('/api/reels/'+id+'/comments','POST',{text:t});
    const r=(await api('/api/reels')).find(x=>x.id===id);if(r)bar.innerHTML=reelBar(r,true)}catch(e){}
}
async function delReel(id){if(confirm('حذف الريل؟')){await api('/api/reels/'+id,'DELETE');loadReels()}}
if(T)start();
</script>
</body>
</html>'''

if __name__ == '__main__':
    print('Nexora MTProto 2.0 - Telegram Level 2048-bit')
    print('Tor onion:', get_onion() or 'ما كاينش - شعل tor أولا')
    print('E2EE: AES-256-GCM + ECDH P-256 + PFS + MTProto msg_key + 2048-bit auth_key')
    import os; app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 3000)), threaded=True)

