import os, sqlite3, json, hashlib, secrets, time, mimetypes
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

BASE=os.path.dirname(os.path.abspath(__file__))
STATIC=os.path.join(BASE,'static')
DB=os.environ.get('DB',os.path.join(BASE,'chickenhouse.db'))
PORT=int(os.environ.get('PORT','8000'))
FEE=int(os.environ.get('DELIVERY_FEE_PIASTRES','0'))
STATUSES=('تم استلام الطلب','قيد المراجعة','جاري التجهيز','خرج للتوصيل','تم التسليم','تم الإلغاء')
SCHEMA='''
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,phone TEXT UNIQUE NOT NULL,pw TEXT NOT NULL,salt TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'customer' CHECK(role IN('customer','admin')));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),exp REAL NOT NULL);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,name TEXT NOT NULL,description TEXT DEFAULT '',price INTEGER NOT NULL CHECK(price>=0),stock INTEGER NOT NULL CHECK(stock>=0),unit TEXT DEFAULT 'كجم',category TEXT DEFAULT '',active INTEGER DEFAULT 1,image TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),total INTEGER,fee INTEGER,status TEXT,pay_method TEXT,pay_status TEXT,address TEXT,notes TEXT,created REAL);
CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER REFERENCES orders(id),product_id INTEGER,name TEXT,qty INTEGER,price INTEGER);
CREATE TABLE IF NOT EXISTS wholesale(id INTEGER PRIMARY KEY,type TEXT,business TEXT,contact TEXT,phone TEXT,governorate TEXT,address TEXT,products TEXT,qty TEXT,frequency TEXT,notes TEXT,status TEXT DEFAULT 'جديد',created REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,admin_id INTEGER,action TEXT,detail TEXT,created REAL);
CREATE INDEX IF NOT EXISTS ix_orders_user ON orders(user_id,status);
'''
def db():
 c=sqlite3.connect(DB,timeout=20); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA journal_mode=WAL'); return c
def hp(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),s.encode(),200000).hex()
def init():
 os.makedirs(STATIC,exist_ok=True)
 c=db(); c.executescript(SCHEMA)
 # Migrate databases created by the supplied prototype.
 for sql in ('ALTER TABLE products ADD COLUMN image TEXT DEFAULT ""',):
  try:c.execute(sql)
  except sqlite3.OperationalError:pass
 phone=os.environ.get('ADMIN_PHONE','').strip(); password=os.environ.get('ADMIN_PASSWORD','')
 if bool(phone) != bool(password): raise RuntimeError('يجب ضبط ADMIN_PHONE و ADMIN_PASSWORD معاً.')
 if password and len(password) < 12: raise RuntimeError('كلمة مرور المدير يجب ألا تقل عن 12 حرفاً.')
 if phone and password and not c.execute('SELECT 1 FROM users WHERE phone=?',(phone,)).fetchone():
  salt=secrets.token_hex(16); c.execute('INSERT INTO users(name,phone,pw,salt,role) VALUES(?,?,?,?,?)',('مدير الموقع',phone,hp(password,salt),salt,'admin'))
 # Seed demo catalogue once. Prices are indicative references, not commercial offers.
 if c.execute('SELECT COUNT(*) FROM products').fetchone()[0] == 0:
  demo_products=[
   ('دجاج أبيض كامل','سعر استرشادي تجريبي للكيلو — يُراجع قبل أي استخدام فعلي.',8000,100,'كجم','دجاج كامل'),
   ('صدور دجاج','سعر تجريبي تقريبي للكيلو؛ يختلف حسب التجهيز والتعبئة.',23000,60,'كجم','قطع دجاج'),
   ('أوراك دجاج','سعر استرشادي تجريبي للكيلو.',8000,60,'كجم','قطع دجاج'),
   ('أجنحة دجاج','سعر استرشادي تجريبي للكيلو.',5000,50,'كجم','قطع دجاج'),
   ('بانيه دجاج','سعر استرشادي تجريبي للكيلو.',18500,40,'كجم','قطع دجاج'),
   ('كبد وقوانص','سعر استرشادي تجريبي للكيلو.',10000,40,'كجم','منتجات إضافية')]
  c.executemany('INSERT INTO products(name,description,price,stock,unit,category,active) VALUES(?,?,?,?,?,?,1)',demo_products)
 c.commit(); c.close()
class AppError(Exception):pass
def required(b,*keys):
 for k in keys:
  if not str(b.get(k,'')).strip(): raise AppError('من فضلك أكمل البيانات المطلوبة.')
def route(c,path,b,user):
 def signed():
  if not user: raise AppError('سجّل الدخول أولاً.')
 def admin():
  signed()
  if user['role']!='admin': raise AppError('ليس لديك صلاحية لتنفيذ هذا الإجراء.')
 if path=='/api/health': return {'ok':True}
 if path=='/api/products': return [dict(x) for x in c.execute('SELECT id,name,description,price,stock,unit,category,image FROM products WHERE active=1 AND stock>0 ORDER BY id DESC')]
 if path=='/api/register':
  required(b,'name','phone','password')
  if len(str(b['password']))<8: raise AppError('كلمة المرور يجب ألا تقل عن 8 أحرف.')
  salt=secrets.token_hex(16)
  try:c.execute('INSERT INTO users(name,phone,pw,salt) VALUES(?,?,?,?)',(b['name'].strip(),b['phone'].strip(),hp(b['password'],salt),salt))
  except sqlite3.IntegrityError: raise AppError('رقم الهاتف مسجل بالفعل.')
  return make_session(c,b['phone'],b['password'])
 if path=='/api/login':
  required(b,'phone','password'); return make_session(c,b['phone'],b['password'])
 if path=='/api/wholesale':
  required(b,'type','business','contact','phone','governorate','address','products','qty')
  if b['type'] not in ('shop','restaurant'):raise AppError('نوع النشاط غير صحيح.')
  c.execute('INSERT INTO wholesale(type,business,contact,phone,governorate,address,products,qty,frequency,notes,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(b['type'],b['business'],b['contact'],b['phone'],b['governorate'],b['address'],b['products'],b['qty'],b.get('frequency',''),b.get('notes',''),time.time()))
  return {'ok':True}
 if path=='/api/me':
  signed(); return {'name':user['name'],'phone':user['phone'],'role':user['role'],'orders':[dict(x) for x in c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC',(user['id'],))]}
 if path=='/api/order':
  signed(); required(b,'address'); items=b.get('items') or []
  if not items:raise AppError('السلة فارغة.')
  c.execute('BEGIN IMMEDIATE')
  try:
   total=0; lines=[]
   for item in items:
    qty=int(item.get('qty',0)); product=c.execute('SELECT * FROM products WHERE id=? AND active=1',(int(item.get('id',0)),)).fetchone()
    if not product or qty<1 or qty>product['stock']:raise AppError('الكمية المطلوبة غير متاحة حالياً.')
    c.execute('UPDATE products SET stock=stock-? WHERE id=?',(qty,product['id'])); total+=qty*product['price']; lines.append((product,qty))
   total+=FEE
   cur=c.execute('INSERT INTO orders(user_id,total,fee,status,pay_method,pay_status,address,notes,created) VALUES(?,?,?,?,?,?,?,?,?)',(user['id'],total,FEE,STATUSES[0],'cod','pending',b['address'],b.get('notes',''),time.time()))
   oid=cur.lastrowid
   for p,q in lines:c.execute('INSERT INTO order_items VALUES(?,?,?,?,?)',(oid,p['id'],p['name'],q,p['price']))
   c.commit(); return {'order_id':oid,'total':total,'status':STATUSES[0]}
  except Exception:c.rollback();raise
 if path.startswith('/api/admin/'):
  admin(); action=path[len('/api/admin/'):]
  if action=='products':return [dict(x) for x in c.execute('SELECT * FROM products ORDER BY id DESC')]
  if action=='orders':return [dict(x) for x in c.execute('SELECT o.*,u.name customer_name,u.phone customer_phone FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC LIMIT 300')]
  if action=='requests':return [dict(x) for x in c.execute('SELECT * FROM wholesale ORDER BY id DESC LIMIT 300')]
  if action=='product':
   required(b,'name','price','stock')
   vals=(b['name'].strip(),b.get('description',''),int(b['price']),int(b['stock']),b.get('unit','كجم'),b.get('category',''),int(bool(b.get('active',True))),b.get('image',''))
   if vals[2]<0 or vals[3]<0:raise AppError('السعر والمخزون لا يمكن أن يكونا سالبين.')
   if b.get('id'):c.execute('UPDATE products SET name=?,description=?,price=?,stock=?,unit=?,category=?,active=?,image=? WHERE id=?',vals+(int(b['id']),))
   else:c.execute('INSERT INTO products(name,description,price,stock,unit,category,active,image) VALUES(?,?,?,?,?,?,?,?)',vals)
   return {'ok':True}
  if action=='order_status':
   if b.get('status') not in STATUSES:raise AppError('حالة الطلب غير صحيحة.')
   c.execute('UPDATE orders SET status=? WHERE id=?',(b['status'],int(b['id'])));return {'ok':True}
  if action=='request_status':
   c.execute('UPDATE wholesale SET status=? WHERE id=?',(str(b.get('status','قيد المتابعة')),int(b['id'])));return {'ok':True}
  if action=='report':
   return {'orders':c.execute("SELECT COUNT(*) FROM orders WHERE status!='تم الإلغاء'").fetchone()[0], 'sales_piasters':c.execute("SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='تم الإلغاء'").fetchone()[0], 'products':c.execute('SELECT COUNT(*) FROM products WHERE active=1').fetchone()[0], 'wholesale':c.execute('SELECT COUNT(*) FROM wholesale').fetchone()[0]}
 raise AppError('الطلب غير معروف.')
def make_session(c,phone,password):
 r=c.execute('SELECT * FROM users WHERE phone=?',(phone,)).fetchone()
 if not r or not secrets.compare_digest(hp(password,r['salt']),r['pw']):raise AppError('رقم الهاتف أو كلمة المرور غير صحيحة.')
 token=secrets.token_urlsafe(40); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,r['id'],time.time()+7*86400)); return {'token':token,'name':r['name'],'role':r['role']}
class Handler(BaseHTTPRequestHandler):
 server_version='ChickenHouse/1.0'
 def send(self,code,data,ctype='application/json; charset=utf-8'):
  self.send_response(code); self.send_header('Content-Type',ctype); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','strict-origin-when-cross-origin'); self.send_header('X-Frame-Options','DENY'); self.send_header('Cache-Control','no-store' if ctype.startswith('application/json') else 'public, max-age=3600'); self.end_headers(); self.wfile.write(data)
 def do_GET(self):self.handle_request('GET')
 def do_POST(self):self.handle_request('POST')
 def log_message(self,*args):pass
 def handle_request(self,method):
  path=urlparse(self.path).path
  if not path.startswith('/api/'):
   target=os.path.join(STATIC,'index.html' if path=='/' else os.path.basename(path))
   if not os.path.isfile(target):return self.send(404,b'Not found','text/plain; charset=utf-8')
   ctype=mimetypes.guess_type(target)[0] or 'application/octet-stream'
   return self.send(200,open(target,'rb').read(),ctype+'; charset=utf-8' if ctype.startswith('text/') or ctype in ('application/javascript','application/json') else ctype)
  c=db()
  try:
   raw=self.rfile.read(int(self.headers.get('Content-Length',0))) if method=='POST' else b'{}'
   if len(raw)>1_000_000:raise AppError('حجم الطلب كبير جداً.')
   body=json.loads(raw or b'{}')
   token=self.headers.get('Authorization','').removeprefix('Bearer ').strip()
   user=c.execute('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.exp>?',(token,time.time())).fetchone() if token else None
   out=route(c,path,body,user); c.commit(); self.send(200,json.dumps(out,ensure_ascii=False).encode())
  except AppError as e:self.send(400,json.dumps({'error':str(e)},ensure_ascii=False).encode())
  except (ValueError,TypeError,KeyError,json.JSONDecodeError):self.send(400,json.dumps({'error':'البيانات المرسلة غير مكتملة أو غير صحيحة.'},ensure_ascii=False).encode())
  except Exception:self.send(500,json.dumps({'error':'حدث خطأ داخلي. حاول مرة أخرى.'},ensure_ascii=False).encode())
  finally:c.close()
if __name__=='__main__':
 init(); print(f'CHICKEN HOUSE running on port {PORT}'); ThreadingHTTPServer(('0.0.0.0',PORT),Handler).serve_forever()
