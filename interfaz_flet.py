import argparse, asyncio, csv, hashlib, os, re, secrets, sqlite3
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
import flet as ft
import requests
try:
    import oracledb
except:
    oracledb = None

BASE = Path(__file__).resolve().parent
CANVAS = '#F5F8F5'; SURFACE = '#FFFFFF'; TINT = '#EAF2EB'; VERDE = '#246A4A'; OSCURO = '#143B30'
TEXTO = '#112A22'; TEXTO_SEC = '#426656'; TEXTO_SUAVE = '#9BC4A7'; BORDE = '#D5E3D7'; BORDE_INPUT = '#C6DAC9'
ERROR_FG = '#B42318'; ERROR_BG = '#FEF3F2'; OK_FG = '#15803D'; OK_BG = '#ECFDF3'
ITERACIONES = 600_000
ENTIDADES = ('Empleados', 'Departamentos', 'Proyectos', 'RegistrosTiempo')
NOMBRES = {'Empleados': 'Empleados - gestion de personal','Departamentos': 'Departamentos - administracion','Proyectos': 'Proyectos - gestion de proyectos','RegistrosTiempo': 'Registros de tiempo - horas trabajadas'}
TABLAS_DB = {'Empleados': 'EMPLEADOS','Departamentos': 'DEPARTAMENTOS','Proyectos': 'PROYECTOS','RegistrosTiempo': 'REGISTROS_TIEMPO'}
USUARIO_DEFECTO = 'admin'; CLAVE_DEFECTO = 'EcoTech2026!'

def configuracion():
    datos = {}
    archivo = BASE / '.env'
    if archivo.is_file():
        for linea in archivo.read_text(encoding='utf-8').splitlines():
            linea = linea.strip()
            if not linea or linea.startswith('#') or '=' not in linea: continue
            k, v = linea.split('=', 1)
            datos[k.strip()] = v.strip().strip('"').strip("'")
    for k, v in os.environ.items():
        if k not in datos: datos[k] = v
    return datos

class Datos:
    def __init__(self):
        cfg = configuracion()
        if cfg.get('ORACLE_USER') and cfg.get('ORACLE_PASSWORD') and cfg.get('ORACLE_DSN') and oracledb is not None:
            self.modo = 'oracle'; self._user, self._password, self._dsn = cfg['ORACLE_USER'], cfg['ORACLE_PASSWORD'], cfg['ORACLE_DSN']
        else:
            self.modo = 'sqlite'; self._db_path = BASE / 'ecotech.db'
        self.http = requests.Session()
        self._init(); self.crear_usuario_defecto()
    def conectar(self):
        if self.modo == 'oracle':
            return oracledb.connect(user=self._user, password=self._password, dsn=self._dsn, tcp_connect_timeout=15)
        cn = sqlite3.connect(self._db_path); cn.row_factory = sqlite3.Row; return cn
    # --- ARREGLO GUARDADO: sin with, con commit() y close() explicitos ---
    def _init(self):
        cn = self.conectar()
        try:
            cur = cn.cursor()
            if self.modo == 'oracle':
                ddl = [
                    "CREATE TABLE USUARIOS (ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL, PASSWORD_HASH VARCHAR2(128) NOT NULL, PASSWORD_SALT VARCHAR2(32) NOT NULL, HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL)",
                    "CREATE TABLE EMPLEADOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
                    "CREATE TABLE DEPARTAMENTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
                    "CREATE TABLE PROYECTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
                    "CREATE TABLE REGISTROS_TIEMPO (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
                    "CREATE TABLE REGISTROS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, FECHA_CONSULTA VARCHAR2(30) NOT NULL, USUARIO VARCHAR2(20) NOT NULL, TIPO VARCHAR2(30) NOT NULL, PROYECTO VARCHAR2(100), CIUDAD VARCHAR2(100), TEMPERATURA_C NUMBER, HUMEDAD_PCT NUMBER, ESTADO_CLIMATICO VARCHAR2(100), MONEDA_ORIGEN VARCHAR2(3), MONEDA_DESTINO VARCHAR2(3), MONTO_BASE VARCHAR2(30), TASA_CAMBIO VARCHAR2(30), TOTAL_A_PAGAR VARCHAR2(30))",
                ]
                for sql in ddl:
                    try: cur.execute(sql)
                    except Exception as exc:
                        code = getattr(exc.args[0], 'code', None) if exc.args else None
                        if code != 955: raise
            else:
                ddl = [
                    "CREATE TABLE IF NOT EXISTS USUARIOS (ID_USUARIO INTEGER PRIMARY KEY AUTOINCREMENT, NOMBRE_USUARIO TEXT UNIQUE NOT NULL, PASSWORD_HASH TEXT NOT NULL, PASSWORD_SALT TEXT NOT NULL, HASH_ITERATIONS INTEGER DEFAULT 600000 NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS EMPLEADOS (ID INTEGER PRIMARY KEY AUTOINCREMENT, USUARIO TEXT NOT NULL, NOMBRE TEXT NOT NULL, DESCRIPCION TEXT)",
                    "CREATE TABLE IF NOT EXISTS DEPARTAMENTOS (ID INTEGER PRIMARY KEY AUTOINCREMENT, USUARIO TEXT NOT NULL, NOMBRE TEXT NOT NULL, DESCRIPCION TEXT)",
                    "CREATE TABLE IF NOT EXISTS PROYECTOS (ID INTEGER PRIMARY KEY AUTOINCREMENT, USUARIO TEXT NOT NULL, NOMBRE TEXT NOT NULL, DESCRIPCION TEXT)",
                    "CREATE TABLE IF NOT EXISTS REGISTROS_TIEMPO (ID INTEGER PRIMARY KEY AUTOINCREMENT, USUARIO TEXT NOT NULL, NOMBRE TEXT NOT NULL, DESCRIPCION TEXT)",
                    "CREATE TABLE IF NOT EXISTS REGISTROS (ID INTEGER PRIMARY KEY AUTOINCREMENT, FECHA_CONSULTA TEXT NOT NULL, USUARIO TEXT NOT NULL, TIPO TEXT NOT NULL, PROYECTO TEXT, CIUDAD TEXT, TEMPERATURA_C REAL, HUMEDAD_PCT REAL, ESTADO_CLIMATICO TEXT, MONEDA_ORIGEN TEXT, MONEDA_DESTINO TEXT, MONTO_BASE TEXT, TASA_CAMBIO TEXT, TOTAL_A_PAGAR TEXT)",
                ]
                for sql in ddl: cur.execute(sql)
            cn.commit()
        finally:
            cn.close()
    @staticmethod
    def derivar(c, sal): return hashlib.pbkdf2_hmac('sha256', c.encode(), bytes.fromhex(sal), ITERACIONES).hex()
    def crear_usuario_defecto(self):
        cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('SELECT COUNT(*) FROM USUARIOS'); total = cur.fetchone()[0]
            if total == 0:
                sal = secrets.token_hex(16)
                cur.execute('INSERT INTO USUARIOS (NOMBRE_USUARIO,PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS) VALUES (:u,:s,:h,:i)', {'u': USUARIO_DEFECTO, 's': sal, 'h': self.derivar(CLAVE_DEFECTO, sal), 'i': ITERACIONES})
                cn.commit()
        except Exception: 
            try: cn.rollback()
            except: pass
        finally: cn.close()
    def registrar(self, u, p, conf):
        u = (u or '').strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,20}', u): raise ValueError('Usuario: 3 a 20 letras, numeros o _.')
        if p != conf or len(p) < 12 or not all(re.search(x, p) for x in ('[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]')): raise ValueError('Contrasena: minimo 12 caracteres, mayuscula, minuscula, numero y simbolo.')
        sal = secrets.token_hex(16); cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('INSERT INTO USUARIOS (NOMBRE_USUARIO,PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS) VALUES (:u,:s,:h,:i)', {'u': u, 's': sal, 'h': self.derivar(p, sal), 'i': ITERACIONES}); cn.commit()
        except Exception as ex: raise ValueError('Ese usuario ya existe.') from ex
        finally: cn.close()
    def autenticar(self, u, p):
        u = (u or '').strip(); p = (p or '').strip()
        if not u or not p: return False
        cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('SELECT PASSWORD_SALT,PASSWORD_HASH FROM USUARIOS WHERE NOMBRE_USUARIO=:u', {'u': u}); r = cur.fetchone()
        finally: cn.close()
        if not r: self.derivar(p, '00'*16); return False
        return secrets.compare_digest(str(r[1]), self.derivar(p, r[0]))
    def cambiar(self, u, actual, nueva, conf):
        if nueva == actual or nueva != conf or len(nueva) < 12 or not all(re.search(x, nueva) for x in ('[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]')): raise ValueError('Nueva contrasena invalida.')
        if not self.autenticar(u, actual): raise ValueError('Contrasena actual incorrecta.')
        sal = secrets.token_hex(16); cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('UPDATE USUARIOS SET PASSWORD_SALT=:s,PASSWORD_HASH=:h WHERE NOMBRE_USUARIO=:u', {'s': sal, 'h': self.derivar(nueva, sal), 'u': u}); cn.commit()
        finally: cn.close()
    def crud(self, entidad, accion, u, id_='', nombre='', descripcion=''):
        if entidad not in TABLAS_DB: raise ValueError('Entidad invalida.')
        tabla = TABLAS_DB[entidad]
        if accion in ('crear','actualizar'):
            nombre = (nombre or '').strip(); descripcion = (descripcion or '').strip()
            if not 2 <= len(nombre) <= 100: raise ValueError('Nombre: entre 2 y 100 caracteres.')
        if accion in ('actualizar','eliminar'):
            try: id_ = int(id_); assert id_ > 0
            except Exception: raise ValueError('Ingresa un ID positivo.')
        cn = self.conectar()
        try:
            cur = cn.cursor()
            if accion == 'listar':
                cur.execute(f'SELECT ID,NOMBRE,DESCRIPCION FROM {tabla} WHERE USUARIO=:u ORDER BY ID DESC', {'u': u}); datos = [tuple(r) for r in cur.fetchall()]; return datos
            if accion == 'crear':
                cur.execute(f'INSERT INTO {tabla} (USUARIO,NOMBRE,DESCRIPCION) VALUES (:u,:n,:d)', {'u': u, 'n': nombre, 'd': descripcion})
                cn.commit()
                # Verifica que quedo guardado y devuelve el ID real
                cur.execute(f'SELECT MAX(ID) FROM {tabla} WHERE USUARIO=:u', {'u': u}); nuevo_id = cur.fetchone()[0]
                return f'Guardado correctamente con ID #{nuevo_id}.'
            elif accion == 'actualizar':
                cur.execute(f'UPDATE {tabla} SET NOMBRE=:n,DESCRIPCION=:d WHERE ID=:id AND USUARIO=:u', {'n': nombre, 'd': descripcion, 'id': id_, 'u': u})
                if cur.rowcount == 0: raise ValueError('Registro no encontrado.')
                cn.commit(); return f'Actualizado correctamente ID #{id_}.'
            elif accion == 'eliminar':
                cur.execute(f'DELETE FROM {tabla} WHERE ID=:id AND USUARIO=:u', {'id': id_, 'u': u})
                if cur.rowcount == 0: raise ValueError('Registro no encontrado.')
                cn.commit(); return f'Eliminado correctamente ID #{id_}.'
            else: raise ValueError('Operacion invalida.')
        finally: cn.close()
    def clima(self, u, proyecto, ciudad):
        proyecto = (proyecto or '').strip(); partes = [x.strip() for x in (ciudad or '').split(',') if x.strip()]
        if not 2 <= len(proyecto) <= 100 or not partes or len(partes) > 2: raise ValueError('Proyecto o ciudad invalidos.')
        geo = self.http.get('https://geocoding-api.open-meteo.com/v1/search', params={'name': partes[0], 'count': 10, 'language': 'es'}, timeout=12).json()
        lugares = geo.get('results') or []
        if len(partes) == 2: lugares = [x for x in lugares if str(x.get('country','')).casefold() == partes[1].casefold()]
        if not lugares: raise ValueError('Ciudad no encontrada.')
        l = lugares[0]
        d = self.http.get('https://api.open-meteo.com/v1/forecast', params={'latitude': l['latitude'], 'longitude': l['longitude'], 'current': 'temperature_2m,relative_humidity_2m,weather_code', 'timezone': 'auto'}, timeout=12).json()
        a = d.get('current', {}); t, h, c = a.get('temperature_2m'), a.get('relative_humidity_2m'), a.get('weather_code')
        estado = 'Despejado' if c == 0 else 'Nublado' if c <= 3 else 'Lluvia' if 51 <= c <= 67 else 'Nieve' if 71 <= c <= 77 else 'Chubascos o tormenta' if c >= 80 else 'Variable'
        fecha = datetime.now().isoformat(timespec='seconds'); ciudad_fmt = f"{l.get('name')}, {l.get('country')}"
        cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('INSERT INTO REGISTROS (FECHA_CONSULTA,USUARIO,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,HUMEDAD_PCT,ESTADO_CLIMATICO) VALUES (:f,:u,:t,:p,:c,:temp,:hum,:est)', {'f': fecha, 'u': u, 't': 'CLIMA_PROYECTO', 'p': proyecto, 'c': ciudad_fmt, 'temp': t, 'hum': h, 'est': estado}); cn.commit()
        finally: cn.close()
        return {'proyecto': proyecto, 'ciudad': ciudad_fmt, 'temperatura': t, 'humedad': h, 'estado': estado, 'fecha': fecha}
    def pago(self, u, monto, origen, destino):
        try: m = Decimal(str(monto).replace(',','.'))
        except InvalidOperation: raise ValueError('Monto invalido.')
        origen = (origen or '').strip().upper(); destino = (destino or '').strip().upper()
        if not m.is_finite() or not 0 < m <= 1000000000 or not re.fullmatch('[A-Z]{3}', origen) or not re.fullmatch('[A-Z]{3}', destino) or origen == destino: raise ValueError('Monto o monedas invalidas. Ej: CLP, USD, EUR.')
        d = self.http.get(f'https://open.er-api.com/v6/latest/{origen}', timeout=12).json()
        if d.get('result') != 'success' or destino not in d.get('rates', {}): raise ValueError('Tasa no disponible.')
        tasa = Decimal(str(d['rates'][destino])); total = (m*tasa).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP); fecha = datetime.now().isoformat(timespec='seconds')
        cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute('INSERT INTO REGISTROS (FECHA_CONSULTA,USUARIO,TIPO,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TASA_CAMBIO,TOTAL_A_PAGAR) VALUES (:f,:u,:t,:o,:de,:m,:ta,:to_)', {'f': fecha, 'u': u, 't': 'PAGO_INTERNACIONAL', 'o': origen, 'de': destino, 'm': str(m), 'ta': str(tasa), 'to_': str(total)}); cn.commit()
        finally: cn.close()
        return {'monto': str(m), 'origen': origen, 'destino': destino, 'tasa': str(tasa), 'total': str(total), 'fecha': fecha}
    def historial(self, u):
        q = 'SELECT FECHA_CONSULTA,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,HUMEDAD_PCT,ESTADO_CLIMATICO,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TASA_CAMBIO,TOTAL_A_PAGAR FROM REGISTROS WHERE USUARIO=:u ORDER BY ID DESC '
        q += 'FETCH FIRST 50 ROWS ONLY' if self.modo == 'oracle' else 'LIMIT 50'
        cn = self.conectar()
        try:
            cur = cn.cursor(); cur.execute(q, {'u': u}); return [tuple(r) for r in cur.fetchall()]
        finally: cn.close()

async def main(page: ft.Page):
    page.title = 'EcoTech Solutions'; page.bgcolor = CANVAS; page.padding = 0; page.scroll = ft.ScrollMode.AUTO
    try: datos = Datos()
    except Exception as e: page.add(ft.Container(padding=32, content=ft.Text(f'Error: {e}', color=ERROR_FG))); return
    estado = {'usuario': None, 'intentos': 0}
    aviso_texto = ft.Text('', size=13, color=OK_FG, selectable=True)
    aviso_box = ft.Container(visible=False, bgcolor=OK_BG, border=ft.Border.all(1, '#ABEFC6'), border_radius=12, padding=ft.Padding.symmetric(vertical=10, horizontal=14), content=ft.Row([ft.Icon(ft.Icons.CHECK_CIRCLE_OUTLINE, size=18, color=OK_FG), aviso_texto], spacing=10))
    def info(t, error=False):
        if not t: aviso_box.visible = False
        else:
            aviso_box.visible = True; aviso_texto.value = str(t); fg = ERROR_FG if error else OK_FG; aviso_texto.color = fg; aviso_box.bgcolor = ERROR_BG if error else OK_BG; aviso_box.border = ft.Border.all(1, '#FECDCA' if error else '#ABEFC6'); aviso_box.content = ft.Row([ft.Icon(ft.Icons.ERROR_OUTLINE if error else ft.Icons.CHECK_CIRCLE_OUTLINE, size=18, color=fg), aviso_texto], spacing=10)
        page.update()
    def campo(etiqueta, clave=False, v='', hint='', icon=None):
        return ft.TextField(label=etiqueta, value=v, hint_text=hint, password=clave, can_reveal_password=clave, prefix_icon=icon, bgcolor='#F8FBF8', border_color=BORDE_INPUT, focused_border_color=VERDE, border_radius=10, text_size=14, color=TEXTO, label_style=ft.TextStyle(color=TEXTO_SEC, size=13))
    def surface_card(titulo, subtitulo, items, badge_text=None):
        h = []
        if badge_text: h.append(ft.Text(badge_text, size=11, weight=ft.FontWeight.W_600, color=VERDE))
        h.extend([ft.Text(titulo, size=22, weight=ft.FontWeight.BOLD, color=OSCURO), ft.Text(subtitulo, size=13, color=TEXTO_SEC)])
        return ft.Container(bgcolor=SURFACE, border=ft.Border.all(1, BORDE), border_radius=14, padding=24, content=ft.Column([ft.Column(h, spacing=2), ft.Divider(height=1, color='#E4EFE6'), *items], spacing=14))
    def btn_primario(texto, fn, icon=None): return ft.Button(content=texto, icon=icon, on_click=fn, bgcolor=VERDE, color='#FFFFFF', height=42)
    def btn_secundario(texto, fn, icon=None, danger=False): return ft.Button(content=texto, icon=icon, on_click=fn, bgcolor=ERROR_BG if danger else '#F8FBF8', color=ERROR_FG if danger else OSCURO, height=42)
    async def call(fn, *a):
        info('')
        try: r = await asyncio.to_thread(fn, *a); return True, r
        except Exception as e: info(e, True); return False, None
    def login():
        page.controls.clear(); info('')
        u = campo('Usuario', v=USUARIO_DEFECTO, icon=ft.Icons.PERSON_OUTLINE); p = campo('Contrasena', clave=True, v=CLAVE_DEFECTO, icon=ft.Icons.LOCK_OUTLINE)
        nu = campo('Nuevo usuario (3-20 caracteres)', icon=ft.Icons.PERSON_ADD_OUTLINED); np = campo('Nueva contrasena (min. 12 caracteres)', clave=True, icon=ft.Icons.LOCK_OUTLINE); cp = campo('Confirmar contrasena', clave=True, icon=ft.Icons.LOCK_RESET)
        modo = {'actual': 'login'}; panel_form = ft.Column(spacing=14)
        async def entrar(e):
            if estado['intentos'] >= 3: info('Tres intentos fallidos. Cierra y abre de nuevo.', True); return
            ok, r = await call(datos.autenticar, u.value, p.value); p.value = ''
            if ok and r: estado['usuario'] = u.value.strip(); estado['intentos'] = 0; panel()
            else: estado['intentos'] += 1; info(f"Credenciales incorrectas ({estado['intentos']}/3). Usa admin / EcoTech2026!", True)
        async def crear(e):
            ok, _ = await call(datos.registrar, nu.value, np.value, cp.value); np.value = cp.value = ''
            if ok: u.value = nu.value.strip(); nu.value = ''; cambiar_modo('login'); info('Cuenta creada. Ya puedes iniciar sesion.')
        btn_tab_login = ft.Button(content='Iniciar sesion', on_click=lambda e: cambiar_modo('login'), height=38, expand=True)
        btn_tab_reg = ft.Button(content='Crear cuenta', on_click=lambda e: cambiar_modo('register'), height=38, expand=True)
        def render_form():
            is_login = modo['actual'] == 'login'; btn_tab_login.bgcolor = SURFACE if is_login else TINT; btn_tab_login.color = OSCURO if is_login else TEXTO_SEC; btn_tab_reg.bgcolor = TINT if is_login else SURFACE; btn_tab_reg.color = TEXTO_SEC if is_login else OSCURO
            if is_login: panel_form.controls = [u, p, ft.Container(bgcolor=TINT, border=ft.Border.all(1, BORDE), border_radius=10, padding=12, content=ft.Text('Sin .env - Modo automatico:  admin  /  EcoTech2026!  - Solo pulsa Entrar.', size=12, color=TEXTO_SEC)), btn_primario('Entrar al sistema', entrar, ft.Icons.LOGIN)]
            else: panel_form.controls = [nu, np, cp, ft.Container(bgcolor=TINT, border=ft.Border.all(1, BORDE), border_radius=10, padding=12, content=ft.Text('Requisitos: minimo 12 caracteres, mayuscula, minuscula, numero y simbolo.', size=12, color=TEXTO_SEC)), btn_primario('Registrar', crear, ft.Icons.PERSON_ADD)]
        def cambiar_modo(nuevo): modo['actual'] = nuevo; render_form(); page.update()
        render_form()
        hero_izq = ft.Container(col={'xs': 12, 'md': 5}, bgcolor=OSCURO, border_radius=16, padding=32, content=ft.Column([ft.Row([ft.Container(bgcolor=VERDE, border_radius=10, padding=8, content=ft.Icon(ft.Icons.ECO, color='#FFFFFF', size=22)), ft.Text('EcoTech Solutions', size=20, weight=ft.FontWeight.BOLD, color='#FFFFFF')], spacing=12), ft.Container(height=24), ft.Text('Gestion operativa, clima en terreno y divisas.', size=26, weight=ft.FontWeight.BOLD, color='#FFFFFF'), ft.Text('Sin configurar .env. Funciona al instante.', size=14, color='#DCECE0')], spacing=12))
        card_der = ft.Container(col={'xs': 12, 'md': 7}, bgcolor=SURFACE, border=ft.Border.all(1, BORDE), border_radius=16, padding=32, content=ft.Column([ft.Text('Acceder al panel', size=24, weight=ft.FontWeight.BOLD, color=OSCURO), ft.Text('Sin .env - Base local automatica.', size=13, color=TEXTO_SEC), ft.Container(bgcolor=TINT, border=ft.Border.all(1, BORDE), border_radius=12, padding=4, content=ft.Row([btn_tab_login, btn_tab_reg], spacing=4)), aviso_box, panel_form], spacing=16))
        page.add(ft.Container(padding=ft.Padding.symmetric(vertical=32, horizontal=24), content=ft.ResponsiveRow([hero_izq, card_der], spacing=20, run_spacing=20))); page.update()
    def panel():
        page.controls.clear(); info(''); zona = ft.Column(expand=True, spacing=20); ruta = ft.Text('EcoTech / Inicio', size=13, weight=ft.FontWeight.W_600, color=OSCURO)
        modulos_meta = [('Inicio','Inicio',ft.Icons.DASHBOARD_OUTLINED),('Empleados','Empleados',ft.Icons.PEOPLE_OUTLINE),('Departamentos','Departamentos',ft.Icons.APARTMENT_OUTLINED),('Proyectos','Proyectos',ft.Icons.FOLDER_OUTLINED),('RegistrosTiempo','Registros de Tiempo',ft.Icons.SCHEDULE_OUTLINED),('Clima','Clima',ft.Icons.WB_SUNNY_OUTLINED),('Monedas','Monedas',ft.Icons.CURRENCY_EXCHANGE),('Informes','Informes',ft.Icons.ASSESSMENT_OUTLINED),('Seguridad','Seguridad',ft.Icons.SHIELD_OUTLINED)]
        botones = {}
        def navegar(n):
            info(''); etiqueta_ruta = dict((k,lbl) for k,lbl,_ in modulos_meta).get(n,n); ruta.value = f'EcoTech / {etiqueta_ruta}'
            for x,b in botones.items(): b.bgcolor = VERDE if x==n else OSCURO
            zona.controls.clear()
            if n == 'Inicio':
                kpis = ft.ResponsiveRow(spacing=14, run_spacing=14); recientes_col = ft.Column(spacing=8)
                async def cargar_inicio():
                    cards_kpi = []
                    for ent in ENTIDADES:
                        ok, rows = await call(datos.crud, ent, 'listar', estado['usuario']); total = len(rows) if ok and rows is not None else 0
                        cards_kpi.append(ft.Container(col={'xs':6,'md':3}, bgcolor=SURFACE, border=ft.Border.all(1,BORDE), border_radius=12, padding=18, on_click=lambda e, target=ent: navegar(target), content=ft.Column([ft.Text(str(total), size=26, weight=ft.FontWeight.BOLD, color=OSCURO), ft.Text(ent, size=13, weight=ft.FontWeight.W_600, color=TEXTO), ft.Text(NOMBRES[ent], size=11, color=TEXTO_SEC)], spacing=4)))
                    kpis.controls = cards_kpi
                    ok_h, hist = await call(datos.historial, estado['usuario']); recientes_col.controls = []
                    if ok_h and hist:
                        for h in hist[:6]:
                            fecha,tipo,proy,ciud,temp,_hum,est,ori,dest,mbase,_tasa,tot = h; detalle = f'{proy} - {ciud} ({temp} C, {est})' if tipo=='CLIMA_PROYECTO' else f'{mbase} {ori} -> {tot} {dest}'
                            recientes_col.controls.append(ft.Container(bgcolor='#F8FBF8', border=ft.Border.all(1,'#E4EFE6'), border_radius=10, padding=ft.Padding.symmetric(vertical=10, horizontal=14), content=ft.Row([ft.Text('Clima' if tipo=='CLIMA_PROYECTO' else 'Monedas', size=12, weight=ft.FontWeight.W_600, color=VERDE, width=75), ft.Text(detalle, size=13, color=TEXTO, expand=True), ft.Text(str(fecha)[:16].replace('T',' '), size=12, color=TEXTO_SEC)], spacing=12)))
                    else: recientes_col.controls.append(ft.Text('Aun no hay consultas registradas.', size=13, color=TEXTO_SEC))
                    page.update()
                zona.controls = [surface_card(f'Hola, {estado["usuario"]}', 'Gestion operativa, clima y divisas.', [ft.Row([btn_primario('Consultar Clima', lambda e: navegar('Clima'), ft.Icons.WB_SUNNY_OUTLINED), btn_secundario('Convertir Monedas', lambda e: navegar('Monedas'), ft.Icons.CURRENCY_EXCHANGE), btn_secundario('Ver Informes', lambda e: navegar('Informes'), ft.Icons.ASSESSMENT_OUTLINED)], wrap=True, spacing=10)], badge_text='Centro de gestion'), kpis, surface_card('Actividad reciente', 'Ultimas consultas de clima y conversiones', [recientes_col])]
                asyncio.create_task(cargar_inicio())
            elif n in ENTIDADES:
                nombre = campo('Nombre', hint='Entre 2 y 100 caracteres', icon=ft.Icons.BADGE_OUTLINED); desc = campo('Descripcion / horas trabajadas', hint='Detalle operativo', icon=ft.Icons.NOTES_OUTLINED); idf = campo('ID (para actualizar o eliminar)', hint='Selecciona una fila o escribe el ID', icon=ft.Icons.TAG); lista_col = ft.Column(spacing=8)
                def seleccionar_fila(row): idf.value = str(row[0]); nombre.value = str(row[1]); desc.value = str(row[2] or ''); page.update()
                async def ejecutar(accion):
                    ok, r = await call(datos.crud, n, accion, estado['usuario'], idf.value, nombre.value, desc.value)
                    if ok:
                        if accion == 'listar':
                            lista_col.controls = []
                            if not r: lista_col.controls.append(ft.Text('No hay registros.', size=13, color=TEXTO_SEC))
                            else:
                                for x in r: lista_col.controls.append(ft.Container(bgcolor='#F8FBF8', border=ft.Border.all(1,'#E4EFE6'), border_radius=10, padding=ft.Padding.symmetric(vertical=10, horizontal=14), on_click=lambda e, row=x: seleccionar_fila(row), content=ft.Row([ft.Text(f'#{x[0]}', size=12, weight=ft.FontWeight.BOLD, color=VERDE, width=50), ft.Text(str(x[1]), size=14, weight=ft.FontWeight.W_600, color=OSCURO, expand=2), ft.Text(str(x[2] or '-'), size=13, color=TEXTO_SEC, expand=3)], spacing=12)))
                            info(f'{len(r)} registros cargados - Guardado OK.')
                        else:
                            info(str(r) + ' Ahora pulsa Consultar para verlo.')
                            nombre.value = ''; desc.value = ''; idf.value = ''
                            # Recarga lista al tiro para que veas que quedo guardado
                            ok2, r2 = await call(datos.crud, n, 'listar', estado['usuario'])
                            if ok2 and r2: lista_col.controls = [ft.Container(bgcolor='#F8FBF8', border=ft.Border.all(1,'#E4EFE6'), border_radius=10, padding=ft.Padding.symmetric(vertical=10, horizontal=14), on_click=lambda e, row=x: seleccionar_fila(row), content=ft.Row([ft.Text(f'#{x[0]}', size=12, weight=ft.FontWeight.BOLD, color=VERDE, width=50), ft.Text(str(x[1]), size=14, weight=ft.FontWeight.W_600, color=OSCURO, expand=2), ft.Text(str(x[2] or '-'), size=13, color=TEXTO_SEC, expand=3)], spacing=12)) for x in r2]
                    page.update()
                zona.controls = [surface_card(NOMBRES[n], 'Haz clic en una fila para cargar sus datos.', [ft.ResponsiveRow([ft.Container(col={'xs':12,'md':5}, content=nombre), ft.Container(col={'xs':12,'md':5}, content=desc), ft.Container(col={'xs':12,'md':2}, content=idf)], spacing=12), ft.Row([btn_primario('Crear', lambda e: asyncio.create_task(ejecutar('crear')), ft.Icons.ADD), btn_secundario('Consultar', lambda e: asyncio.create_task(ejecutar('listar')), ft.Icons.REFRESH), btn_secundario('Actualizar', lambda e: asyncio.create_task(ejecutar('actualizar')), ft.Icons.EDIT_OUTLINED), btn_secundario('Eliminar', lambda e: asyncio.create_task(ejecutar('eliminar')), ft.Icons.DELETE_OUTLINE, danger=True)], wrap=True, spacing=10)], badge_text='CRUD - Guardado verificado'), surface_card('Registros', 'Listado del mas reciente al mas antiguo', [lista_col])]
                asyncio.create_task(ejecutar('listar'))
            elif n == 'Clima':
                proyecto = campo('Nombre del proyecto', hint='Ej: Parque Eolico Biobio', icon=ft.Icons.FOLDER_OUTLINED); ciudad = campo('Ciudad, pais', v='Santiago, Chile', hint='Ej: Santiago, Chile', icon=ft.Icons.LOCATION_ON_OUTLINED); res_card = ft.Container(visible=False)
                async def buscar(e):
                    ok, r = await call(datos.clima, estado['usuario'], proyecto.value, ciudad.value)
                    if ok and r: res_card.visible = True; res_card.bgcolor = OSCURO; res_card.border_radius = 12; res_card.padding = 20; res_card.content = ft.Column([ft.Text('Resultado GUARDADO en base de datos', size=12, color=TEXTO_SUAVE), ft.Text(f"{r['proyecto']} - {r['ciudad']}", size=18, weight=ft.FontWeight.BOLD, color='#FFFFFF'), ft.Row([ft.Text(f"{r['temperatura']} C", size=28, weight=ft.FontWeight.BOLD, color='#FFFFFF'), ft.Text(f"Humedad: {r['humedad']}%", size=14, color='#DCECE0'), ft.Text(f"Estado: {r['estado']}", size=14, color='#DCECE0')], spacing=20, wrap=True)], spacing=8); info(f"Clima de {r['ciudad']} guardado correctamente.")
                    page.update()
                zona.controls = [surface_card('Clima para proyectos', 'Consulta Open-Meteo y guarda en REGISTROS.', [ft.ResponsiveRow([ft.Container(col={'xs':12,'md':6}, content=proyecto), ft.Container(col={'xs':12,'md':6}, content=ciudad)], spacing=12), btn_primario('Consultar y guardar', buscar, ft.Icons.WB_SUNNY_OUTLINED), res_card], badge_text='Open-Meteo')]
            elif n == 'Monedas':
                monto = campo('Monto', v='100000', icon=ft.Icons.ATTACH_MONEY); origen = campo('Moneda origen (ISO)', v='CLP', icon=ft.Icons.FLAG_OUTLINED); destino = campo('Moneda destino (ISO)', v='USD', icon=ft.Icons.PUBLIC); res_card = ft.Container(visible=False)
                def fijar_par(o,d): origen.value = o; destino.value = d; page.update()
                async def calcular(e):
                    ok, r = await call(datos.pago, estado['usuario'], monto.value, origen.value, destino.value)
                    if ok and r: res_card.visible = True; res_card.bgcolor = OSCURO; res_card.border_radius = 12; res_card.padding = 20; res_card.content = ft.Column([ft.Text('Conversion GUARDADA en base de datos', size=12, color=TEXTO_SUAVE), ft.Text(f"{r['monto']} {r['origen']} = {r['total']} {r['destino']}", size=26, weight=ft.FontWeight.BOLD, color='#FFFFFF'), ft.Text(f"Tasa: {r['tasa']}", size=13, color='#DCECE0')], spacing=6); info('Conversion guardada correctamente.')
                    page.update()
                zona.controls = [surface_card('Monedas nacionales a internacionales', 'Conversion en vivo (CLP, USD, EUR, etc.)', [ft.Row([btn_secundario('CLP -> USD', lambda e: fijar_par('CLP','USD')), btn_secundario('USD -> CLP', lambda e: fijar_par('USD','CLP')), btn_secundario('EUR -> USD', lambda e: fijar_par('EUR','USD'))], wrap=True, spacing=8), ft.ResponsiveRow([ft.Container(col={'xs':12,'md':4}, content=monto), ft.Container(col={'xs':12,'md':4}, content=origen), ft.Container(col={'xs':12,'md':4}, content=destino)], spacing=12), btn_primario('Convertir y guardar', calcular, ft.Icons.CURRENCY_EXCHANGE), res_card], badge_text='Open-ER-API')]
            elif n == 'Informes':
                resumen_row = ft.ResponsiveRow(spacing=12, run_spacing=12); hist_col = ft.Column(spacing=8); cache_informe = {'resumen': [], 'hist': []}
                async def cargar(e=None):
                    resumen_cards = []; resumen_data = []
                    for ent in ENTIDADES:
                        ok, r = await call(datos.crud, ent, 'listar', estado['usuario']); cant = len(r) if ok and r is not None else 0; resumen_data.append((ent,cant)); resumen_cards.append(ft.Container(col={'xs':6,'md':3}, bgcolor='#F8FBF8', border=ft.Border.all(1,BORDE), border_radius=10, padding=14, content=ft.Column([ft.Text(ent, size=12, color=TEXTO_SEC), ft.Text(str(cant), size=22, weight=ft.FontWeight.BOLD, color=OSCURO)], spacing=2)))
                    resumen_row.controls = resumen_cards; cache_informe['resumen'] = resumen_data
                    ok_h, hist = await call(datos.historial, estado['usuario']); hist_col.controls = []
                    if ok_h and hist:
                        cache_informe['hist'] = hist
                        for h in hist:
                            fecha,tipo,proy,ciud,temp,hum,est,ori,dest,mbase,tasa,tot = h; detalle = f'{proy} - {ciud} -> {temp} C, {hum}% ({est})' if tipo=='CLIMA_PROYECTO' else f'{mbase} {ori} -> {tot} {dest} (Tasa {tasa})'
                            hist_col.controls.append(ft.Container(bgcolor='#F8FBF8', border=ft.Border.all(1,'#E4EFE6'), border_radius=10, padding=ft.Padding.symmetric(vertical=10, horizontal=14), content=ft.Row([ft.Text(str(fecha)[:16].replace('T',' '), size=12, color=TEXTO_SEC, width=130), ft.Text(tipo, size=12, weight=ft.FontWeight.W_600, color=VERDE, width=145), ft.Text(detalle, size=13, color=TEXTO, expand=True)], spacing=10)))
                    else: hist_col.controls.append(ft.Text('Sin registros.', size=13, color=TEXTO_SEC))
                    page.update()
                def exportar_csv(e):
                    archivo_csv = BASE / f"ecotech_informe_{estado['usuario']}.csv"
                    with archivo_csv.open('w', newline='', encoding='utf-8-sig') as f:
                        w = csv.writer(f); w.writerow(['Seccion','Fecha','Tipo / Entidad','Detalle','Resultado'])
                        for ent,cant in cache_informe['resumen']: w.writerow(['Resumen','',ent,f'{cant} registros','Local'])
                        for h in cache_informe['hist']:
                            fecha,tipo,proy,ciud,temp,hum,est,ori,dest,mbase,tasa,tot = h; det = f'{proy} ({ciud})' if tipo=='CLIMA_PROYECTO' else f'{mbase} {ori} -> {dest}'; res = f'{temp}C {hum}% {est}' if tipo=='CLIMA_PROYECTO' else f'{tot} {dest} (Tasa {tasa})'; w.writerow(['Historial',fecha,tipo,det,res])
                    info(f'Informe exportado a {archivo_csv.name}')
                zona.controls = [surface_card('Informes consolidados', 'Consulta completa + exportacion a CSV para Excel.', [ft.Row([btn_primario('Actualizar informe', cargar, ft.Icons.REFRESH), btn_secundario('Exportar CSV (Excel)', exportar_csv, ft.Icons.DOWNLOAD)], wrap=True, spacing=10), resumen_row], badge_text='Reportes'), surface_card('Historial - Clima y Monedas', 'Ultimos 50 registros guardados', [hist_col])]
                asyncio.create_task(cargar())
            elif n == 'Seguridad':
                ant = campo('Contrasena actual', True, icon=ft.Icons.LOCK_OUTLINE); nue = campo('Nueva contrasena', True, icon=ft.Icons.KEY_OUTLINED); conf = campo('Confirmar nueva contrasena', True, icon=ft.Icons.LOCK_RESET)
                async def cambiar(e):
                    ok, _ = await call(datos.cambiar, estado['usuario'], ant.value, nue.value, conf.value)
                    if ok: ant.value = nue.value = conf.value = ''; info('Contrasena actualizada.')
                    page.update()
                zona.controls = [surface_card('Seguridad', f'Actualiza la contrasena de "{estado["usuario"]}".', [ant, ft.ResponsiveRow([ft.Container(col={'xs':12,'md':6}, content=nue), ft.Container(col={'xs':12,'md':6}, content=conf)], spacing=12), ft.Container(bgcolor=TINT, border=ft.Border.all(1,BORDE), border_radius=10, padding=12, content=ft.Text('Politica: minimo 12 caracteres, distinta a la actual, con mayuscula, minuscula, numero y simbolo.', size=12, color=TEXTO_SEC)), btn_primario('Actualizar contrasena', cambiar, ft.Icons.SHIELD_OUTLINED)], badge_text='Cuenta')]
            page.update()
        for clave,label,icono in modulos_meta: botones[clave] = ft.Button(content=label, icon=icono, on_click=lambda e, x=clave: navegar(x), bgcolor=VERDE if clave=='Inicio' else OSCURO, color='#FFFFFF', height=40, width=220)
        def salir(e): estado['usuario'] = None; estado['intentos'] = 0; login()
        menu = ft.Container(bgcolor=OSCURO, border_radius=16, padding=18, content=ft.Column([ft.Row([ft.Container(bgcolor=VERDE, border_radius=8, padding=6, content=ft.Icon(ft.Icons.ECO, color='#FFFFFF', size=18)), ft.Text('EcoTech Solutions', color='#FFFFFF', size=16, weight=ft.FontWeight.BOLD)], spacing=10), ft.Divider(height=10, color='#2A5A4A'), ft.Text('GESTION', color=TEXTO_SUAVE, size=11, weight=ft.FontWeight.W_600), botones['Inicio'], botones['Empleados'], botones['Departamentos'], botones['Proyectos'], botones['RegistrosTiempo'], ft.Text('SERVICIOS', color=TEXTO_SUAVE, size=11, weight=ft.FontWeight.W_600), botones['Clima'], botones['Monedas'], ft.Text('REPORTES Y CUENTA', color=TEXTO_SUAVE, size=11, weight=ft.FontWeight.W_600), botones['Informes'], botones['Seguridad'], ft.Divider(height=12, color='#2A5A4A'), ft.Text(f'Sesion: {estado["usuario"]}', color='#DCECE0', size=12), ft.Button(content='Cerrar sesion', icon=ft.Icons.LOGOUT, on_click=salir, bgcolor='#214E3F', color='#FFFFFF', height=40, width=220)], spacing=8))
        topbar = ft.Container(bgcolor=SURFACE, border=ft.Border.all(1,BORDE), border_radius=12, padding=ft.Padding.symmetric(vertical=12, horizontal=18), content=ft.Row([ruta, ft.Text('Modo automatico - Sin .env - Guardado OK', size=12, color=VERDE, weight=ft.FontWeight.W_600)], alignment=ft.MainAxisAlignment.SPACE_BETWEEN))
        page.add(ft.Container(padding=20, content=ft.ResponsiveRow([ft.Container(col={'xs':12,'md':3}, content=menu), ft.Container(col={'xs':12,'md':9}, content=ft.Column([topbar, aviso_box, zona], spacing=16))], spacing=20, run_spacing=20)))
        navegar('Inicio')
    login()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--escritorio', action='store_true'); args = parser.parse_args()
    ft.run(main, view=ft.AppView.FLET_APP if args.escritorio else ft.AppView.WEB_BROWSER, host='127.0.0.1')