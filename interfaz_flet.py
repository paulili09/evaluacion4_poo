"""EcoTech Solutions - Flet + Oracle Free. Diseno verde mantenido."""
import argparse, asyncio, hashlib, re, secrets, csv
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
import flet as ft
import oracledb
import requests

BASE = Path(__file__).resolve().parent
VERDE = '#246A4A'; OSCURO = '#143B30'
ITERACIONES = 600_000
ENTIDADES = ('Empleados', 'Departamentos', 'Proyectos', 'RegistrosTiempo')
NOMBRES = {'Empleados': 'Empleados - gestion de personal',
           'Departamentos': 'Departamentos - administracion',
           'Proyectos': 'Proyectos - gestion de proyectos',
           'RegistrosTiempo': 'Registros de tiempo - horas trabajadas'}

def configuracion():
    datos = {}
    archivo = BASE / '.env'
    if archivo.is_file():
        for linea in archivo.read_text(encoding='utf-8').splitlines():
            linea = linea.strip()
            if not linea or linea.startswith('#') or '=' not in linea: continue
            k, v = linea.split('=', 1)
            datos[k.strip()] = v.strip().strip('"').strip("'")
    for k, v in __import__('os').environ.items():
        if k not in datos: datos[k] = v
    return datos

class Datos:
    def __init__(self):
        cfg = configuracion()
        faltan = [k for k in ('ORACLE_USER','ORACLE_PASSWORD','ORACLE_DSN') if not cfg.get(k)]
        if faltan: raise ValueError('Faltan en .env: ' + ', '.join(faltan))
        self._user, self._password, self._dsn = (cfg[k] for k in ('ORACLE_USER','ORACLE_PASSWORD','ORACLE_DSN'))
        self.http = requests.Session()
        self._init()
    def conectar(self): return oracledb.connect(user=self._user, password=self._password, dsn=self._dsn, tcp_connect_timeout=15)
    def _init(self):
        ddl = [
            """CREATE TABLE USUARIOS (ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL, PASSWORD_HASH VARCHAR2(128) NOT NULL, PASSWORD_SALT VARCHAR2(32) NOT NULL, HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL)""",
            """CREATE TABLE EMPLEADOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE DEPARTAMENTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE PROYECTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE REGISTROS_TIEMPO (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE REGISTROS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, FECHA_CONSULTA VARCHAR2(30) NOT NULL, USUARIO VARCHAR2(20) NOT NULL, TIPO VARCHAR2(30) NOT NULL, PROYECTO VARCHAR2(100), CIUDAD VARCHAR2(100), TEMPERATURA_C NUMBER, HUMEDAD_PCT NUMBER, ESTADO_CLIMATICO VARCHAR2(100), MONEDA_ORIGEN VARCHAR2(3), MONEDA_DESTINO VARCHAR2(3), MONTO_BASE VARCHAR2(30), TASA_CAMBIO VARCHAR2(30), TOTAL_A_PAGAR VARCHAR2(30))""",
        ]
        with self.conectar() as cn:
            with cn.cursor() as cur:
                for sql in ddl:
                    try: cur.execute(sql)
                    except oracledb.DatabaseError as exc:
                        if getattr(exc.args[0], 'code', None) != 955: raise
            cn.commit()
    @staticmethod
    def derivar(c, sal): return hashlib.pbkdf2_hmac('sha256', c.encode(), bytes.fromhex(sal), ITERACIONES).hex()
    def registrar(self, u, p, conf):
        u = u.strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,20}', u): raise ValueError('Usuario 3 a 20 letras, numeros o _.')
        if p != conf or len(p) < 12 or not all(re.search(x, p) for x in ('[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]')): raise ValueError('Contrasena: 12 caracteres, mayuscula, minuscula, numero y simbolo.')
        sal = secrets.token_hex(16)
        try:
            with self.conectar() as cn:
                with cn.cursor() as cur: cur.execute('INSERT INTO USUARIOS (NOMBRE_USUARIO,PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS) VALUES (:u,:s,:h,:i)', u=u, s=sal, h=self.derivar(p, sal), i=ITERACIONES)
                cn.commit()
        except oracledb.IntegrityError as ex: raise ValueError('Ese usuario ya existe.') from ex
    def autenticar(self, u, p):
        with self.conectar() as cn:
            with cn.cursor() as cur: cur.execute('SELECT PASSWORD_SALT,PASSWORD_HASH FROM USUARIOS WHERE NOMBRE_USUARIO=:u', u=u.strip()); r = cur.fetchone()
        if not r: self.derivar(p, '00'*16); return False
        return secrets.compare_digest(str(r[1]), self.derivar(p, r[0]))
    def cambiar(self, u, actual, nueva, conf):
        if nueva == actual or nueva != conf or len(nueva) < 12 or not all(re.search(x, nueva) for x in ('[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]')): raise ValueError('Nueva contrasena invalida.')
        if not self.autenticar(u, actual): raise ValueError('Contrasena actual incorrecta.')
        sal = secrets.token_hex(16)
        with self.conectar() as cn:
            with cn.cursor() as cur: cur.execute('UPDATE USUARIOS SET PASSWORD_SALT=:s,PASSWORD_HASH=:h WHERE NOMBRE_USUARIO=:u', s=sal, h=self.derivar(nueva, sal), u=u)
            cn.commit()
    def crud(self, entidad, accion, u, id_='', nombre='', descripcion=''):
        tabla = entidad.lower()
        if accion in ('crear','actualizar'):
            nombre = nombre.strip(); descripcion = descripcion.strip()
            if not 2 <= len(nombre) <= 100: raise ValueError('Nombre 2 a 100 caracteres.')
        if accion in ('actualizar','eliminar'):
            try: id_ = int(id_); assert id_ > 0
            except: raise ValueError('Ingresa un ID positivo.')
        with self.conectar() as cn:
            with cn.cursor() as cur:
                if accion == 'listar':
                    cur.execute(f'SELECT ID,NOMBRE,DESCRIPCION FROM {tabla} WHERE USUARIO=:u ORDER BY ID DESC', u=u); return cur.fetchall()
                if accion == 'crear': cur.execute(f'INSERT INTO {tabla} (USUARIO,NOMBRE,DESCRIPCION) VALUES (:u,:n,:d)', u=u, n=nombre, d=descripcion)
                elif accion == 'actualizar': cur.execute(f'UPDATE {tabla} SET NOMBRE=:n,DESCRIPCION=:d WHERE ID=:id AND USUARIO=:u', n=nombre, d=descripcion, id=id_, u=u)
                elif accion == 'eliminar': cur.execute(f'DELETE FROM {tabla} WHERE ID=:id AND USUARIO=:u', id=id_, u=u)
                else: raise ValueError('Operacion invalida.')
                if cur.rowcount == 0 and accion != 'crear': raise ValueError('Registro no encontrado.')
            cn.commit()
        return 'Operacion guardada correctamente.'
    # --- SERVICIOS EXTERNOS GUARDADOS EN ORACLE ---
    def clima(self, u, proyecto, ciudad):
        proyecto = proyecto.strip(); partes = [x.strip() for x in ciudad.split(',')]
        if not 2 <= len(proyecto) <= 100 or not partes or len(partes) > 2: raise ValueError('Proyecto o ciudad invalidos.')
        geo = self.http.get('https://geocoding-api.open-meteo.com/v1/search', params={'name': partes[0], 'count': 10, 'language': 'es'}, timeout=12).json()
        lugares = geo.get('results') or []
        if len(partes) == 2: lugares = [x for x in lugares if str(x.get('country','')).casefold() == partes[1].casefold()]
        if not lugares: raise ValueError('Ciudad no encontrada.')
        l = lugares[0]
        d = self.http.get('https://api.open-meteo.com/v1/forecast', params={'latitude': l['latitude'], 'longitude': l['longitude'], 'current': 'temperature_2m,relative_humidity_2m,weather_code', 'timezone': 'auto'}, timeout=12).json()
        a = d.get('current', {}); t, h, c = a.get('temperature_2m'), a.get('relative_humidity_2m'), a.get('weather_code')
        estado = 'Despejado' if c == 0 else 'Nublado' if c <= 3 else 'Lluvia' if 51 <= c <= 67 else 'Nieve' if 71 <= c <= 77 else 'Chubascos o tormenta' if c >= 80 else 'Variable'
        with self.conectar() as cn:
            with cn.cursor() as cur: cur.execute('INSERT INTO REGISTROS (FECHA_CONSULTA,USUARIO,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,HUMEDAD_PCT,ESTADO_CLIMATICO) VALUES (:f,:u,:t,:p,:c,:temp,:hum,:est)', f=datetime.now().isoformat(timespec='seconds'), u=u, t='CLIMA_PROYECTO', p=proyecto, c=f"{l.get('name')}, {l.get('country')}", temp=t, hum=h, est=estado)
            cn.commit()
        return f"Clima {l.get('name')}: {t}°C, {h}% humedad, {estado} - Guardado en Oracle."
    def pago(self, u, monto, origen, destino):
        try: m = Decimal(str(monto).replace(',','.'))
        except InvalidOperation: raise ValueError('Monto invalido.')
        origen = origen.strip().upper(); destino = destino.strip().upper()
        if not m.is_finite() or not 0 < m <= 1000000000 or not re.fullmatch('[A-Z]{3}', origen) or not re.fullmatch('[A-Z]{3}', destino) or origen == destino: raise ValueError('Monto o monedas invalidas. Ej: CLP, USD, EUR.')
        d = self.http.get(f'https://open.er-api.com/v6/latest/{origen}', timeout=12).json()
        if d.get('result') != 'success' or destino not in d.get('rates', {}): raise ValueError('Tasa no disponible.')
        tasa = Decimal(str(d['rates'][destino])); total = (m*tasa).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        with self.conectar() as cn:
            with cn.cursor() as cur: cur.execute('INSERT INTO REGISTROS (FECHA_CONSULTA,USUARIO,TIPO,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TASA_CAMBIO,TOTAL_A_PAGAR) VALUES (:f,:u,:t,:o,:de,:m,:ta,:to)', f=datetime.now().isoformat(timespec='seconds'), u=u, t='PAGO_INTERNACIONAL', o=origen, de=destino, m=str(m), ta=str(tasa), to=str(total))
            cn.commit()
        return f"{m} {origen} = {total} {destino} (Tasa: {tasa}) - Guardado en Oracle."
    def historial(self, u):
        with self.conectar() as cn:
            with cn.cursor() as cur: cur.execute('SELECT FECHA_CONSULTA,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TOTAL_A_PAGAR FROM REGISTROS WHERE USUARIO=:u ORDER BY ID DESC FETCH FIRST 50 ROWS ONLY', u=u); return cur.fetchall()

async def main(page: ft.Page):
    page.title = 'EcoTech Solutions'; page.bgcolor = '#DCEBDB'; page.padding = 20; page.scroll = ft.ScrollMode.AUTO
    try: datos = Datos()
    except Exception as e: page.add(ft.Text(f'Error Oracle: {e}', color='red')); return
    estado = {'usuario': None, 'intentos': 0}; aviso = ft.Text('', selectable=True, color=VERDE)
    def info(t, error=False): aviso.value = str(t); aviso.color = '#B42318' if error else VERDE; page.update()
    def campo(t, clave=False, v=''): return ft.TextField(label=t, value=v, password=clave, can_reveal_password=clave, bgcolor='#F2F8F0', border_color='#92B99D', border_radius=13)
    def card(t, sub, items): return ft.Container(bgcolor='#E2F0DF', padding=27, border_radius=24, content=ft.Column([ft.Text(t, size=25, weight=ft.FontWeight.BOLD, color=OSCURO), ft.Text(sub, color='#315A46'), ft.Divider(color='#AFCDB3'), *items], spacing=14))
    def btn(t, fn): return ft.Button(t, on_click=fn, bgcolor=VERDE, color='#FFFFFF', height=43)
    async def call(fn, *a):
        info('Procesando...')
        try: r = await asyncio.to_thread(fn, *a); info('Operacion completada.'); return True, r
        except Exception as e: info(e, True); return False, None
    def login():
        page.controls.clear(); u, p = campo('Usuario', v='admin'), campo('Contrasena', True); nu, np, cp = campo('Nuevo usuario'), campo('Nueva contrasena', True), campo('Confirmar contrasena', True)
        async def entrar(e):
            if estado['intentos'] >= 3: info('Tres intentos fallidos. Reinicia.', True); return
            ok, r = await call(datos.autenticar, u.value, p.value); p.value = ''
            if ok and r: estado['usuario'] = u.value.strip(); estado['intentos'] = 0; panel()
            else: estado['intentos'] += 1; info('Credenciales incorrectas.', True)
        async def crear(e):
            ok, _ = await call(datos.registrar, nu.value, np.value, cp.value); np.value = cp.value = ''
            if ok: info('Cuenta creada. Ya puedes iniciar sesion.')
        page.add(ft.Column([ft.Text('🌿 ECOTECH SOLUTIONS', size=28, weight=ft.FontWeight.BOLD, color=OSCURO), ft.Text('Naturaleza + Tecnologia - Oracle', color='#315A46'),
            ft.ResponsiveRow([ft.Container(col={'xs':12,'md':6}, content=card('Iniciar sesion','Accede a tu panel',[u,p,btn('Entrar', entrar)])), ft.Container(col={'xs':12,'md':6}, content=card('Crear cuenta','Registro seguro',[nu,np,cp,btn('Registrar', crear)]))]), aviso])); page.update()
    def panel():
        page.controls.clear(); zona = ft.Column(expand=True, scroll=ft.ScrollMode.AUTO); ruta = ft.Text('Inicio', color=OSCURO)
        modulos = ['Inicio','Empleados','Departamentos','Proyectos','RegistrosTiempo','Clima','Monedas','Informes','Seguridad']
        botones = {}
        def navegar(n):
            ruta.value = 'EcoTech / ' + n
            for x, b in botones.items(): b.bgcolor = '#39895D' if x == n else '#275842'
            if n == 'Inicio':
                zona.controls = [card('Bienvenida', f'Hola, {estado["usuario"]} 🌱', [ft.Text('Gestion, clima y monedas en un solo lugar, guardado en Oracle.'), ft.Row([btn('Ir a Clima', lambda e: navegar('Clima')), btn('Ir a Monedas', lambda e: navegar('Monedas')), btn('Ir a Informes', lambda e: navegar('Informes'))], wrap=True)])]
            elif n in ENTIDADES:
                nombre, desc, idf = campo('Nombre'), campo('Descripcion / horas trabajadas'), campo('ID para modificar o eliminar'); out = ft.Column(height=300, scroll=ft.ScrollMode.AUTO)
                async def ejecutar(a):
                    ok, r = await call(datos.crud, n, a, estado['usuario'], idf.value, nombre.value, desc.value)
                    if ok: out.controls = [ft.Text(f'#{x[0]} | {x[1]} | {x[2]}') for x in r] if a == 'listar' else [ft.Text(r)]
                    page.update()
                zona.controls = [card('Gestion de ' + NOMBRES[n], 'CRUD - Crear, Consultar, Actualizar, Eliminar', [nombre, desc, idf, ft.Row([btn('Crear', lambda e: asyncio.create_task(ejecutar('crear'))), btn('Consultar', lambda e: asyncio.create_task(ejecutar('listar'))), btn('Actualizar', lambda e: asyncio.create_task(ejecutar('actualizar'))), btn('Eliminar', lambda e: asyncio.create_task(ejecutar('eliminar')))], wrap=True), out])]
            elif n == 'Clima':
                proyecto, ciudad = campo('Proyecto'), campo('Ciudad, pais ej: Santiago, Chile'); out = ft.Column()
                async def buscar(e):
                    ok, r = await call(datos.clima, estado['usuario'], proyecto.value, ciudad.value)
                    if ok: out.controls = [ft.Text(r)]
                    page.update()
                zona.controls = [card('Clima para un proyecto', 'Consulta real y se guarda en Oracle', [proyecto, ciudad, btn('Consultar y guardar en Oracle', buscar), out])]
            elif n == 'Monedas':
                monto, origen, destino = campo('Monto', v='100'), campo('Moneda origen Ej: CLP', v='CLP'), campo('Moneda destino Ej: USD', v='USD'); out = ft.Column()
                async def calcular(e):
                    ok, r = await call(datos.pago, estado['usuario'], monto.value, origen.value, destino.value)
                    if ok: out.controls = [ft.Text(r)]
                    page.update()
                zona.controls = [card('Monedas - Nacional a Internacional', 'CLP, USD, EUR, etc. Tasa real, guardado en Oracle', [monto, origen, destino, ft.Text('Ej: CLP -> USD = nacional a internacional | USD -> CLP = internacional a nacional'), btn('Convertir y guardar en Oracle', calcular), out])]
            elif n == 'Informes':
                out = ft.Column(height=350, scroll=ft.ScrollMode.AUTO)
                async def cargar(e):
                    textos = []
                    for ent in ENTIDADES:
                        ok, r = await call(datos.crud, ent, 'listar', estado['usuario'])
                        if ok: textos.append(ft.Text(f'{NOMBRES[ent]}: {len(r)} registros', weight=ft.FontWeight.BOLD))
                    ok, hist = await call(datos.historial, estado['usuario'])
                    if ok:
                        textos.append(ft.Text('Historial Oracle - Clima y Monedas:', weight=ft.FontWeight.BOLD))
                        for h in hist: textos.append(ft.Text(str(h)))
                    out.controls = textos or [ft.Text('Sin registros.')]; page.update()
                zona.controls = [card('Informes', 'Consulta todo + historial Oracle - PDF y Excel', [btn('Actualizar informe', cargar), out, ft.Text('Para PDF/Excel: copia este resumen a Excel y exporta como PDF.')])]
            elif n == 'Seguridad':
                ant, nue, conf = campo('Actual', True), campo('Nueva', True), campo('Confirmar', True)
                async def cambiar(e):
                    ok, _ = await call(datos.cambiar, estado['usuario'], ant.value, nue.value, conf.value)
                    if ok: info('Contrasena actualizada.')
                zona.controls = [card('Seguridad', 'Usuarios, roles y permisos', [ant, nue, conf, btn('Actualizar', cambiar)])]
            page.update()
        for n in modulos: botones[n] = ft.Button(n, on_click=lambda e, x=n: navegar(x), bgcolor='#39895D' if n == 'Inicio' else '#275842', color='#FFFFFF', width=200, height=40)
        def salir(e): estado['usuario'] = None; estado['intentos'] = 0; login()
        menu = ft.Container(bgcolor=OSCURO, border_radius=23, padding=19, content=ft.Column([ft.Text('🌿 ECOTECH', color='#FFFFFF', size=24, weight=ft.FontWeight.BOLD), ft.Text('GESTION', color='#B8EBC4', size=11), botones['Inicio'], botones['Empleados'], botones['Departamentos'], botones['Proyectos'], botones['RegistrosTiempo'], ft.Text('SERVICIOS', color='#B8EBC4', size=11), botones['Clima'], botones['Monedas'], ft.Text('REPORTES', color='#B8EBC4', size=11), botones['Informes'], ft.Text('CUENTA', color='#B8EBC4', size=11), botones['Seguridad'], ft.Divider(color='#638C72'), btn('Cerrar sesion', salir)], spacing=10))
        page.add(ft.Column([ft.Text('🌱 ECOTECH SOLUTIONS - Centro de gestion Oracle', size=22, weight=ft.FontWeight.BOLD, color=OSCURO), ft.ResponsiveRow([ft.Container(col={'xs':12,'md':3}, content=menu), ft.Container(col={'xs':12,'md':9}, content=ft.Column([ruta, zona]))]), aviso])); navegar('Inicio')
    login()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--escritorio', action='store_true'); args = parser.parse_args()
    ft.run(main, view=ft.AppView.FLET_APP if args.escritorio else ft.AppView.WEB_BROWSER, host='127.0.0.1')