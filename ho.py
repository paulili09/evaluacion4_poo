import argparse, asyncio, hashlib, re, secrets
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
import flet as ft
import oracledb
import requests

BASE = Path(__file__).resolve().parent
VERDE = '#1E7A4C'
VERDE_CLARO = '#E8F5EE'
VERDE_OSCURO = '#123B2A'
GRIS_FONDO = '#F2F5F2'
BLANCO = '#FFFFFF'
TEXTO = '#1A2E22'
TEXTO_GRIS = '#5A6B60'
ITERACIONES = 600_000
ENTIDADES = ('Empleados', 'Departamentos', 'Proyectos', 'RegistrosTiempo')
NOMBRES = {'Empleados': 'Empleados', 'Departamentos': 'Departamentos', 'Proyectos': 'Proyectos', 'RegistrosTiempo': 'Registros de tiempo'}
CAMPOS = {
    'Empleados': ('Nombre del empleado', 'Cargo / Email - Ej: Analista, paulina@ecotech.cl', '👤'),
    'Departamentos': ('Nombre del departamento', 'Responsable / Ubicacion - Ej: Ana, Oficina Santiago', '🏢'),
    'Proyectos': ('Nombre del proyecto', 'Ciudad / Estado - Ej: Santiago, En curso', '🌱'),
    'RegistrosTiempo': ('Empleado / Proyecto', 'Horas / Fecha - Ej: 8 horas - 11/12/2026 - EcoTech', '⏱️'),
}
ETIQUETAS_MENU = {'RegistrosTiempo': 'Registros de tiempo'}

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
    def conectar(self):
        return oracledb.connect(user=self._user, password=self._password, dsn=self._dsn, tcp_connect_timeout=15)
    def _init(self):
        ddl = [
            "CREATE TABLE USUARIOS (ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL, PASSWORD_HASH VARCHAR2(128) NOT NULL, PASSWORD_SALT VARCHAR2(32) NOT NULL, HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL)",
            "CREATE TABLE EMPLEADOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
            "CREATE TABLE DEPARTAMENTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
            "CREATE TABLE PROYECTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
            "CREATE TABLE REGISTROS_TIEMPO (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))",
            "CREATE TABLE REGISTROS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, FECHA_CONSULTA VARCHAR2(30) NOT NULL, USUARIO VARCHAR2(20) NOT NULL, TIPO VARCHAR2(30) NOT NULL, PROYECTO VARCHAR2(100), CIUDAD VARCHAR2(100), TEMPERATURA_C NUMBER, HUMEDAD_PCT NUMBER, ESTADO_CLIMATICO VARCHAR2(100), MONEDA_ORIGEN VARCHAR2(3), MONEDA_DESTINO VARCHAR2(3), MONTO_BASE VARCHAR2(30), TASA_CAMBIO VARCHAR2(30), TOTAL_A_PAGAR VARCHAR2(30))",
        ]
        with self.conectar() as cn:
            with cn.cursor() as cur:
                for sql in ddl:
                    try: cur.execute(sql)
                    except oracledb.DatabaseError as exc:
                        if getattr(exc.args[0], 'code', None) != 955: raise
            cn.commit()
    @staticmethod
    def derivar(c, sal):
        return hashlib.pbkdf2_hmac('sha256', c.encode(), bytes.fromhex(sal), ITERACIONES).hex()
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
        return f"Clima {l.get('name')}: {t} C, {h}% humedad, {estado} - Guardado en Oracle."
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
    page.title = 'EcoTech Solutions'
    page.bgcolor = GRIS_FONDO
    page.padding = 0
    page.scroll = ft.ScrollMode.AUTO
    try: datos = Datos()
    except Exception as e: page.add(ft.Text(f'Error Oracle: {e}', color='red')); return
    estado = {'usuario': None, 'intentos': 0}
    aviso = ft.Text('', selectable=True, size=13, weight=ft.FontWeight.BOLD)

    def info(t, error=False):
        aviso.value = str(t)
        aviso.color = '#C62828' if error else VERDE
        page.update()
    def campo(t, clave=False, v=''):
        return ft.TextField(label=t, value=v, password=clave, can_reveal_password=clave, bgcolor=BLANCO, border_color='#D0D8D2', border_radius=14)
    def btn_principal(t, fn):
        return ft.ElevatedButton(t, on_click=fn, bgcolor=VERDE, color=BLANCO, height=46)
    def btn_secundario(t, fn):
        return ft.ElevatedButton(t, on_click=fn, bgcolor=BLANCO, color=VERDE, height=46)
    def card(titulo, subtitulo, items):
        return ft.Container(bgcolor=BLANCO, padding=24, border_radius=18, content=ft.Column([ft.Text(titulo, size=22, weight=ft.FontWeight.BOLD, color=TEXTO), ft.Text(subtitulo, size=13, color=TEXTO_GRIS), ft.Divider(height=10, color='#EEF2EE'), *items], spacing=12))
    def stat_card(emoji, titulo, valor):
        return ft.Container(bgcolor=BLANCO, padding=16, border_radius=16, expand=True, content=ft.Column([ft.Text(emoji, size=28), ft.Text(valor, size=22, weight=ft.FontWeight.BOLD, color=TEXTO), ft.Text(titulo, size=13, weight=ft.FontWeight.BOLD, color=VERDE)], spacing=2))
    def registro_card(id_, titulo, detalle):
        return ft.Container(bgcolor=VERDE_CLARO, padding=12, border_radius=12, content=ft.Row([ft.Text(str(id_), color=BLANCO, weight=ft.FontWeight.BOLD, size=14), ft.Column([ft.Text(titulo, weight=ft.FontWeight.BOLD, size=14, color=TEXTO), ft.Text(detalle or '', size=12, color=TEXTO_GRIS)], spacing=1, expand=True)]))

    async def call(fn, *a):
        info('Procesando...')
        try: r = await asyncio.to_thread(fn, *a); info('Operacion completada.'); return True, r
        except Exception as e: info(str(e), True); return False, None

    def login():
        page.controls.clear()
        page.padding = 0
        u = campo('Usuario', v='admin')
        p = campo('Contrasena', True)
        nu = campo('Nuevo usuario')
        np = campo('Nueva contrasena', True)
        cp = campo('Confirmar contrasena', True)
        async def entrar(e):
            if estado['intentos'] >= 3: info('Tres intentos fallidos. Reinicia.', True); return
            ok, r = await call(datos.autenticar, u.value, p.value)
            p.value = ''
            if ok and r: estado['usuario'] = u.value.strip(); estado['intentos'] = 0; panel()
            else: estado['intentos'] += 1; info('Credenciales incorrectas.', True)
        async def crear(e):
            ok, _ = await call(datos.registrar, nu.value, np.value, cp.value)
            np.value = cp.value = ''
            if ok: info('Cuenta creada. Ya puedes iniciar sesion.')
        izq = ft.Container(bgcolor=VERDE_OSCURO, padding=32, border_radius=28, expand=True, content=ft.Column([ft.Text('ECOTECH', size=34, weight=ft.FontWeight.BOLD, color=BLANCO), ft.Text('SOLUTIONS', size=18, color='#A8E6B8', weight=ft.FontWeight.BOLD), ft.Text('Naturaleza + Tecnologia. Gestion, clima en tiempo real y pagos internacionales.', color='#D6EFE0', size=14), ft.Text('Oracle conectado', color=BLANCO, size=13, weight=ft.FontWeight.BOLD), ft.Text('Clima Open-Meteo', color='#CFF0D8', size=12), ft.Text('Monedas ER-API', color='#CFF0D8', size=12), ft.Text('Seguridad PBKDF2', color='#CFF0D8', size=12)], spacing=10))
        der = ft.Container(padding=28, expand=True, content=ft.Column([ft.Text('Bienvenido', size=26, weight=ft.FontWeight.BOLD, color=TEXTO), ft.Text('Inicia sesion para gestionar tu empresa', color=TEXTO_GRIS), u, p, btn_principal('Entrar al panel', entrar), ft.Divider(), ft.Text('No tienes cuenta? Creala aqui', weight=ft.FontWeight.BOLD, color=TEXTO), nu, np, cp, btn_secundario('Crear cuenta segura', crear), aviso], spacing=12, scroll=ft.ScrollMode.AUTO))
        page.add(ft.Row([izq, der], expand=True, spacing=10))
        page.update()

    def panel():
        page.controls.clear()
        page.padding = 16
        zona = ft.Column(expand=True, scroll=ft.ScrollMode.AUTO, spacing=16)
        ruta = ft.Text('Inicio', size=13, color=TEXTO_GRIS)
        modulos = ['Inicio','Empleados','Departamentos','Proyectos','RegistrosTiempo','Clima','Monedas','Informes','Seguridad']
        botones = {}
        def navegar(n):
            ruta.value = 'EcoTech / ' + ETIQUETAS_MENU.get(n, n)
            for k, b in botones.items():
                b.bgcolor = VERDE if k == n else '#1E5A3A'
            if n == 'Inicio':
                async def cargar_stats():
                    conteos = {}
                    for ent in ENTIDADES:
                        ok, r = await call(datos.crud, ent, 'listar', estado['usuario'])
                        conteos[ent] = len(r) if ok else 0
                    ok, hist = await call(datos.historial, estado['usuario'])
                    lista_hist = []
                    if ok and hist:
                        for h in hist[:5]: lista_hist.append(ft.Text(str(h), size=12))
                    else:
                        lista_hist = [ft.Text('Sin actividad todavia.', color=TEXTO_GRIS)]
                    zona.controls = [
                        ft.Text('Hola, ' + str(estado['usuario']) + ' - Que hacemos hoy?', size=24, weight=ft.FontWeight.BOLD, color=TEXTO),
                        ft.Text('Tu panel de control EcoTech - todo en un solo lugar', color=TEXTO_GRIS),
                        ft.Row([stat_card('Empleados', 'Empleados', str(conteos.get('Empleados',0))), stat_card('Departamentos', 'Departamentos', str(conteos.get('Departamentos',0))), stat_card('Proyectos', 'Proyectos', str(conteos.get('Proyectos',0))), stat_card('Registros', 'Registros', str(conteos.get('RegistrosTiempo',0)))], spacing=12),
                        ft.Row([ft.Container(expand=True, content=card('Clima para proyectos', 'Evita atrasos por clima no previsto', [ft.Text('Consulta temperatura, humedad y estado antes de salir a terreno.', color=TEXTO_GRIS), btn_principal('Consultar clima', lambda e: navegar('Clima'))])), ft.Container(expand=True, content=card('Pagos internacionales', 'Convierte con tasa real', [ft.Text('CLP a USD, EUR y mas. Calculo exacto con tasa actual.', color=TEXTO_GRIS), btn_principal('Convertir moneda', lambda e: navegar('Monedas'))]))], spacing=12),
                        card('Ultima actividad', 'Historial guardado en Oracle', lista_hist)
                    ]
                    page.update()
                zona.controls = [ft.Text('Cargando panel...', color=TEXTO_GRIS)]
                asyncio.create_task(cargar_stats())
            elif n in ENTIDADES:
                label1, label2, emoji = CAMPOS[n]
                nombre = campo(label1)
                desc = campo(label2)
                idf = campo('ID para modificar o eliminar')
                out = ft.Column(spacing=8, scroll=ft.ScrollMode.AUTO, height=320)
                async def ejecutar(a):
                    ok, r = await call(datos.crud, n, a, estado['usuario'], idf.value, nombre.value, desc.value)
                    if ok:
                        if a == 'listar':
                            if r: out.controls = [registro_card(x[0], x[1], x[2]) for x in r]
                            else: out.controls = [ft.Text('Sin registros todavia. Crea el primero arriba.', color=TEXTO_GRIS)]
                        else:
                            out.controls = [ft.Text('Guardado correctamente. Pulsa Consultar para verlo.', color=VERDE, weight=ft.FontWeight.BOLD)]
                            nombre.value = ''; desc.value = ''; idf.value = ''
                    page.update()
                zona.controls = [card(emoji + ' Gestion de ' + NOMBRES[n], 'Crear, consultar, actualizar y eliminar', [nombre, desc, idf, ft.Row([btn_principal('Crear', lambda e: asyncio.create_task(ejecutar('crear'))), btn_secundario('Consultar', lambda e: asyncio.create_task(ejecutar('listar'))), btn_secundario('Actualizar', lambda e: asyncio.create_task(ejecutar('actualizar'))), btn_secundario('Eliminar', lambda e: asyncio.create_task(ejecutar('eliminar')))], wrap=True, spacing=8), ft.Text('Resultados:', weight=ft.FontWeight.BOLD), out])]
            elif n == 'Clima':
                proyecto = campo('Nombre del proyecto - Ej: EcoTech')
                ciudad = campo('Ciudad, pais - Ej: Santiago, Chile')
                out = ft.Container(bgcolor=VERDE_CLARO, padding=16, border_radius=14, visible=False, content=ft.Text('', size=15, weight=ft.FontWeight.BOLD, color=VERDE_OSCURO))
                async def buscar(e):
                    ok, r = await call(datos.clima, estado['usuario'], proyecto.value, ciudad.value)
                    if ok: out.visible = True; out.content.value = str(r); page.update()
                zona.controls = [card('Clima para un proyecto', 'Temperatura, humedad y estado en tiempo real - Se guarda en Oracle', [proyecto, ciudad, btn_principal('Consultar y guardar en Oracle', buscar), out, ft.Text('Tip: Si va a llover, reprograma el trabajo en terreno.', size=12, color=TEXTO_GRIS)])]
            elif n == 'Monedas':
                monto = campo('Monto - Ej: 100000', v='100000')
                origen = campo('Moneda origen - Ej: CLP', v='CLP')
                destino = campo('Moneda destino - Ej: USD', v='USD')
                out = ft.Container(bgcolor='#E0F2F1', padding=16, border_radius=14, visible=False, content=ft.Text('', size=15, weight=ft.FontWeight.BOLD, color='#0F766E'))
                async def calcular(e):
                    ok, r = await call(datos.pago, estado['usuario'], monto.value, origen.value, destino.value)
                    if ok: out.visible = True; out.content.value = str(r); page.update()
                zona.controls = [card('Monedas - Nacional a Internacional', 'Tasa real actualizada - Guardado en Oracle', [monto, origen, destino, ft.Text('Ej: CLP a USD = nacional a internacional | USD a CLP = internacional a nacional', size=12, color=TEXTO_GRIS), btn_principal('Convertir y guardar', calcular), out])]
            elif n == 'Informes':
                out = ft.Column(spacing=8, scroll=ft.ScrollMode.AUTO, height=380)
                async def cargar(e):
                    textos = []
                    for ent in ENTIDADES:
                        ok, r = await call(datos.crud, ent, 'listar', estado['usuario'])
                        if ok: textos.append(ft.Text(CAMPOS[ent][2] + ' ' + NOMBRES[ent] + ': ' + str(len(r)) + ' registros', weight=ft.FontWeight.BOLD, color=TEXTO))
                    ok, hist = await call(datos.historial, estado['usuario'])
                    if ok:
                        textos.append(ft.Text('Historial Oracle - Clima y Monedas:', weight=ft.FontWeight.BOLD, color=VERDE))
                        for h in hist: textos.append(ft.Container(bgcolor=VERDE_CLARO, padding=10, border_radius=10, content=ft.Text(str(h), size=12)))
                    out.controls = textos or [ft.Text('Sin registros.')]; page.update()
                zona.controls = [card('Informes', 'Todo tu negocio + historial de clima y monedas', [btn_principal('Actualizar informe', cargar), out, ft.Text('Para PDF/Excel: copia este resumen a Excel y exporta como PDF.', size=12, color=TEXTO_GRIS)])]
            elif n == 'Seguridad':
                ant = campo('Contrasena actual', True)
                nue = campo('Nueva contrasena', True)
                conf = campo('Confirmar nueva', True)
                async def cambiar(e):
                    ok, _ = await call(datos.cambiar, estado['usuario'], ant.value, nue.value, conf.value)
                    if ok: info('Contrasena actualizada.')
                zona.controls = [card('Seguridad', 'Cambia tu contrasena - 12 caracteres, mayuscula, numero y simbolo', [ant, nue, conf, btn_principal('Actualizar contrasena', cambiar)])]
            page.update()

        for mod in modulos:
            botones[mod] = ft.ElevatedButton(ETIQUETAS_MENU.get(mod, mod), on_click=lambda e, x=mod: navegar(x), bgcolor='#1E5A3A', color=BLANCO, width=220, height=40)
        def salir(e):
            estado['usuario'] = None; estado['intentos'] = 0; login()
        menu = ft.Container(bgcolor=VERDE_OSCURO, border_radius=18, padding=16, content=ft.Column([ft.Text('ECOTECH SOLUTIONS', color=BLANCO, size=20, weight=ft.FontWeight.BOLD), ft.Text('Usuario: ' + str(estado['usuario']), color=BLANCO, size=13), ft.Divider(color='#2A5A42'), ft.Text('GESTION', color='#A8E6B8', size=11, weight=ft.FontWeight.BOLD), botones['Inicio'], botones['Empleados'], botones['Departamentos'], botones['Proyectos'], botones['RegistrosTiempo'], ft.Text('SERVICIOS', color='#A8E6B8', size=11, weight=ft.FontWeight.BOLD), botones['Clima'], botones['Monedas'], ft.Text('REPORTES', color='#A8E6B8', size=11, weight=ft.FontWeight.BOLD), botones['Informes'], ft.Text('CUENTA', color='#A8E6B8', size=11, weight=ft.FontWeight.BOLD), botones['Seguridad'], ft.Divider(color='#2A5A42'), ft.ElevatedButton('Cerrar sesion', on_click=salir, bgcolor='#C62828', color=BLANCO, height=40)], spacing=8, scroll=ft.ScrollMode.AUTO))
        header = ft.Container(bgcolor=BLANCO, padding=14, border_radius=16, content=ft.Row([ft.Column([ft.Text('EcoTech Solutions - Centro de gestion Oracle', size=18, weight=ft.FontWeight.BOLD, color=TEXTO), ruta], spacing=1), ft.Text('En linea - Oracle conectado', color=VERDE, size=12, weight=ft.FontWeight.BOLD)], alignment=ft.MainAxisAlignment.SPACE_BETWEEN))
        page.add(ft.Column([header, ft.Row([ft.Container(content=menu, width=250), ft.Container(content=zona, expand=True)], expand=True, vertical_alignment=ft.CrossAxisAlignment.START, spacing=16), aviso], expand=True, spacing=14))
        navegar('Inicio')
    login()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--escritorio', action='store_true'); args = parser.parse_args()
    ft.run(main, view=ft.AppView.FLET_APP if args.escritorio else ft.AppView.WEB_BROWSER, host='127.0.0.1')