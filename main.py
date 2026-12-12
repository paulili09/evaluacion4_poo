"""EcoTech Solutions: menu terminal y persistencia Oracle Free.
Instalar: py -m pip install oracledb requests
Ejecutar: py main.py
"""
import getpass
import hashlib
import os
import re
import secrets
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
import oracledb
import requests

BASE = Path(__file__).resolve().parent
ITERACIONES = 600_000
MAX_INTENTOS = 3

def configuracion():
    datos = {}
    lugares = [BASE / '.env', Path.cwd() / '.env', BASE.parent / '.env']
    archivo = BASE / '.env'
    for posible in lugares:
        if posible.is_file():
            archivo = posible
            break
    if archivo.is_file():
        for linea in archivo.read_text(encoding='utf-8').splitlines():
            linea = linea.strip()
            if not linea or linea.startswith('#') or '=' not in linea:
                continue
            clave, valor = linea.split('=', 1)
            datos[clave.strip()] = valor.strip().strip('"').strip("'")
    for clave, valor in os.environ.items():
        if clave not in datos:
            datos[clave] = valor
    for clave in ("ORACLE_USER", "ORACLE_DSN"):
        if clave in datos:
            datos[clave] = datos[clave].strip()
    faltan = [k for k in ('ORACLE_USER', 'ORACLE_PASSWORD', 'ORACLE_DSN') if not datos.get(k)]
    if faltan:
        print(f"\nNo encontre .env en {archivo}. Te lo creo ahora:")
        por_defecto = {'ORACLE_USER': 'system', 'ORACLE_PASSWORD': 'Oracle123', 'ORACLE_DSN': 'localhost:1521/FREEPDB1'}
        for clave in faltan:
            valor = input(f"{clave} [{por_defecto[clave]}]: ").strip()
            datos[clave] = valor if valor else por_defecto[clave]
        try:
            with open(BASE / '.env', 'w', encoding='utf-8') as f:
                f.write(f"ORACLE_USER={datos['ORACLE_USER']}\n")
                f.write(f"ORACLE_PASSWORD={datos['ORACLE_PASSWORD']}\n")
                f.write(f"ORACLE_DSN={datos['ORACLE_DSN']}\n")
            print(f".env creado en: {BASE / '.env'}")
        except OSError:
            pass
    return datos

class GestorBaseDatos:
    def __init__(self):
        cfg = configuracion()
        self._user, self._password, self._dsn = (cfg[k] for k in ('ORACLE_USER', 'ORACLE_PASSWORD', 'ORACLE_DSN'))
    def conectar(self):
        return oracledb.connect(user=self._user, password=self._password, dsn=self._dsn, tcp_connect_timeout=15)
    def comprobar(self):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('SELECT USER FROM DUAL')
                return cur.fetchone()[0]
    def inicializar_esquema(self):
        ddl = (
            '''CREATE TABLE USUARIOS (ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL, PASSWORD_HASH VARCHAR2(128) NOT NULL, PASSWORD_SALT VARCHAR2(32) NOT NULL, HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL, PASSWORD_CHANGE_REQUIRED NUMBER DEFAULT 0 NOT NULL)''',
            '''CREATE TABLE REGISTROS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, FECHA_CONSULTA VARCHAR2(30) NOT NULL, HORA_CLIMA VARCHAR2(30), HORA_LOCAL VARCHAR2(30), ZONA_HORARIA VARCHAR2(100), USUARIO VARCHAR2(20) NOT NULL, TIPO VARCHAR2(30) NOT NULL, PROYECTO VARCHAR2(100), CIUDAD VARCHAR2(100), TEMPERATURA_C NUMBER, HUMEDAD_PCT NUMBER, ESTADO_CLIMATICO VARCHAR2(100), RECOMENDACION_OPERATIVA VARCHAR2(200), MONEDA_ORIGEN VARCHAR2(3), MONEDA_DESTINO VARCHAR2(3), MONTO_BASE VARCHAR2(30), TASA_CAMBIO VARCHAR2(30), TOTAL_A_PAGAR VARCHAR2(30))''',
            '''CREATE TABLE ACCIONES_USUARIO (ID_ACCION NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY, FECHA_ACCION TIMESTAMP DEFAULT SYSTIMESTAMP, USUARIO VARCHAR2(20) NOT NULL, ACCION VARCHAR2(40) NOT NULL)''',
        )
        with self.conectar() as cn:
            with cn.cursor() as cur:
                for sql in ddl:
                    try:
                        cur.execute(sql)
                    except oracledb.DatabaseError as exc:
                        if getattr(exc.args[0], 'code', None) != 955:
                            raise
            cn.commit()
    def registrar_accion(self, usuario, accion):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('INSERT INTO ACCIONES_USUARIO (USUARIO,ACCION) VALUES (:u,:a)', u=usuario, a=accion[:40])
            cn.commit()
    def consultar_registros(self, usuario, limite=10):
        limite = max(1, min(int(limite), 50))
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('''SELECT ID,FECHA_CONSULTA,HORA_CLIMA,HORA_LOCAL,ZONA_HORARIA,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,HUMEDAD_PCT,ESTADO_CLIMATICO,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TASA_CAMBIO,TOTAL_A_PAGAR FROM REGISTROS WHERE USUARIO=:u ORDER BY ID DESC FETCH FIRST :lim ROWS ONLY''', u=usuario, lim=limite)
                return cur.fetchall()
    def guardar_registro(self, registro):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                if registro['tipo'] == 'CLIMA_PROYECTO':
                    cur.execute('''INSERT INTO REGISTROS (FECHA_CONSULTA,HORA_CLIMA,HORA_LOCAL,ZONA_HORARIA,USUARIO,TIPO,PROYECTO,CIUDAD,TEMPERATURA_C,HUMEDAD_PCT,ESTADO_CLIMATICO,RECOMENDACION_OPERATIVA) VALUES (:fecha_consulta,:hora_clima,:hora_local,:zona_horaria,:usuario,:tipo,:proyecto,:ciudad,:temperatura_c,:humedad_pct,:estado_climatico,:recomendacion_operativa)''', registro)
                else:
                    cur.execute('''INSERT INTO REGISTROS (FECHA_CONSULTA,USUARIO,TIPO,MONEDA_ORIGEN,MONEDA_DESTINO,MONTO_BASE,TASA_CAMBIO,TOTAL_A_PAGAR) VALUES (:fecha_consulta,:usuario,:tipo,:moneda_origen,:moneda_destino,:monto_base,:tasa_cambio,:total_a_pagar)''', registro)
            cn.commit()

class GestorAutenticacion:
    def __init__(self, bd):
        self.bd = bd; self.usuario_actual = None
    @staticmethod
    def fuerte(clave):
        return len(clave) >= 12 and all(re.search(p, clave) for p in ('[A-Z]', '[a-z]', '[0-9]', '[^A-Za-z0-9]'))
    @staticmethod
    def derivar(clave, sal, iteraciones=ITERACIONES):
        return hashlib.pbkdf2_hmac('sha256', clave.encode(), bytes.fromhex(sal), int(iteraciones)).hex()
    def registrar_usuario(self, u, p, conf):
        u = u.strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,20}', u): raise ValueError('Usuario de 3 a 20 caracteres alfanumericos o _.')
        if p != conf or not self.fuerte(p): raise ValueError('Contrasena invalida: 12 caracteres, mayuscula, minuscula, numero y simbolo.')
        sal = secrets.token_hex(16)
        try:
            with self.bd.conectar() as cn:
                with cn.cursor() as cur:
                    cur.execute('''INSERT INTO USUARIOS (NOMBRE_USUARIO,PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS) VALUES (:u,:s,:h,:i)''', u=u, s=sal, h=self.derivar(p, sal), i=ITERACIONES)
                cn.commit()
        except oracledb.IntegrityError as exc: raise ValueError('Ese usuario ya existe.') from exc
    def autenticar(self, u, p):
        self.usuario_actual = None; u = u.strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,20}', u) or not p: return False
        with self.bd.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('SELECT PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS FROM USUARIOS WHERE NOMBRE_USUARIO=:u', u=u)
                row = cur.fetchone()
        if not row:
            self.derivar(p, '00' * 16); return False
        if secrets.compare_digest(str(row[1]), self.derivar(p, row[0], row[2])):
            self.usuario_actual = u; return True
        return False
    def iniciar_sesion(self):
        for n in range(MAX_INTENTOS):
            if self.autenticar(input('Usuario: '), getpass.getpass('Contrasena: ')):
                print('Sesion iniciada.'); return True
            print(f'Credenciales incorrectas ({n+1}/{MAX_INTENTOS}).')
        return False
    def cambiar_contrasena(self):
        if not self.usuario_actual: raise ValueError('Inicia sesion.')
        anterior = getpass.getpass('Contrasena actual: '); nueva = getpass.getpass('Nueva contrasena: '); conf = getpass.getpass('Confirmar: ')
        if not self.autenticar(self.usuario_actual, anterior): raise ValueError('Contrasena actual incorrecta.')
        if nueva == anterior or nueva != conf or not self.fuerte(nueva): raise ValueError('Nueva contrasena invalida.')
        u = self.usuario_actual; sal = secrets.token_hex(16)
        with self.bd.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('''UPDATE USUARIOS SET PASSWORD_SALT=:s,PASSWORD_HASH=:h,HASH_ITERATIONS=:i,PASSWORD_CHANGE_REQUIRED=0 WHERE NOMBRE_USUARIO=:u''', s=sal, h=self.derivar(nueva, sal), i=ITERACIONES, u=u)
            cn.commit()
        print('Contrasena actualizada.')

class ServicioEcoTech:
    def __init__(self, bd, auth):
        self.bd = bd; self.auth = auth; self.http = requests.Session()
        self.urls = {'geo': 'https://geocoding-api.open-meteo.com/v1/search', 'clima': 'https://api.open-meteo.com/v1/forecast', 'moneda': 'https://open.er-api.com/v6/latest', 'paises': 'https://countriesnow.space/api/v0.1/countries', 'ciudades': 'https://countriesnow.space/api/v0.1/countries/cities'}
    def solicitar(self, metodo, url, **kw):
        if not self.auth.usuario_actual: raise ValueError('Inicia sesion primero.')
        try:
            r = self.http.request(metodo, url, timeout=12, **kw); r.raise_for_status(); d = r.json()
        except (requests.RequestException, ValueError) as exc: raise ValueError('Error consultando el servicio externo.') from exc
        if not isinstance(d, dict): raise ValueError('Respuesta JSON invalida.')
        return d
    def clima(self, proyecto, ciudad):
        proyecto = proyecto.strip(); partes = [x.strip() for x in ciudad.split(',')]
        if not 2 <= len(proyecto) <= 100 or len(partes) > 2 or any(not re.fullmatch("[A-Za-zÁÉÍÓÚáéíóúñÑüÜ '-]{2,60}", x) for x in partes):
            raise ValueError('Proyecto o ubicacion invalidos.')
        geo = self.solicitar('GET', self.urls['geo'], params={'name': partes[0], 'count': 10, 'language': 'es'})
        lugares = geo.get('results') or []
        if len(partes) == 2: lugares = [x for x in lugares if str(x.get('country', '')).casefold() == partes[1].casefold()]
        if not lugares: raise ValueError('Ciudad no encontrada.')
        l = lugares[0]
        d = self.solicitar('GET', self.urls['clima'], params={'latitude': l['latitude'], 'longitude': l['longitude'], 'current': 'temperature_2m,relative_humidity_2m,weather_code', 'timezone': 'auto'})
        a = d.get('current', {}); t = a.get('temperature_2m'); h = a.get('relative_humidity_2m'); c = a.get('weather_code')
        if any(isinstance(x, bool) for x in (t, h, c)) or not isinstance(t, (int, float)) or not isinstance(h, (int, float)) or not isinstance(c, int) or not -100 <= t <= 100 or not 0 <= h <= 100 or not 0 <= c <= 99:
            raise ValueError('Datos meteorologicos invalidos.')
        estado = 'Despejado' if c == 0 else 'Nublado' if c <= 3 else 'Niebla' if c in (45, 48) else 'Lluvia' if 51 <= c <= 67 else 'Nieve' if 71 <= c <= 77 else 'Chubascos o tormenta' if c >= 80 else 'Variable'
        r = {'fecha_consulta': datetime.now().isoformat(timespec='seconds'), 'hora_clima': str(a.get('time', '')), 'hora_local': str(a.get('time', '')), 'zona_horaria': str(d.get('timezone', '')), 'usuario': self.auth.usuario_actual, 'tipo': 'CLIMA_PROYECTO', 'proyecto': proyecto, 'ciudad': f"{l.get('name')}, {l.get('country')}", 'temperatura_c': t, 'humedad_pct': h, 'estado_climatico': estado, 'recomendacion_operativa': 'Verificar condiciones antes de actividades en terreno.'}
        self.bd.guardar_registro(r); return r
    def pago(self, monto, origen, destino):
        try: m = Decimal(str(monto).replace(',', '.'))
        except InvalidOperation as exc: raise ValueError('Monto invalido.') from exc
        origen = origen.strip().upper(); destino = destino.strip().upper()
        if not m.is_finite() or not 0 < m <= 1_000_000_000 or not re.fullmatch('[A-Z]{3}', origen) or not re.fullmatch('[A-Z]{3}', destino) or origen == destino:
            raise ValueError('Monto o monedas invalidas.')
        d = self.solicitar('GET', self.urls['moneda'] + '/' + origen)
        if d.get('result') != 'success' or destino not in d.get('rates', {}): raise ValueError('Tasa no disponible.')
        tasa = Decimal(str(d['rates'][destino]))
        if not tasa.is_finite() or tasa <= 0: raise ValueError('Tasa invalida.')
        total = (m * tasa).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        r = {'fecha_consulta': datetime.now().isoformat(timespec='seconds'), 'usuario': self.auth.usuario_actual, 'tipo': 'PAGO_INTERNACIONAL', 'moneda_origen': origen, 'moneda_destino': destino, 'monto_base': str(m), 'tasa_cambio': str(tasa), 'total_a_pagar': str(total)}
        self.bd.guardar_registro(r); return r
    def paises_y_ciudades(self):
        d = self.solicitar('GET', self.urls['paises'])
        if d.get('error') is not False: raise ValueError('Catalogo no disponible.')
        paises = sorted(x['country'] for x in d.get('data', []) if isinstance(x, dict) and isinstance(x.get('country'), str))
        print('\nPaises:'); print('\n'.join(paises))
        pais = input('Pais para consultar ciudades: ').strip()
        if pais:
            ciudades = self.solicitar('POST', self.urls['ciudades'], json={'country': pais})
            if ciudades.get('error') is not False: raise ValueError('Pais no encontrado.')
            print('\nCiudades:'); print('\n'.join(str(x) for x in ciudades.get('data', [])))

def menu():
    cfg = configuracion()
    print("Usuario desde entorno:", "ORACLE_USER" in os.environ)
    print("Contraseña desde entorno:", "ORACLE_PASSWORD" in os.environ)
    print("Servicio desde entorno:", "ORACLE_DSN" in os.environ)
    print("Usuario Oracle:", bool(cfg.get("ORACLE_USER")))
    print("Contraseña Oracle:", bool(cfg.get("ORACLE_PASSWORD")))
    print("Servicio Oracle:", bool(cfg.get("ORACLE_DSN")))
    try:
        bd = GestorBaseDatos()
        print('Oracle conectado. Esquema:', bd.comprobar())
        bd.inicializar_esquema()
    except (ValueError, oracledb.DatabaseError) as exc:
        print('No fue posible conectar o preparar Oracle:', exc)
        print('Revisa tu .env y que Oracle Free este prendido: docker start oracle-free')
        return
    auth = GestorAutenticacion(bd); serv = ServicioEcoTech(bd, auth)
    while not auth.usuario_actual:
        print('\n1. Iniciar sesión  2. Crear cuenta  0. Salir')
        op = input('Opción: ').strip()
        if op == '0': return
        try:
            if op == '2':
                auth.registrar_usuario(input('Usuario: '), getpass.getpass('Contraseña: '), getpass.getpass('Confirmar: '))
                print('Cuenta creada en Oracle.')
            elif op == '1' and not auth.iniciar_sesion(): return
        except (ValueError, oracledb.DatabaseError) as exc: print('Error:', exc)
    while True:
        print('\n=== ECOTECH SOLUTIONS | ORACLE FREE ===')
        print('1. Clima\n2. Pagos\n3. Registros Oracle\n4. Historial Oracle\n5. Cambiar contraseña')
        print('6. Países y ciudades\n7. Registrar proyecto y clima\n8. Cerrar sesión\n9. Consultar acciones\n10. Información de la cuenta')
        op = input('Opción: ').strip()
        try:
            if op == '8': break
            if op in ('1', '7'): print(serv.clima(input('Proyecto: '), input('Ciudad, país: ')))
            elif op == '2': print(serv.pago(input('Monto: '), input('Moneda origen: '), input('Moneda destino: ')))
            elif op in ('3', '4'):
                for r in bd.consultar_registros(auth.usuario_actual, 50 if op == '4' else 10): print(tuple(r))
            elif op == '5': auth.cambiar_contrasena()
            elif op == '6': serv.paises_y_ciudades()
            elif op == '9':
                with bd.conectar() as cn:
                    with cn.cursor() as cur:
                        cur.execute('SELECT FECHA_ACCION,ACCION FROM ACCIONES_USUARIO WHERE USUARIO=:u ORDER BY ID_ACCION DESC FETCH FIRST 20 ROWS ONLY', u=auth.usuario_actual)
                        for r in cur.fetchall(): print(r)
            elif op == '10': print('Usuario:', auth.usuario_actual, '| Base de datos: Oracle')
            else: print('Opción inválida. Selecciona 1 a 10.')
            if op in ('1', '2', '3', '4', '5', '6', '7', '9', '10'): bd.registrar_accion(auth.usuario_actual, 'OPCION_' + op)
        except (ValueError, oracledb.DatabaseError) as exc: print('Error:', exc)

if __name__ == '__main__':
    try: menu()
    except (EOFError, KeyboardInterrupt): print('\nSaliendo.')