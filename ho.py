"""EcoTech Solutions - Oracle Free. Solo Empleados, Departamentos, Proyectos, Registros de tiempo, Informes, Seguridad."""
import getpass, hashlib, os, re, secrets, csv
from datetime import datetime
from pathlib import Path
import oracledb

BASE = Path(__file__).resolve().parent
ITERACIONES = 600_000
MAX_INTENTOS = 3

ENTIDADES = {
    '1': ('EMPLEADOS', 'Empleados - gestion de personal'),
    '2': ('DEPARTAMENTOS', 'Departamentos - administracion'),
    '3': ('PROYECTOS', 'Proyectos - gestion de proyectos'),
    '4': ('REGISTROS_TIEMPO', 'Registros de tiempo - horas trabajadas'),
}

def configuracion():
    datos = {}
    archivo = BASE / '.env'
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
    return datos

class GestorBaseDatos:
    def __init__(self):
        cfg = configuracion()
        faltan = [k for k in ('ORACLE_USER','ORACLE_PASSWORD','ORACLE_DSN') if not cfg.get(k)]
        if faltan:
            raise ValueError('Faltan credenciales Oracle en .env: ' + ', '.join(faltan))
        self._user, self._password, self._dsn = (cfg[k] for k in ('ORACLE_USER','ORACLE_PASSWORD','ORACLE_DSN'))

    def conectar(self):
        return oracledb.connect(user=self._user, password=self._password, dsn=self._dsn, tcp_connect_timeout=15)

    def comprobar(self):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('SELECT USER FROM DUAL')
                return cur.fetchone()[0]

    def inicializar_esquema(self):
        ddl = [
            """CREATE TABLE USUARIOS (ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL, PASSWORD_HASH VARCHAR2(128) NOT NULL,
               PASSWORD_SALT VARCHAR2(32) NOT NULL, HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL)""",
            """CREATE TABLE EMPLEADOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE DEPARTAMENTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE PROYECTOS (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE REGISTROS_TIEMPO (ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               USUARIO VARCHAR2(20) NOT NULL, NOMBRE VARCHAR2(100) NOT NULL, DESCRIPCION VARCHAR2(500))""",
            """CREATE TABLE ACCIONES_USUARIO (ID_ACCION NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
               FECHA_ACCION TIMESTAMP DEFAULT SYSTIMESTAMP, USUARIO VARCHAR2(20) NOT NULL, ACCION VARCHAR2(40) NOT NULL)""",
        ]
        with self.conectar() as cn:
            with cn.cursor() as cur:
                for sql in ddl:
                    try: cur.execute(sql)
                    except oracledb.DatabaseError as exc:
                        if getattr(exc.args[0], 'code', None) != 955: raise
            cn.commit()

    def registrar_accion(self, usuario, accion):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('INSERT INTO ACCIONES_USUARIO (USUARIO,ACCION) VALUES (:u,:a)', u=usuario, a=accion[:40])
            cn.commit()

    def crud_listar(self, tabla, usuario):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute(f'SELECT ID,NOMBRE,DESCRIPCION FROM {tabla} WHERE USUARIO=:u ORDER BY ID DESC', u=usuario)
                return cur.fetchall()

    def crud_crear(self, tabla, usuario, nombre, descripcion):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute(f'INSERT INTO {tabla} (USUARIO,NOMBRE,DESCRIPCION) VALUES (:u,:n,:d)', u=usuario, n=nombre, d=descripcion)
            cn.commit()

    def crud_actualizar(self, tabla, usuario, id_, nombre, descripcion):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute(f'UPDATE {tabla} SET NOMBRE=:n,DESCRIPCION=:d WHERE ID=:id AND USUARIO=:u', n=nombre, d=descripcion, id=id_, u=usuario)
                if cur.rowcount == 0: raise ValueError('Registro no encontrado.')
            cn.commit()

    def crud_eliminar(self, tabla, usuario, id_):
        with self.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute(f'DELETE FROM {tabla} WHERE ID=:id AND USUARIO=:u', id=id_, u=usuario)
                if cur.rowcount == 0: raise ValueError('Registro no encontrado.')
            cn.commit()

class GestorAutenticacion:
    def __init__(self, bd):
        self.bd = bd; self.usuario_actual = None

    @staticmethod
    def fuerte(clave):
        return len(clave) >= 12 and all(re.search(p, clave) for p in ('[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]'))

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
                    cur.execute('INSERT INTO USUARIOS (NOMBRE_USUARIO,PASSWORD_SALT,PASSWORD_HASH,HASH_ITERATIONS) VALUES (:u,:s,:h,:i)', u=u, s=sal, h=self.derivar(p, sal), i=ITERACIONES)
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
            self.derivar(p, '00'*16); return False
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
        anterior = getpass.getpass('Contrasena actual: ')
        nueva = getpass.getpass('Nueva contrasena: ')
        conf = getpass.getpass('Confirmar: ')
        if not self.autenticar(self.usuario_actual, anterior): raise ValueError('Contrasena actual incorrecta.')
        if nueva == anterior or nueva != conf or not self.fuerte(nueva): raise ValueError('Nueva contrasena invalida.')
        u = self.usuario_actual; sal = secrets.token_hex(16)
        with self.bd.conectar() as cn:
            with cn.cursor() as cur:
                cur.execute('UPDATE USUARIOS SET PASSWORD_SALT=:s,PASSWORD_HASH=:h,HASH_ITERATIONS=:i WHERE NOMBRE_USUARIO=:u', s=sal, h=self.derivar(nueva, sal), i=ITERACIONES, u=u)
            cn.commit()
        print('Contrasena actualizada.')

def gestionar_entidad(bd, auth, tabla, titulo):
    while True:
        print(f'\n--- {titulo} ---')
        print('1. Consultar  2. Crear  3. Actualizar  4. Eliminar  0. Volver')
        op = input('Opcion: ').strip()
        try:
            if op == '0': return
            if op == '1':
                filas = bd.crud_listar(tabla, auth.usuario_actual)
                if not filas: print('Sin registros.')
                for f in filas: print(f'#{f[0]} | {f[1]} | {f[2]}')
            elif op == '2':
                nombre = input('Nombre (2-100): ').strip()
                desc = input('Descripcion / detalle (ej: 8 horas - Proyecto X): ').strip()
                if not 2 <= len(nombre) <= 100: raise ValueError('Nombre: 2 a 100 caracteres.')
                bd.crud_crear(tabla, auth.usuario_actual, nombre, desc)
                print('Creado correctamente.')
            elif op == '3':
                id_ = int(input('ID a actualizar: '))
                nombre = input('Nuevo nombre: ').strip()
                desc = input('Nueva descripcion: ').strip()
                bd.crud_actualizar(tabla, auth.usuario_actual, id_, nombre, desc)
                print('Actualizado correctamente.')
            elif op == '4':
                id_ = int(input('ID a eliminar: '))
                bd.crud_eliminar(tabla, auth.usuario_actual, id_)
                print('Eliminado correctamente.')
            else: print('Opcion invalida.')
            if op in ('1','2','3','4'): bd.registrar_accion(auth.usuario_actual, f'{tabla}_{op}')
        except (ValueError, oracledb.DatabaseError) as exc: print('Error:', exc)

def informes(bd, auth):
    print('\n--- Informes: PDF y Excel (CSV) ---')
    print('1. Consultar resumen en pantalla  2. Exportar a Excel (CSV)  0. Volver')
    op = input('Opcion: ').strip()
    if op == '1':
        for _, (tabla, titulo) in ENTIDADES.items():
            filas = bd.crud_listar(tabla, auth.usuario_actual)
            print(f'\n{titulo}: {len(filas)} registros')
            for f in filas: print(f'  #{f[0]} | {f[1]} | {f[2]}')
    elif op == '2':
        ruta = BASE / f'informe_{auth.usuario_actual}.csv'
        with open(ruta, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh); w.writerow(['Entidad','ID','Nombre','Descripcion'])
            for _, (tabla, titulo) in ENTIDADES.items():
                for f in bd.crud_listar(tabla, auth.usuario_actual):
                    w.writerow([titulo, f[0], f[1], f[2]])
        print(f'Exportado a: {ruta} - Abrelo en Excel. Para PDF, imprime ese CSV como PDF desde Excel.')
    elif op != '0': print('Opcion invalida.')

def menu():
    try:
        bd = GestorBaseDatos()
        print('Oracle conectado. Esquema:', bd.comprobar())
        bd.inicializar_esquema()
    except (ValueError, oracledb.DatabaseError) as exc:
        print('No fue posible conectar o preparar Oracle:', exc); return
    auth = GestorAutenticacion(bd)
    while not auth.usuario_actual:
        print('\n1. Iniciar sesion  2. Crear cuenta  0. Salir')
        op = input('Opcion: ').strip()
        if op == '0': return
        try:
            if op == '2':
                auth.registrar_usuario(input('Usuario: '), getpass.getpass('Contrasena: '), getpass.getpass('Confirmar: '))
                print('Cuenta creada en Oracle.')
            elif op == '1' and not auth.iniciar_sesion(): return
        except (ValueError, oracledb.DatabaseError) as exc: print('Error:', exc)
    while True:
        print('\n=== ECOTECH SOLUTIONS | ORACLE FREE ===')
        print('1. Empleados  2. Departamentos  3. Proyectos  4. Registros de tiempo  5. Informes  6. Seguridad (cambiar contrasena)  7. Cerrar sesion')
        op = input('Opcion: ').strip()
        try:
            if op == '7': break
            elif op in ENTIDADES:
                tabla, titulo = ENTIDADES[op]
                gestionar_entidad(bd, auth, tabla, titulo)
            elif op == '5': informes(bd, auth)
            elif op == '6': auth.cambiar_contrasena()
            else: print('Opcion invalida. Selecciona 1 a 7.')
        except (ValueError, oracledb.DatabaseError) as exc: print('Error:', exc)

if __name__ == '__main__':
    try: menu()
    except (EOFError, KeyboardInterrupt): print('\nSaliendo.')