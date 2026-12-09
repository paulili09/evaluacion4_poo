import argparse
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import oracledb
import requests

PBKDF2_ITERATIONS = 600_000
MAX_INTENTOS = 3


class ErrorConfiguracion(RuntimeError):
    """Error de configuración que puede mostrarse sin revelar valores secretos."""


class ErrorBaseDatos(RuntimeError):
    """Error controlado al preparar o consultar Oracle."""


class ErrorAutenticacion(PermissionError):
    """Error de acceso por falta de una sesión autenticada."""


def registrar_error(contexto: str, exc: Exception) -> None:
    causa = exc
    while causa.__cause__ is not None:
        causa = causa.__cause__

    detalle = type(causa).__name__
    if isinstance(causa, oracledb.DatabaseError) and causa.args:
        codigo = getattr(causa.args[0], "code", None)
        if isinstance(codigo, int):
            detalle += f" (código Oracle {codigo})"

    try:
        with open("ecotech_errores.log", "a", encoding="utf-8") as archivo:
            archivo.write(
                f"{datetime.now().isoformat(timespec='seconds')} | {contexto} | {detalle}\n"
            )
    except OSError:
        print("Aviso: no fue posible registrar el error en ecotech_errores.log.")


def cargar_entorno(ruta_env: str = ".env") -> dict[str, str]:
    """Carga variables de configuración desde .env sin hardcodear secretos en el código."""
    variables: dict[str, str] = {}
    if os.path.exists(ruta_env):
        try:
            with open(ruta_env, "r", encoding="utf-8") as archivo:
                for linea in archivo:
                    limpia = linea.strip()
                    if not limpia or limpia.startswith("#") or "=" not in limpia:
                        continue
                    clave, valor = limpia.split("=", 1)
                    clave = clave.strip()
                    valor = valor.strip().strip('"').strip("'")
                    if clave:
                        variables[clave] = valor
        except OSError as exc:
            raise RuntimeError(f"No se pudo leer el archivo de configuración '{ruta_env}'.") from exc
    variables.update(os.environ)
    return variables


class ConfiguracionSegura:
    """Segrega endpoints y parámetros externos cargados desde .env."""

    def __init__(self, ruta_env: str = ".env"):
        env = cargar_entorno(ruta_env)
        self._endpoints = {
            "geo": env.get("WEATHER_GEO_URL", "https://geocoding-api.open-meteo.com/v1/search"),
            "clima": env.get("WEATHER_API_URL", "https://api.open-meteo.com/v1/forecast"),
            "moneda": env.get("CURRENCY_API_URL", "https://open.er-api.com/v6/latest"),
            "paises": env.get("LOCATION_COUNTRIES_URL", "https://countriesnow.space/api/v0.1/countries"),
            "ciudades": env.get("LOCATION_CITIES_URL", "https://countriesnow.space/api/v0.1/countries/cities"),
        }
        for nombre, endpoint in self._endpoints.items():
            if not endpoint.startswith("https://"):
                raise ErrorConfiguracion(
                    f"El endpoint '{nombre}' debe utilizar HTTPS."
                )
        self._api_key = env.get("EXTERNAL_API_KEY", "")
        self._oracle = {
            "user": env.get("ORACLE_USER", ""),
            "password": env.get("ORACLE_PASSWORD", ""),
            "dsn": env.get("ORACLE_DSN", ""),
        }

    def endpoint(self, clave: str) -> str:
        return self._endpoints.get(clave, "")

    def api_key(self) -> str:
        return self._api_key

    def oracle(self) -> dict[str, str]:
        return self._oracle


class GestorBaseDatos:
    """Conexión y esquema Oracle para usuarios y registros."""

    def __init__(self, config: ConfiguracionSegura):
        self._config = config.oracle()
        if not all((self._config["user"], self._config["password"], self._config["dsn"])):
            raise RuntimeError("Faltan las variables ORACLE_USER, ORACLE_PASSWORD y ORACLE_DSN.")
            raise ErrorConfiguracion(
                "Faltan las variables ORACLE_USER, ORACLE_PASSWORD y ORACLE_DSN."
            )

    def conectar(self):
        return oracledb.connect(
            user=self._config["user"],
            password=self._config["password"],
            dsn=self._config["dsn"],
        )

    def inicializar_esquema(self) -> None:
        tablas = (
            """
            CREATE TABLE USUARIOS (
                ID_USUARIO NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                NOMBRE_USUARIO VARCHAR2(20) UNIQUE NOT NULL,
                PASSWORD_HASH VARCHAR2(64) NOT NULL,
                PASSWORD_SALT VARCHAR2(32) NOT NULL,
                HASH_ITERATIONS NUMBER DEFAULT 600000 NOT NULL,
                PASSWORD_CHANGE_REQUIRED NUMBER DEFAULT 0 NOT NULL,
                FECHA_REGISTRO DATE DEFAULT SYSDATE
            )
            """,
            """
            CREATE TABLE REGISTROS (
                ID NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                FECHA_CONSULTA VARCHAR2(30) NOT NULL,
                HORA_CLIMA VARCHAR2(30),
                HORA_LOCAL VARCHAR2(30),
                ZONA_HORARIA VARCHAR2(100),
                USUARIO VARCHAR2(20) NOT NULL,
                TIPO VARCHAR2(30) NOT NULL,
                PROYECTO VARCHAR2(100),
                CIUDAD VARCHAR2(100),
                TEMPERATURA_C NUMBER,
                HUMEDAD_PCT NUMBER,
                ESTADO_CLIMATICO VARCHAR2(100),
                RECOMENDACION_OPERATIVA VARCHAR2(200),
                MONEDA_ORIGEN VARCHAR2(3),
                MONEDA_DESTINO VARCHAR2(3),
                MONTO_BASE VARCHAR2(30),
                TASA_CAMBIO VARCHAR2(30),
                TOTAL_A_PAGAR VARCHAR2(30)
            )
            """,
            """
            CREATE TABLE ACCIONES_USUARIO (
                ID_ACCION NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                FECHA_ACCION TIMESTAMP DEFAULT SYSTIMESTAMP NOT NULL,
                USUARIO VARCHAR2(20) NOT NULL,
                ACCION VARCHAR2(40) NOT NULL,
                CONSTRAINT FK_ACCIONES_USUARIO
                    FOREIGN KEY (USUARIO) REFERENCES USUARIOS (NOMBRE_USUARIO)
            )
            """,
        )
        migraciones = (
            "ALTER TABLE USUARIOS ADD (HASH_ITERATIONS NUMBER DEFAULT 100000 NOT NULL)",
            "ALTER TABLE USUARIOS ADD (PASSWORD_CHANGE_REQUIRED NUMBER DEFAULT 1 NOT NULL)",
            "ALTER TABLE REGISTROS ADD (PROYECTO VARCHAR2(100))",
            "ALTER TABLE REGISTROS ADD (HORA_CLIMA VARCHAR2(30))",
            "ALTER TABLE REGISTROS ADD (HORA_LOCAL VARCHAR2(30))",
            "ALTER TABLE REGISTROS ADD (ZONA_HORARIA VARCHAR2(100))",
        )
        with self.conectar() as conexion:
            with conexion.cursor() as cursor:
                for sql in tablas:
                    try:
                        cursor.execute(sql)
                    except oracledb.DatabaseError as exc:
                        error = exc.args[0]
                        if getattr(error, "code", None) != 955:
                            raise
                for sql in migraciones:
                    try:
                        cursor.execute(sql)
                    except oracledb.DatabaseError as exc:
                        error = exc.args[0]
                        if getattr(error, "code", None) != 1430:
                            raise
            conexion.commit()

    def registrar_accion(self, usuario: str, accion: str) -> None:
        try:
            with self.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO ACCIONES_USUARIO (USUARIO, ACCION)
                        VALUES (:usuario, :accion)
                        """,
                        usuario=usuario,
                        accion=accion,
                    )
                conexion.commit()
        except oracledb.DatabaseError as exc:
            registrar_error("Registrar acción de usuario en Oracle", exc)
            raise ErrorBaseDatos(
                "No fue posible guardar la acción del usuario en Oracle."
            ) from exc

    def consultar_registros(self, usuario: str, limite: int = 10) -> list[tuple]:
        if not 1 <= limite <= 50:
            raise ValueError("El límite de registros debe estar entre 1 y 50.")
        try:
            with self.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT ID, FECHA_CONSULTA, HORA_CLIMA, HORA_LOCAL, ZONA_HORARIA,
                               TIPO, PROYECTO, CIUDAD,
                               TEMPERATURA_C, HUMEDAD_PCT, ESTADO_CLIMATICO, MONEDA_ORIGEN,
                               MONEDA_DESTINO, MONTO_BASE, TASA_CAMBIO, TOTAL_A_PAGAR
                        FROM REGISTROS
                        WHERE USUARIO = :usuario
                        ORDER BY ID DESC
                        """,
                        usuario=usuario,
                    )
                    return cursor.fetchmany(size=limite)
        except oracledb.DatabaseError as exc:
            registrar_error("Consultar registros en Oracle", exc)
            raise ErrorBaseDatos(
                "No fue posible consultar los registros en Oracle."
            ) from exc


class GestorAutenticacion:
    """Autenticación con PBKDF2-HMAC-SHA256, guardada en Oracle y con control de sesión."""

    def __init__(self, base_datos: GestorBaseDatos):
        self.base_datos = base_datos
        self._autenticado = False
        self._usuario: str | None = None
        self._cambio_contrasena_requerido = False
        self._inicializar_usuarios()

    @property
    def esta_autenticado(self) -> bool:
        return self._autenticado and self._usuario is not None

    @property
    def usuario_actual(self) -> str | None:
        return self._usuario if self._autenticado else None

    def _derivar_clave(
        self,
        password: str,
        salt_hex: str | None = None,
        iteraciones: int = PBKDF2_ITERATIONS,
    ) -> tuple[str, str]:
        if salt_hex is None:
            salt = secrets.token_bytes(16)
            salt_hex = salt.hex()
        else:
            salt = bytes.fromhex(salt_hex)
        derivado = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iteraciones)
        return salt_hex, derivado.hex()

    @staticmethod
    def _password_cumple_requisitos(password: str) -> bool:
        return (
            len(password) >= 12
            and re.search(r"[A-Z]", password) is not None
            and re.search(r"[a-z]", password) is not None
            and re.search(r"\d", password) is not None
            and re.search(r"[^a-zA-Z0-9]", password) is not None
        )

    def _inicializar_usuarios(self) -> None:
        try:
            with self.base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        "SELECT ID_USUARIO FROM USUARIOS "
                        "WHERE NOMBRE_USUARIO = :usuario",
                        usuario="admin",
                    )
                    administrador = cursor.fetchone()
                    if not administrador:
                        password_inicial = cargar_entorno().get(
                            "ECOTECH_ADMIN_PASSWORD", ""
                        )
                        if not password_inicial:
                            return
                        salt_hex, hash_hex = self._derivar_clave(password_inicial)
                        cursor.execute(
                            """
                            INSERT INTO USUARIOS
                                (NOMBRE_USUARIO, PASSWORD_SALT, PASSWORD_HASH,
                                 HASH_ITERATIONS, PASSWORD_CHANGE_REQUIRED)
                            VALUES (:usuario, :salt, :hash, :iteraciones, 1)
                            """,
                            usuario="admin",
                            salt=salt_hex,
                            hash=hash_hex,
                            iteraciones=PBKDF2_ITERATIONS,
                        )
                conexion.commit()
                    cursor.execute("SELECT COUNT(*) FROM USUARIOS")
                    cantidad = int(cursor.fetchone()[0])
        except oracledb.DatabaseError as exc:
            raise ErrorBaseDatos(
                "No fue posible preparar los usuarios en Oracle."
            ) from exc

        if cantidad == 0:
            print("No hay cuentas registradas. Use la opción 10 para crear una.")

    def registrar_usuario(
        self,
        usuario: str,
        password: str,
        confirmacion: str,
    ) -> None:
        usuario = usuario.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", usuario):
            raise ValueError("El usuario debe tener entre 3 y 20 letras, números o guiones bajos.")
        if password != confirmacion:
            raise ValueError("Las contraseñas no coinciden.")
        if not self._password_cumple_requisitos(password):
            raise ValueError(
                "La contraseña requiere 12 caracteres, mayúscula, minúscula, "
                "número y símbolo."
            )
        salt_hex, hash_hex = self._derivar_clave(password)
        try:
            with self.base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO USUARIOS
                            (NOMBRE_USUARIO, PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS)
                        VALUES (:usuario, :salt, :hash, :iteraciones)
                        """,
                        usuario=usuario,
                        salt=salt_hex,
                        hash=hash_hex,
                        iteraciones=PBKDF2_ITERATIONS,
                    )
                conexion.commit()
        except oracledb.IntegrityError as exc:
            raise ValueError("Ese nombre de usuario ya está registrado.") from exc
        except oracledb.DatabaseError as exc:
            raise ErrorBaseDatos("No fue posible crear la cuenta en Oracle.") from exc

    def iniciar_sesion(self, max_intentos: int = MAX_INTENTOS) -> bool:
        print("\n=== ACCESO SEGURO - ECOTECH SOLUTIONS ===")
        self._autenticado = False
        self._usuario = None
        intentos = 0

        while intentos < max_intentos:
            usuario = input("Usuario: ").strip()
            password = getpass.getpass("Contraseña: ")
            try:
                if self.autenticar(usuario, password):
                    if self._cambio_contrasena_requerido:
                        print("Por seguridad, debes cambiar tu contraseña antes de continuar.")
                        if not self.cambiar_contrasena(password):
                            self._autenticado = False
                            self._usuario = None
                            return False
                    print(f"Sesión iniciada correctamente. Bienvenido/a, {usuario}.")
                    return True
            except ErrorBaseDatos:
                print("Error interno al verificar credenciales.")
                return False

            print(f"Intento {intentos + 1}/{max_intentos}: Credenciales incorrectas.")
            intentos += 1

        self._autenticado = False
        self._usuario = None
        print("Acceso bloqueado por superar el límite de intentos.")
        return False

    @property
    def cambio_contrasena_requerido(self) -> bool:
        return self._cambio_contrasena_requerido

    def autenticar(self, usuario: str, password: str) -> bool:
        self._autenticado = False
        self._usuario = None
        self._cambio_contrasena_requerido = False
        usuario = usuario.strip()
        if (
            not usuario
            or not password
            or not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", usuario)
        ):
            return False

        try:
            with self.base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS,
                               PASSWORD_CHANGE_REQUIRED
                        FROM USUARIOS
                        WHERE NOMBRE_USUARIO = :usuario
                        """,
                        usuario=usuario,
                    )
                    registro = cursor.fetchone()
        except oracledb.DatabaseError as exc:
            registrar_error("Autenticar usuario en Oracle", exc)
            raise ErrorBaseDatos(
                "No fue posible verificar las credenciales en Oracle."
            ) from exc

        if not registro:
            return False
        try:
            iteraciones = int(registro[2])
            _, hash_ingresado = self._derivar_clave(
                password,
                registro[0],
                iteraciones,
            )
        except (TypeError, ValueError) as exc:
            registrar_error("Validar credenciales almacenadas", exc)
            raise ErrorBaseDatos(
                "Las credenciales almacenadas no tienen un formato válido."
            ) from exc
            if not usuario or not password:
                print(f"Intento {intentos + 1}/{max_intentos}: El usuario y la contraseña no pueden estar vacíos.")
                intentos += 1
                continue

        if not secrets.compare_digest(registro[1], hash_ingresado):
            return False
            if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", usuario):
                print(f"Intento {intentos + 1}/{max_intentos}: Formato de usuario inválido.")
               intentos += 1
    continue
        if iteraciones < PBKDF2_ITERATIONS:
            salt_hex, hash_actualizado = self._derivar_clave(password)
            try:
                with self.base_datos.conectar() as conexion:
                    with conexion.cursor() as cursor:
                        cursor.execute(
                            """
                            UPDATE USUARIOS
                            SET PASSWORD_SALT = :salt,
                                PASSWORD_HASH = :hash,
                                HASH_ITERATIONS = :iteraciones
                            SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS,
                                   PASSWORD_CHANGE_REQUIRED
                            FROM USUARIOS
                            WHERE NOMBRE_USUARIO = :usuario
                            """,
                            salt=salt_hex,
                            hash=hash_actualizado,
                            iteraciones=PBKDF2_ITERATIONS,
                            usuario=usuario,
                        )
                    conexion.commit()
            except oracledb.DatabaseError as exc:
                registrar_error("Actualizar protección de contraseña", exc)
                raise ErrorBaseDatos(
                    "No fue posible actualizar la protección de la contraseña."
                ) from exc

        self._autenticado = True
        self._usuario = usuario
        self._cambio_contrasena_requerido = bool(int(registro[3]))
        return True
    def autenticar(self, usuario, password):
        """
        Autentica a un usuario con su nombre de usuario y contraseña.
        """
        if not usuario or not password:
            print("El usuario y la contraseña no pueden estar vacíos.")
            return False

        try:
            with self.base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS,
                               PASSWORD_CHANGE_REQUIRED
                        FROM USUARIOS
                        WHERE NOMBRE_USUARIO = :usuario
                        """,
                        usuario=usuario,
                    )
                    registro = cursor.fetchone()
                    except oracledb.DatabaseError:
                print("Error interno al verificar credenciales.")
                return False

            if registro:
                try:
                    iteraciones = int(registro[2])
                    _, hash_ingresado = self._derivar_clave(password, registro[0], iteraciones)
                    if secrets.compare_digest(registro[1], hash_ingresado):
                        if iteraciones < PBKDF2_ITERATIONS:
                            salt_hex, hash_actualizado = self._derivar_clave(password)
                            try:
                                with self.base_datos.conectar() as conexion:
                                    with conexion.cursor() as cursor:
                                        cursor.execute(
                                            """
                                            UPDATE USUARIOS
                                            SET PASSWORD_SALT = :salt,
                                                PASSWORD_HASH = :hash,
                                                HASH_ITERATIONS = :iteraciones
                                            WHERE NOMBRE_USUARIO = :usuario
                                            """,
                                            salt=salt_hex,
                                            hash=hash_actualizado,
                                            iteraciones=PBKDF2_ITERATIONS,
                                            usuario=usuario,
                                        )
                                    conexion.commit()
                            except oracledb.DatabaseError:
                                print("Aviso: no se pudo actualizar el nivel de protección de la contraseña.")
                        self._autenticado = True
                        self._usuario = usuario
                        if int(registro[3]):
                            print("Por seguridad, debes cambiar tu contraseña antes de continuar.")
                            if not self.cambiar_contrasena(password):
                                self._autenticado = False
                                self._usuario = None
                                return False
                        print(f"Sesión iniciada correctamente. Bienvenido/a, {usuario}.")
                        return True
                except ValueError:
                    print("Error en la estructura de credenciales almacenadas.")
                    return False

            print(f"Intento {intentos + 1}/{max_intentos}: Credenciales incorrectas.")
            intentos += 1

        self._autenticado = False
        self._usuario = None
        print("Acceso bloqueado por superar el límite de intentos.")
        return False

    def cambiar_contrasena(self, contrasena_actual: str | None = None) -> bool:
        if not self.esta_autenticado or self._usuario is None:
            print("Debe iniciar sesión para cambiar la contraseña.")
            return False

        actual = contrasena_actual or getpass.getpass("Contraseña actual: ")
        nueva = getpass.getpass("Nueva contraseña (mínimo 12 caracteres, mayúscula, minúscula, número y símbolo): ")
        confirmacion = getpass.getpass("Repita la nueva contraseña: ")
        try:
            self.cambiar_contrasena_con_valores(actual, nueva, confirmacion)
        except (ErrorAutenticacion, ErrorBaseDatos, ValueError) as exc:
            print(exc)
            return False
        print("Contraseña actualizada correctamente.")
        return True

    def cambiar_contrasena_con_valores(
        self,
        actual: str,
        nueva: str,
        confirmacion: str,
    ) -> None:
        if not self.esta_autenticado or self._usuario is None:
            raise ErrorAutenticacion(
                "Debe iniciar sesión para cambiar la contraseña."
            )
        if (
            not actual
            or nueva == actual
            nueva == actual
            or nueva != confirmacion
            or not self._password_cumple_requisitos(nueva)
        ):
            raise ValueError(
                "La nueva contraseña debe coincidir y cumplir los requisitos "
                "de seguridad; no puede ser igual a la anterior."
            )
            print("La nueva contraseña no coincide o no cumple los requisitos de seguridad.")
            return False

        try:
            with self.base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS
                        FROM USUARIOS
                        WHERE NOMBRE_USUARIO = :usuario
                        """,
                        usuario=self._usuario,
                    )
                    registro = cursor.fetchone()
                    if not registro:
                        raise ErrorBaseDatos(
                            "No se encontró el usuario autenticado en Oracle."
                        )
                        print("No se encontró el usuario autenticado en Oracle.")
                        return False
                    _, hash_actual = self._derivar_clave(
                        actual,
                        registro[0],
                        int(registro[2]),
                    )
                    if not secrets.compare_digest(registro[1], hash_actual):
                        raise ValueError("La contraseña actual es incorrecta.")
                        print("La contraseña actual es incorrecta.")
                        return False
                    salt_nuevo, hash_nuevo = self._derivar_clave(nueva)
                    cursor.execute(
                        """
                        UPDATE USUARIOS
                        SET PASSWORD_SALT = :salt,
                            PASSWORD_HASH = :hash,
                            HASH_ITERATIONS = :iteraciones,
                            PASSWORD_CHANGE_REQUIRED = 0
                        WHERE NOMBRE_USUARIO = :usuario
                        """,
                        salt=salt_nuevo,
                        hash=hash_nuevo,
                        iteraciones=PBKDF2_ITERATIONS,
                        usuario=self._usuario,
                    )
                conexion.commit()
            self._cambio_contrasena_requerido = False
        except (oracledb.DatabaseError, ValueError) as exc:
            if isinstance(exc, ValueError):
                raise
            registrar_error("Cambiar contraseña en Oracle", exc)
            raise ErrorBaseDatos(
                "No fue posible actualizar la contraseña en Oracle."
            ) from exc
            print("Contraseña actualizada correctamente.")
            return True
        except (oracledb.DatabaseError, ValueError):
            print("No fue posible verificar o actualizar la contraseña en Oracle.")
            return False


class ValidadorEntradas:
    """Valida y sanea entradas de usuario para prevenir inyecciones y datos corruptos."""

    @staticmethod
    def normalizar_texto(texto: str) -> str:
        limpio = texto.strip().upper()
        return "".join(
            c for c in unicodedata.normalize("NFD", limpio)
            if unicodedata.category(c) != "Mn"
        )

    @staticmethod
    def validar_ciudad(ciudad: str) -> str:
        limpia = " ".join(ciudad.strip().split())
        if len(limpia) < 2 or len(limpia) > 60:
            raise ValueError("La ciudad debe tener entre 2 y 60 caracteres.")
        if not re.fullmatch(r"[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ\s\-']+", limpia):
            raise ValueError("La ciudad solo puede contener letras, espacios, guiones o apóstrofes.")
        return limpia

    @staticmethod
    def validar_proyecto(proyecto: str) -> str:
        limpio = " ".join(proyecto.strip().split())
        if len(limpio) < 2 or len(limpio) > 100:
            raise ValueError("El nombre del proyecto debe tener entre 2 y 100 caracteres.")
        return limpio

    @staticmethod
    def validar_moneda(moneda: str) -> str:
        limpia = moneda.strip().upper()
        if not re.fullmatch(r"[A-Z]{3}", limpia):
            raise ValueError("La moneda debe ser un código ISO de 3 letras (ej. CLP, USD, EUR, BRL, MXN).")
        return limpia

    @staticmethod
    def validar_monto(monto: float | str) -> Decimal:
        texto = str(monto).strip().replace(",", ".")
        try:
            valor = Decimal(texto)
        except InvalidOperation as exc:
            raise ValueError("El monto debe ser un valor numérico válido.") from exc

        if not valor.is_finite() or valor <= Decimal("0") or valor > Decimal("1000000000"):
            raise ValueError("El monto debe ser mayor a 0 y menor o igual a 1.000.000.000.")
        return valor.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


class ErrorConexionAPI(Exception):
    """Error controlado de red o comunicación con APIs externas."""


class ErrorRespuestaHTTP(Exception):
    """Error controlado cuando la API responde con un código HTTP no exitoso."""


class ErrorDatosAPI(Exception):
    """Error controlado cuando la estructura o tipos del JSON recibido no son válidos."""


class ClienteHTTPSeguro:
    """Encapsula peticiones con requests.Session, timeout, reintentos y validación HTTP."""

    def __init__(self, auth: GestorAutenticacion, api_key: str = "", timeout: int = 10, max_reintentos: int = 2):
        if timeout <= 0 or max_reintentos < 0:
            raise ValueError("El timeout debe ser positivo y los reintentos no pueden ser negativos.")
        self._auth = auth
        self._timeout = timeout
        self._max_reintentos = max_reintentos
        self._sesion = requests.Session()
        headers = {
            "User-Agent": "EcoTechSolutions-ClienteSeguro/3.2",
            "Accept": "application/json",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._sesion.headers.update(headers)

    def _exigir_sesion(self) -> None:
        if not self._auth.esta_autenticado:
            raise PermissionError("Acceso denegado: se requiere una sesión autenticada.")
            raise ErrorAutenticacion(
                "Acceso denegado: se requiere una sesión autenticada."
            )

    def get_json(
        self,
        url: str,
        params: dict | None = None,
        include_api_key: bool = True,
    ) -> dict:
        return self._solicitar_json(
            "GET",
            url,
            params=params,
            include_api_key=include_api_key,
        )

    def post_json(
        self,
        url: str,
        json_body: dict,
        include_api_key: bool = True,
    ) -> dict:
        return self._solicitar_json(
            "POST",
            url,
            json_body=json_body,
            include_api_key=include_api_key,
        )

    def _solicitar_json(
        self,
        method: str,
        url: str,
        params: dict | None = None,
        json_body: dict | None = None,
        include_api_key: bool = True,
    ) -> dict:
        self._exigir_sesion()
        if not url.startswith("https://"):
            raise ErrorConexionAPI("Solo se permiten conexiones seguras HTTPS.")

        for intento in range(self._max_reintentos + 1):
            try:
                respuesta = self._sesion.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=None if include_api_key else {"Authorization": None},
                    timeout=self._timeout,
                )
                codigo = respuesta.status_code

                if codigo == 200:
                    try:
                        datos = respuesta.json()
                    except ValueError as exc:
                        raise ErrorDatosAPI("La respuesta recibida no contiene un JSON válido.") from exc
                    if not isinstance(datos, dict):
                        raise ErrorDatosAPI("La estructura JSON recibida no corresponde a un objeto válido.")
                    return datos

                if codigo == 404:
                    raise ErrorRespuestaHTTP("El recurso solicitado no fue encontrado (HTTP 404).")
                if codigo in (401, 403):
                    raise ErrorRespuestaHTTP("No se cuenta con autorización para consultar el servicio externo.")
                if codigo == 429:
                    if intento < self._max_reintentos:
                        time.sleep(1.5 * (intento + 1))
                        continue
                    raise ErrorRespuestaHTTP("Límite de consultas excedido en el servicio externo (HTTP 429).")
                if 400 <= codigo < 500:
                    raise ErrorRespuestaHTTP(f"Solicitud rechazada por el servicio externo (HTTP {codigo}).")
                if codigo >= 500:
                    if intento < self._max_reintentos:
                        time.sleep(1.5 * (intento + 1))
                        continue
                    raise ErrorRespuestaHTTP(f"El servicio externo presenta fallas temporales (HTTP {codigo}).")

                raise ErrorRespuestaHTTP(f"Respuesta HTTP no esperada ({codigo}).")

            except requests.Timeout as exc:
                if intento < self._max_reintentos:
                    time.sleep(1.0)
                    continue
                raise ErrorConexionAPI("La consulta demoró demasiado. Intente nuevamente más tarde.") from exc
            except requests.ConnectionError as exc:
                if intento < self._max_reintentos:
                    time.sleep(1.0)
                    continue
                raise ErrorConexionAPI("No fue posible conectarse con el servicio externo.") from exc
            except requests.RequestException as exc:
                raise ErrorConexionAPI("Error de comunicación al consultar el servicio externo.") from exc

        raise ErrorConexionAPI("No fue posible completar la consulta tras los reintentos permitidos.")


class ServicioEcoTech:
    """Extrae, valida y persiste información operativa en JSON y Oracle."""

    def __init__(
        self,
        config: ConfiguracionSegura,
        cliente_http: ClienteHTTPSeguro,
        base_datos: GestorBaseDatos,
        archivo_registros: str = "ecotech_registros.json",
    ):
        self._config = config
        self._http = cliente_http
        self._base_datos = base_datos
        self._archivo_registros = archivo_registros
        self._ultimo_error: str | None = None

    @property
    def ultimo_error(self) -> str | None:
        return self._ultimo_error

    def registrar_accion(self, accion: str) -> None:
        usuario = self._http._auth.usuario_actual
        if usuario is None:
            raise ErrorAutenticacion(
                "Se requiere una sesión autenticada para registrar acciones."
            )

        try:
            self._base_datos.registrar_accion(usuario, accion)
        except ErrorBaseDatos as exc:
            print(f"Aviso: {exc}")

    def mostrar_paises_y_ciudades(self) -> None:
        try:
            respuesta_paises = self._http.get_json(
                self._config.endpoint("paises"),
                include_api_key=False,
            )
            if respuesta_paises.get("error") is not False:
                raise ErrorDatosAPI("El catálogo de países no devolvió resultados válidos.")
            datos_paises = respuesta_paises.get("data")
            if not isinstance(datos_paises, list):
                raise ErrorDatosAPI("La respuesta del catálogo de países tiene un formato inválido.")

            paises = [
                pais for pais in datos_paises
                if isinstance(pais, dict)
                and isinstance(pais.get("country"), str)
                and pais["country"].strip()
            ]
            if not paises:
                print("El catálogo no contiene países disponibles.")
                return

            print(f"\nPaíses disponibles ({len(paises)}):")
            for indice, pais in enumerate(paises, start=1):
                print(f"{indice}. {pais['country']}")

            seleccion = input("Elija un país por número o nombre: ").strip()
            if not seleccion:
                print("No se seleccionó ningún país.")
                return
            if seleccion.isdigit():
                indice = int(seleccion)
                if not 1 <= indice <= len(paises):
                    raise ValueError("El número de país seleccionado no es válido.")
                pais_seleccionado = paises[indice - 1]["country"]
            else:
                nombre_normalizado = ValidadorEntradas.normalizar_texto(seleccion)
                coincidencias = [
                    pais["country"] for pais in paises
                    if ValidadorEntradas.normalizar_texto(pais["country"]) == nombre_normalizado
                ]
                if not coincidencias:
                    raise ValueError("No se encontró el país indicado en el catálogo.")
                pais_seleccionado = coincidencias[0]

            respuesta_ciudades = self._http.post_json(
                self._config.endpoint("ciudades"),
                json_body={"country": pais_seleccionado},
                include_api_key=False,
            )
            if respuesta_ciudades.get("error") is not False:
                raise ErrorDatosAPI("El catálogo no pudo recuperar las ciudades del país seleccionado.")
            datos_ciudades = respuesta_ciudades.get("data")
            if not isinstance(datos_ciudades, list):
                raise ErrorDatosAPI("La respuesta del catálogo de ciudades tiene un formato inválido.")

            ciudades = sorted(
                {
                    ciudad.strip()
                    for ciudad in datos_ciudades
                    if isinstance(ciudad, str) and ciudad.strip()
                },
                key=ValidadorEntradas.normalizar_texto,
            )
            if not ciudades:
                print(f"No se encontraron ciudades para {pais_seleccionado}.")
                return

            print(f"\nCiudades de {pais_seleccionado} ({len(ciudades)}):")
            for indice, ciudad in enumerate(ciudades, start=1):
                print(f"{indice}. {ciudad}")
        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            print(f"No fue posible mostrar el catálogo de países y ciudades: {err}")

    @staticmethod
    def _interpretar_clima(codigo_wmo: int | None) -> tuple[str, str]:
        if codigo_wmo == 0:
            return "Despejado", "Condiciones favorables para trabajo en terreno"
        if codigo_wmo in (1, 2, 3):
            return "Parcialmente nublado", "Apto para actividades operativas"
        if codigo_wmo in (45, 48):
            return "Niebla", "Precaución por visibilidad reducida en traslados"
        if codigo_wmo is not None and 51 <= codigo_wmo <= 67:
            return "Lluvia / Llovizna", "Evaluar reprogramación de actividades externas"
        if codigo_wmo is not None and 71 <= codigo_wmo <= 77:
            return "Nieve", "Riesgo operativo alto en terreno"
        if codigo_wmo is not None and codigo_wmo >= 80:
            return "Tormenta / Chubascos", "Suspender faenas expuestas por seguridad"
        return "Condición variable", "Verificar condiciones locales antes de ejecutar"

    def consultar_clima_proyecto(self, proyecto: str, ciudad: str) -> dict | None:
        self._ultimo_error = None
        try:
            proyecto_valido = ValidadorEntradas.validar_proyecto(proyecto)
            partes_ubicacion = [parte.strip() for parte in ciudad.split(",")]
            if len(partes_ubicacion) > 2:
                raise ValueError("Ingrese la ciudad y, opcionalmente, el país separados por una coma.")
            ciudad_valida = ValidadorEntradas.validar_ciudad(partes_ubicacion[0])
            pais_solicitado = (
                ValidadorEntradas.validar_ciudad(partes_ubicacion[1])
                if len(partes_ubicacion) == 2
                else None
            )

            datos_geo = self._http.get_json(
                self._config.endpoint("geo"),
                params={"name": ciudad_valida, "count": 10, "language": "es"},
                include_api_key=False,
            )
            resultados = datos_geo.get("results")
            if not isinstance(resultados, list) or not resultados:
                raise ErrorDatosAPI(f"No se encontró información de ubicación para '{ciudad_valida}'.")

            ubicaciones = [resultado for resultado in resultados if isinstance(resultado, dict)]
            if pais_solicitado:
                pais_normalizado = ValidadorEntradas.normalizar_texto(pais_solicitado)
                ubicaciones = [
                    resultado for resultado in ubicaciones
                    if isinstance(resultado.get("country"), str)
                    and ValidadorEntradas.normalizar_texto(resultado["country"]) == pais_normalizado
                ]
                if not ubicaciones:
                    raise ErrorDatosAPI(
                        f"No se encontró '{ciudad_valida}' en el país '{pais_solicitado}'."
                    )
            if not ubicaciones:
                raise ErrorDatosAPI("La respuesta de ubicación no contiene resultados válidos.")

            ubicacion = ubicaciones[0]
            if not isinstance(ubicacion, dict):
                raise ErrorDatosAPI("La respuesta de ubicación contiene un elemento inválido.")
            lat = ubicacion.get("latitude")
            lon = ubicacion.get("longitude")
            if (
                isinstance(lat, bool)
                or isinstance(lon, bool)
                or not isinstance(lat, (int, float))
                or not isinstance(lon, (int, float))
                or not -90 <= lat <= 90
                or not -180 <= lon <= 180
                or not math.isfinite(lat)
                or not math.isfinite(lon)
            ):
                raise ErrorDatosAPI("Coordenadas geográficas inválidas o incompletas.")

            datos_clima = self._http.get_json(
                self._config.endpoint("clima"),
                params={
                    "latitude": lat,
                    "longitude": lon,
                    "current": "temperature_2m,relative_humidity_2m,weather_code",
                    "timezone": "auto",
                },
                include_api_key=False,
            )
            actual = datos_clima.get("current")
            if not isinstance(actual, dict):
                raise ErrorDatosAPI("No se recibieron datos meteorológicos actuales.")

            temp = actual.get("temperature_2m")
            hum = actual.get("relative_humidity_2m")
            codigo = actual.get("weather_code")
            hora_clima = actual.get("time")
            if (
                isinstance(temp, bool)
                or isinstance(hum, bool)
                or not isinstance(temp, (int, float))
                or not isinstance(hum, (int, float))
                or not -100 <= temp <= 100
                or not 0 <= hum <= 100
                or not math.isfinite(temp)
                or not math.isfinite(hum)
            ):
                raise ErrorDatosAPI("Los datos climáticos recibidos no son utilizables.")
            if isinstance(codigo, bool) or not isinstance(codigo, int) or not 0 <= codigo <= 99:
                raise ErrorDatosAPI("El código de condición climática recibido no es válido.")
            if not isinstance(hora_clima, str) or not hora_clima.strip():
                raise ErrorDatosAPI("No se recibió la hora local del dato climático.")
            offset_utc = datos_clima.get("utc_offset_seconds")
            zona_horaria = datos_clima.get("timezone")
            if (
                isinstance(offset_utc, bool)
                or not isinstance(offset_utc, int)
                or not isinstance(zona_horaria, str)
                or not zona_horaria.strip()
            ):
                raise ErrorDatosAPI("No se recibió la zona horaria de la ubicación.")
            hora_local = (
                datetime.now(timezone.utc) + timedelta(seconds=offset_utc)
            ).strftime("%Y-%m-%d %H:%M:%S")

            estado, recomendacion = self._interpretar_clima(codigo)
            nombre = ubicacion.get("name")
            pais = ubicacion.get("country")
            region = ubicacion.get("admin1")
            partes_nombre = []
            partes_normalizadas = set()
            for parte in (nombre, region, pais):
                if isinstance(parte, str) and parte:
                    parte_normalizada = ValidadorEntradas.normalizar_texto(parte)
                    if parte_normalizada not in partes_normalizadas:
                        partes_nombre.append(parte)
                        partes_normalizadas.add(parte_normalizada)
            nombre_lugar = (
                ", ".join(partes_nombre) if partes_nombre else ciudad_valida
            )

            registro = {
                "fecha_consulta": datetime.now().isoformat(timespec="seconds"),
                "hora_clima": hora_clima,
                "hora_local": hora_local,
                "zona_horaria": zona_horaria,
                "usuario": self._http._auth.usuario_actual,
                "tipo": "CLIMA_PROYECTO",
                "proyecto": proyecto_valido,
                "ciudad": nombre_lugar,
                "temperatura_c": float(temp),
                "humedad_pct": float(hum),
                "estado_climatico": estado,
                "recomendacion_operativa": recomendacion,
            }

            print("Datos recibidos correctamente (HTTP 200).")
            print(
                f" - Proyecto: {registro['proyecto']} | {registro['ciudad']} | "
                f"{registro['temperatura_c']} °C | "
                f"Humedad: {registro['humedad_pct']}% | {registro['estado_climatico']}"
            )
            print(
                f" - Hora local de {registro['ciudad']}: "
                f"{registro['hora_local']} ({registro['zona_horaria']})"
            )
            print(f" - Hora del dato climático: {registro['hora_clima']}")
            print(f" - Planificación: {registro['recomendacion_operativa']}")

            if not self._guardar_registro(registro):
                return None
            self._guardar_registro(registro)
            return registro

        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            self._ultimo_error = str(err)
            print(f"Aviso en consulta climática: {err}")
            return None

    def calcular_pago_internacional(self, monto: float | str, moneda_origen: str, moneda_destino: str) -> dict | None:
        self._ultimo_error = None
        try:
            monto_valido = ValidadorEntradas.validar_monto(monto)
            origen_valido = ValidadorEntradas.validar_moneda(moneda_origen)
            destino_valido = ValidadorEntradas.validar_moneda(moneda_destino)

            if ValidadorEntradas.normalizar_texto(origen_valido) == ValidadorEntradas.normalizar_texto(destino_valido):
                raise ValueError("La moneda de origen y la moneda de destino deben ser distintas.")

            base_url = self._config.endpoint("moneda").rstrip("/")
            datos = self._http.get_json(f"{base_url}/{origen_valido}")
            if datos.get("result") != "success":
                raise ErrorDatosAPI("No fue posible obtener el indicador económico solicitado.")

            tasas = datos.get("rates")
            if not isinstance(tasas, dict) or destino_valido not in tasas:
                raise ErrorDatosAPI(f"No existe tipo de cambio disponible para '{destino_valido}'.")

            try:
                tasa = Decimal(str(tasas[destino_valido]))
            except (InvalidOperation, ValueError, TypeError) as exc:
                raise ErrorDatosAPI("El valor del tipo de cambio recibido no es numérico.") from exc

            if not tasa.is_finite() or tasa <= Decimal("0"):
                raise ErrorDatosAPI("El tipo de cambio recibido no es válido.")

            try:
                total_convertido = (monto_valido * tasa).quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP,
                )
            except InvalidOperation as exc:
                raise ErrorDatosAPI("El monto convertido excede el formato numérico permitido.") from exc

            registro = {
                "fecha_consulta": datetime.now().isoformat(timespec="seconds"),
                "usuario": self._http._auth.usuario_actual,
                "tipo": "PAGO_INTERNACIONAL",
                "moneda_origen": origen_valido,
                "moneda_destino": destino_valido,
                "monto_base": str(monto_valido),
                "tasa_cambio": str(tasa),
                "total_a_pagar": str(total_convertido),
            }

            print("Datos recibidos correctamente (HTTP 200).")
            print(
                f" - Pago: {registro['monto_base']} {registro['moneda_origen']} -> "
                f"{registro['total_a_pagar']} {registro['moneda_destino']} "
                f"(Tasa: {registro['tasa_cambio']})"
            )

            if not self._guardar_registro(registro):
                return None
            self._guardar_registro(registro)
            return registro

        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            self._ultimo_error = str(err)
            print(f"Aviso en cálculo de pago: {err}")
            return None

    def _guardar_registro(self, registro: dict) -> bool:
        historial_guardado = False
        oracle_guardado = False
    def _guardar_registro(self, registro: dict) -> None:
        try:
            historial = []
            if os.path.exists(self._archivo_registros):
                with open(self._archivo_registros, "r", encoding="utf-8") as archivo:
                    historial = json.load(archivo)
                if not isinstance(historial, list):
                    raise ValueError("El contenido del archivo de registros debe ser una lista JSON.")

            historial.append(registro)
            with open(self._archivo_registros, "w", encoding="utf-8") as archivo:
                json.dump(historial, archivo, indent=4, ensure_ascii=False)
            historial_guardado = True
            print(f"Consulta guardada en '{self._archivo_registros}'.")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            self._ultimo_error = "No se pudo guardar la consulta en el historial local."
            print(f"No fue posible guardar la consulta en '{self._archivo_registros}': {exc}")
            registrar_error("Guardar historial JSON", exc)
            print("No fue posible guardar la consulta en el historial JSON.")

        try:
            with self._base_datos.conectar() as conexion:
                with conexion.cursor() as cursor:
                    if registro["tipo"] == "CLIMA_PROYECTO":
                        cursor.execute(
                            """
                            INSERT INTO REGISTROS (
                                FECHA_CONSULTA, HORA_CLIMA, HORA_LOCAL, ZONA_HORARIA,
                                USUARIO, TIPO, PROYECTO, CIUDAD, TEMPERATURA_C,
                                HUMEDAD_PCT, ESTADO_CLIMATICO, RECOMENDACION_OPERATIVA
                            ) VALUES (
                                :fecha, :hora_clima, :hora_local, :zona_horaria, :usuario,
                                :tipo, :proyecto, :ciudad, :temperatura, :humedad,
                                :estado, :recomendacion
                            )
                            """,
                            fecha=registro["fecha_consulta"],
                            hora_clima=registro["hora_clima"],
                            hora_local=registro["hora_local"],
                            zona_horaria=registro["zona_horaria"],
                            usuario=registro["usuario"],
                            tipo=registro["tipo"],
                            proyecto=registro["proyecto"],
                            ciudad=registro["ciudad"],
                            temperatura=registro["temperatura_c"],
                            humedad=registro["humedad_pct"],
                            estado=registro["estado_climatico"],
                            recomendacion=registro["recomendacion_operativa"],
                        )
                    else:
                        cursor.execute(
                            """
                            INSERT INTO REGISTROS (
                                FECHA_CONSULTA, USUARIO, TIPO, MONEDA_ORIGEN,
                                MONEDA_DESTINO, MONTO_BASE, TASA_CAMBIO, TOTAL_A_PAGAR
                            ) VALUES (
                                :fecha, :usuario, :tipo, :origen,
                                :destino, :base, :tasa, :total
                            )
                            """,
                            fecha=registro["fecha_consulta"],
                            usuario=registro["usuario"],
                            tipo=registro["tipo"],
                            origen=registro["moneda_origen"],
                            destino=registro["moneda_destino"],
                            base=registro["monto_base"],
                            tasa=registro["tasa_cambio"],
                            total=registro["total_a_pagar"],
                        )
                conexion.commit()
            oracle_guardado = True
            print("Registros guardados correctamente en Oracle.")
        except oracledb.DatabaseError as exc:
            self._ultimo_error = "No se pudo guardar la consulta en Oracle."
            print(f"No fue posible guardar la consulta en Oracle: {exc}")
            registrar_error("Guardar registro en Oracle", exc)
            print("No fue posible guardar la consulta en Oracle.")
        if historial_guardado and oracle_guardado:
            return True
        if historial_guardado and not oracle_guardado:
            self._ultimo_error = "Consulta guardada localmente, pero no en Oracle."
        elif oracle_guardado and not historial_guardado:
            self._ultimo_error = "Consulta guardada en Oracle, pero no en el historial local."
        return False


def _formatear_resumen_registro(item: dict) -> str:
    fecha = item.get("fecha_consulta", "Sin fecha")
    tipo = item.get("tipo", "REGISTRO")
    if tipo == "CLIMA_PROYECTO":
        proyecto = item.get("proyecto") or "Proyecto no especificado"
        ciudad = item.get("ciudad", "N/A")
        hora_clima = item.get("hora_clima", "N/A")
        hora_local = item.get("hora_local", "N/A")
        zona_horaria = item.get("zona_horaria", "N/A")
        temp = item.get("temperatura_c", "N/A")
        estado = item.get("estado_climatico", "N/A")
        return (
            f"[{fecha}] {tipo} | Proyecto: {proyecto} | Ubicación: {ciudad} "
            f"| {temp} °C | {estado} | Hora local: {hora_local} ({zona_horaria}) "
            f"| Hora del dato: {hora_clima}"
        )
    if tipo == "PAGO_INTERNACIONAL":
        base = item.get("monto_base", "N/A")
        origen = item.get("moneda_origen", "")
        total = item.get("total_a_pagar", "N/A")
        destino = item.get("moneda_destino", "")
        tasa = item.get("tasa_cambio", "N/A")
        return f"[{fecha}] {tipo} | {base} {origen} -> {total} {destino} (tasa: {tasa})"
    return f"[{fecha}] {tipo}"


def mostrar_historial(archivo: str) -> None:
    if not os.path.exists(archivo):
        print("Aún no existen registros guardados.")
        return
    try:
        with open(archivo, "r", encoding="utf-8") as archivo_json:
            datos = json.load(archivo_json)
        if not isinstance(datos, list):
            raise ValueError("El contenido del archivo de registros debe ser una lista JSON.")
        if not datos:
            print("El historial está vacío.")
            return
        print(f"\nTotal de registros: {len(datos)} (últimos 5):")
        for item in datos[-5:]:
            if isinstance(item, dict):
                print(f" - {_formatear_resumen_registro(item)}")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"No fue posible leer el historial desde '{archivo}': {exc}")
        registrar_error("Leer historial JSON", exc)
        print("No fue posible leer el historial desde el archivo JSON.")


def ejecutar_menu(
    servicio: ServicioEcoTech,
    opcion_inicial: str | None = None,
    solo_una: bool = False,
) -> None:
    while True:
        print("\n=== MENÚ ECOTECH SOLUTIONS ===")
        print("1. Consultar clima para planificación de proyecto (ciudad y país opcional)")
        print("2. Calcular pago internacional con tipo de cambio (cualquier monto/moneda)")
        print("3. Consultar registros guardados en Oracle")
        print("4. Ver historial de consultas local")
        print("5. Cambiar contraseña")
        print("6. Explorar países y ciudades")
        print("7. Registrar un proyecto nuevo y guardar su clima en Oracle")
        print("8. Salir")

        if opcion_inicial is None:
            opcion = input("Seleccione una opción: ").strip()
        else:
            opcion = opcion_inicial
            opcion_inicial = None
        acciones = {
            "1": "CONSULTAR_CLIMA",
            "2": "CALCULAR_PAGO",
            "3": "CONSULTAR_REGISTROS_ORACLE",
            "4": "VER_HISTORIAL",
            "5": "CAMBIAR_CONTRASENA",
            "6": "EXPLORAR_PAISES_CIUDADES",
            "7": "REGISTRAR_PROYECTO_ORACLE",
            "8": "SALIR",
        }
        servicio.registrar_accion(acciones.get(opcion, "OPCION_INVALIDA"))

        if opcion in ("1", "7"):
            proyecto = input("Ingrese el nombre del proyecto: ")
            ciudad = input(
                "Ingrese la ciudad del proyecto y, opcionalmente, el país "
                "(ej. Santiago, Chile): "
            )
            servicio.consultar_clima_proyecto(proyecto, ciudad)
        elif opcion == "2":
            monto = input("Ingrese el monto base a pagar: ")
            origen = input("Ingrese moneda de origen (ej. USD, EUR, CLP): ")
            destino = input("Ingrese moneda de destino (ej. CLP, MXN, BRL, EUR): ")
            servicio.calcular_pago_internacional(monto, origen, destino)
        elif opcion == "3":
            usuario = servicio._http._auth.usuario_actual
            if usuario is None:
                print("Debe iniciar sesión para consultar registros de Oracle.")
                continue
            try:
                registros = servicio._base_datos.consultar_registros(usuario)
                if not registros:
                    print("No se encontraron registros en Oracle para este usuario.")
                    if solo_una:
                        return
                    continue
                print(f"\nSe encontraron {len(registros)} registro(s) en Oracle (máximo 10):")
                for registro in registros:
                    (
                        identificador, fecha, hora_clima, hora_local, zona_horaria,
                        tipo, proyecto, ciudad, temperatura, humedad, estado, origen,
                        destino, monto, tasa, total,
                    ) = registro
                    if tipo == "CLIMA_PROYECTO":
                        detalle = (
                            f"Proyecto: {proyecto or 'No especificado'} "
                            f"| Ubicación: {ciudad or 'N/A'} "
                            f"| {temperatura if temperatura is not None else 'N/A'} °C "
                            f"| Humedad: {humedad if humedad is not None else 'N/A'}% "
                            f"| {estado or 'Condición N/A'} "
                            f"| Hora local: {hora_local or 'N/A'} "
                            f"({zona_horaria or 'zona N/A'}) "
                            f"| Hora del dato: {hora_clima or 'N/A'}"
                        )
                    elif tipo == "PAGO_INTERNACIONAL":
                        detalle = (
                            f"{monto or 'N/A'} {origen or ''} -> {total or 'N/A'} "
                            f"{destino or ''} | Tasa: {tasa or 'N/A'}"
                        )
                    else:
                        detalle = tipo or "Tipo N/A"
                    print(f" - #{identificador} [{fecha}] {detalle}")
            except ErrorBaseDatos as exc:
                print(f"Error al consultar Oracle: {exc}")
        elif opcion == "4":
            mostrar_historial(servicio._archivo_registros)
        elif opcion == "5":
            servicio._http._auth.cambiar_contrasena()
        elif opcion == "6":
            servicio.mostrar_paises_y_ciudades()
        elif opcion == "8":
            print("Cerrando sesión. ¡Hasta luego!")
            break
        else:
            print("Opción no válida. Intente nuevamente.")

        if solo_una:
            return

def _crear_contexto_ecotech() -> tuple[GestorAutenticacion, ServicioEcoTech]:
    config = ConfiguracionSegura()
    base_datos = GestorBaseDatos(config)
    base_datos.inicializar_esquema()
    auth = GestorAutenticacion(base_datos)
    cliente_http = ClienteHTTPSeguro(
        auth,
        api_key=config.api_key(),
        timeout=10,
        max_reintentos=2,
    )
    return auth, ServicioEcoTech(config, cliente_http, base_datos)


def menu_terminal() -> None:
    while True:
        print("\n=== ECOTECH SOLUTIONS ===")
        print("Opciones disponibles por terminal:")
        print("1. Clima")
        print("2. Pagos")
        print("3. Registros Oracle")
        print("4. Historial")
        print("5. Cambiar contraseña")
        print("6. Países/ciudades")
        print("7. Registrar proyecto")
        print("8. Salir")
        print("9. Abrir app")
        print("10. Crear cuenta")
        try:
            opcion = input("Elige una opción: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSaliendo.")
            return

        if opcion == "8":
            print("Saliendo de EcoTech Solutions.")
            return

        if opcion == "10":
            try:
                auth, _ = _crear_contexto_ecotech()
                usuario = input("Usuario (3 a 20 caracteres): ").strip()
                password = getpass.getpass("Contraseña segura: ")
                confirmacion = getpass.getpass("Repita la contraseña: ")
                auth.registrar_usuario(usuario, password, confirmacion)
                print("Cuenta creada correctamente.")
            except (ValueError, ErrorConfiguracion, ErrorBaseDatos, RuntimeError) as exc:
                print(f"No se pudo crear la cuenta: {exc}")
            continue

        if opcion not in {"1", "2", "3", "4", "5", "6", "7", "9"}:
            print("Opción no válida. Elige un número del 1 al 10.")
            continue

        try:
            auth, servicio = _crear_contexto_ecotech()
            if not auth.iniciar_sesion():
                continue
            if opcion == "9":
                ejecutar_menu(servicio)
            else:
                ejecutar_menu(servicio, opcion_inicial=opcion, solo_una=True)
        except (ErrorConfiguracion, ErrorBaseDatos, RuntimeError, ValueError) as exc:
            print(f"No fue posible ejecutar la opción: {exc}")
            registrar_error("Menú de terminal", exc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="EcoTech Solutions")
    parser.add_argument(
        "--terminal",
        action="store_true",
        help="Abre el menú de opciones de EcoTech en la terminal.",
    )
    parser.add_argument(
        "--flet",
        action="store_true",
        help="Abre la interfaz gráfica de EcoTech con Flet.",
    )
    argumentos = parser.parse_args()
    if argumentos.flet:
        import flet as ft

        from interfaz_flet import main as interfaz_flet

        ft.run(interfaz_flet)
    else:
        menu_terminal()
    parser.parse_args()
    menu_terminal()