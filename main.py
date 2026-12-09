import getpass
import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import requests

PBKDF2_ITERATIONS = 600_000
MAX_INTENTOS = 3
DB_LOCAL = "ecotech.db"

class ErrorConfiguracion(RuntimeError):
    pass

class ErrorBaseDatos(RuntimeError):
    pass

class ErrorAutenticacion(PermissionError):
    pass

def registrar_error(contexto: str, exc: Exception) -> None:
    try:
        with open("ecotech_errores.log", "a", encoding="utf-8") as archivo:
            archivo.write(f"{datetime.now().isoformat(timespec='seconds')} | {contexto} | {type(exc).__name__}: {exc}\n")
    except OSError:
        pass

class ConfiguracionSegura:
    def __init__(self, ruta_env: str = ".env"):
        self._endpoints = {
            "geo": "https://geocoding-api.open-meteo.com/v1/search",
            "clima": "https://api.open-meteo.com/v1/forecast",
            "moneda": "https://open.er-api.com/v6/latest",
            "paises": "https://countriesnow.space/api/v0.1/countries",
            "ciudades": "https://countriesnow.space/api/v0.1/countries/cities",
        }
        self._api_key = ""

    def endpoint(self, clave: str) -> str:
        return self._endpoints.get(clave, "")

    def api_key(self) -> str:
        return self._api_key

class GestorBaseDatos:
    # ===== CONEXION LOCAL - YA NO ES FREESQL =====
    def __init__(self, config: ConfiguracionSegura = None):
        self._db = DB_LOCAL

    def conectar(self):
        print("Intentando conectarse con base local.")
        try:
            con = sqlite3.connect(self._db)
            con.row_factory = sqlite3.Row
            print("Conexión exitosa con base local ✅")
            return con
        except sqlite3.Error as exc:
            print(f"Fallo al conectar en local: {exc}")
            raise

    def inicializar_esquema(self) -> None:
        tablas = (
            """
            CREATE TABLE IF NOT EXISTS USUARIOS (
                ID_USUARIO INTEGER PRIMARY KEY AUTOINCREMENT,
                NOMBRE_USUARIO TEXT UNIQUE NOT NULL,
                PASSWORD_HASH TEXT NOT NULL,
                PASSWORD_SALT TEXT NOT NULL,
                HASH_ITERATIONS INTEGER DEFAULT 600000 NOT NULL,
                PASSWORD_CHANGE_REQUIRED INTEGER DEFAULT 0 NOT NULL,
                FECHA_REGISTRO TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS REGISTROS (
                ID INTEGER PRIMARY KEY AUTOINCREMENT,
                FECHA_CONSULTA TEXT NOT NULL,
                HORA_CLIMA TEXT,
                HORA_LOCAL TEXT,
                ZONA_HORARIA TEXT,
                USUARIO TEXT NOT NULL,
                TIPO TEXT NOT NULL,
                PROYECTO TEXT,
                CIUDAD TEXT,
                TEMPERATURA_C REAL,
                HUMEDAD_PCT REAL,
                ESTADO_CLIMATICO TEXT,
                RECOMENDACION_OPERATIVA TEXT,
                MONEDA_ORIGEN TEXT,
                MONEDA_DESTINO TEXT,
                MONTO_BASE TEXT,
                TASA_CAMBIO TEXT,
                TOTAL_A_PAGAR TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS ACCIONES_USUARIO (
                ID_ACCION INTEGER PRIMARY KEY AUTOINCREMENT,
                FECHA_ACCION TEXT DEFAULT CURRENT_TIMESTAMP NOT NULL,
                USUARIO TEXT NOT NULL,
                ACCION TEXT NOT NULL
            )
            """,
        )
        with self.conectar() as conexion:
            cur = conexion.cursor()
            for sql in tablas:
                cur.execute(sql)
            conexion.commit()

    def registrar_accion(self, usuario: str, accion: str) -> None:
        try:
            with self.conectar() as conexion:
                cur = conexion.cursor()
                cur.execute("INSERT INTO ACCIONES_USUARIO (USUARIO, ACCION) VALUES (:usuario, :accion)", {"usuario": usuario, "accion": accion})
                conexion.commit()
        except sqlite3.Error as exc:
            registrar_error("Registrar acción en local", exc)
            raise ErrorBaseDatos("No fue posible guardar la acción en local.") from exc

    def consultar_registros(self, usuario: str, limite: int = 10) -> list[tuple]:
        if not 1 <= limite <= 50:
            raise ValueError("El límite de registros debe estar entre 1 y 50.")
        try:
            with self.conectar() as conexion:
                cur = conexion.cursor()
                cur.execute("SELECT ID, FECHA_CONSULTA, HORA_CLIMA, HORA_LOCAL, ZONA_HORARIA, TIPO, PROYECTO, CIUDAD, TEMPERATURA_C, HUMEDAD_PCT, ESTADO_CLIMATICO, MONEDA_ORIGEN, MONEDA_DESTINO, MONTO_BASE, TASA_CAMBIO, TOTAL_A_PAGAR FROM REGISTROS WHERE USUARIO = :usuario ORDER BY ID DESC LIMIT :limite", {"usuario": usuario, "limite": limite})
                filas = cur.fetchall()
                return [tuple(f) for f in filas]
        except sqlite3.Error as exc:
            registrar_error("Consultar registros en local", exc)
            raise ErrorBaseDatos("No fue posible consultar los registros en local.") from exc

class GestorAutenticacion:
    def __init__(self, base_datos: GestorBaseDatos):
        self.base_datos = base_datos
        self._autenticado = False
        self._usuario: str | None = None
        self._inicializar_usuarios()

    @property
    def esta_autenticado(self) -> bool:
        return self._autenticado and self._usuario is not None

    @property
    def usuario_actual(self) -> str | None:
        return self._usuario if self._autenticado else None

    def _derivar_clave(self, password: str, salt_hex: str | None = None, iteraciones: int = PBKDF2_ITERATIONS) -> tuple[str, str]:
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
                cur = conexion.cursor()
                cur.execute("SELECT COUNT(*) FROM USUARIOS")
                cantidad = int(cur.fetchone()[0])
        except sqlite3.Error as exc:
            raise ErrorBaseDatos("No fue posible preparar los usuarios en local.") from exc
        if cantidad == 0:
            print("No hay cuentas registradas. Use la opción 10 para crear una.")
    






    def registrar_usuario(self, usuario: str, password: str, confirmacion: str) -> None:
        usuario = usuario.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", usuario):
            raise ValueError("El usuario debe tener entre 3 y 20 letras, números o guiones bajos.")
        if password != confirmacion:
            raise ValueError("Las contraseñas no coinciden.")
        if not self._password_cumple_requisitos(password):
            raise ValueError("La contraseña requiere 12 caracteres, mayúscula, minúscula, número y símbolo.")
        salt_hex, hash_hex = self._derivar_clave(password)
        try:
            with self.base_datos.conectar() as conexion:
                cur = conexion.cursor()
                cur.execute("INSERT INTO USUARIOS (NOMBRE_USUARIO, PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS) VALUES (:usuario, :salt, :hash, :iteraciones)", {"usuario": usuario, "salt": salt_hex, "hash": hash_hex, "iteraciones": PBKDF2_ITERATIONS})
                conexion.commit()
        except sqlite3.IntegrityError as exc:
            raise ValueError("Ese nombre de usuario ya está registrado.") from exc
        except sqlite3.Error as exc:
            raise ErrorBaseDatos("No fue posible crear la cuenta en local.") from exc

    def iniciar_sesion(self, max_intentos: int = MAX_INTENTOS) -> bool:
        print("\n=== ACCESO SEGURO - ECOTECH SOLUTIONS (LOCAL) ===")
        self._autenticado = False
        self._usuario = None
        intentos = 0
        while intentos < max_intentos:
            usuario = input("Usuario: ").strip()
            password = getpass.getpass("Contraseña: ")
            if not usuario or not password:
                print(f"Intento {intentos + 1}/{max_intentos}: El usuario y la contraseña no pueden estar vacíos.")
                intentos += 1
                continue
            if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", usuario):
                print(f"Intento {intentos + 1}/{max_intentos}: Formato de usuario inválido.")
                intentos += 1
                continue
            try:
                with self.base_datos.conectar() as conexion:
                    cur = conexion.cursor()
                    cur.execute("SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS, PASSWORD_CHANGE_REQUIRED FROM USUARIOS WHERE NOMBRE_USUARIO = :usuario", {"usuario": usuario})
                    registro = cur.fetchone()
            except sqlite3.Error:
                print("Error interno al verificar credenciales.")
                return False
            if registro:
                try:
                    iteraciones = int(registro[2])
                    _, hash_ingresado = self._derivar_clave(password, registro[0], iteraciones)
                    if secrets.compare_digest(registro[1], hash_ingresado):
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
        if nueva == actual or nueva != confirmacion or not self._password_cumple_requisitos(nueva):
            print("La nueva contraseña no coincide o no cumple los requisitos de seguridad.")
            return False
        try:
            with self.base_datos.conectar() as conexion:
                cur = conexion.cursor()
                cur.execute("SELECT PASSWORD_SALT, PASSWORD_HASH, HASH_ITERATIONS FROM USUARIOS WHERE NOMBRE_USUARIO = :usuario", {"usuario": self._usuario})
                registro = cur.fetchone()
                if not registro:
                    print("No se encontró el usuario autenticado.")
                    return False
                _, hash_actual = self._derivar_clave(actual, registro[0], int(registro[2]))
                if not secrets.compare_digest(registro[1], hash_actual):
                    print("La contraseña actual es incorrecta.")
                    return False
                salt_nuevo, hash_nuevo = self._derivar_clave(nueva)
                cur.execute("UPDATE USUARIOS SET PASSWORD_SALT = :salt, PASSWORD_HASH = :hash, HASH_ITERATIONS = :iteraciones, PASSWORD_CHANGE_REQUIRED = 0 WHERE NOMBRE_USUARIO = :usuario", {"salt": salt_nuevo, "hash": hash_nuevo, "iteraciones": PBKDF2_ITERATIONS, "usuario": self._usuario})
                conexion.commit()
            print("Contraseña actualizada correctamente.")
            return True
        except (sqlite3.Error, ValueError):
            print("No fue posible verificar o actualizar la contraseña.")
            return False

class ValidadorEntradas:
    @staticmethod
    def normalizar_texto(texto: str) -> str:
        limpio = texto.strip().upper()
        return "".join(c for c in unicodedata.normalize("NFD", limpio) if unicodedata.category(c) != "Mn")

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
    pass

class ErrorRespuestaHTTP(Exception):
    pass

class ErrorDatosAPI(Exception):
    pass

class ClienteHTTPSeguro:
    def __init__(self, auth: GestorAutenticacion, api_key: str = "", timeout: int = 10, max_reintentos: int = 2):
        self._auth = auth
        self._timeout = timeout
        self._max_reintentos = max_reintentos
        self._sesion = requests.Session()
        self._sesion.headers.update({"User-Agent": "EcoTechSolutions-ClienteSeguro/3.2", "Accept": "application/json"})

    def _exigir_sesion(self) -> None:
        if not self._auth.esta_autenticado:
            raise ErrorAutenticacion("Acceso denegado: se requiere una sesión autenticada.")

    def get_json(self, url: str, params: dict | None = None, include_api_key: bool = True) -> dict:
        return self._solicitar_json("GET", url, params=params, include_api_key=include_api_key)

    def post_json(self, url: str, json_body: dict, include_api_key: bool = True) -> dict:
        return self._solicitar_json("POST", url, json_body=json_body, include_api_key=include_api_key)

    def _solicitar_json(self, method: str, url: str, params: dict | None = None, json_body: dict | None = None, include_api_key: bool = True) -> dict:
        self._exigir_sesion()
        if not url.startswith("https://"):
            raise ErrorConexionAPI("Solo se permiten conexiones seguras HTTPS.")
        for intento in range(self._max_reintentos + 1):
            try:
                respuesta = self._sesion.request(method, url, params=params, json=json_body, timeout=self._timeout)
                codigo = respuesta.status_code
                if codigo == 200:
                    datos = respuesta.json()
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
                    raise ErrorRespuestaHTTP("Límite de consultas excedido (HTTP 429).")
                if 400 <= codigo < 500:
                    raise ErrorRespuestaHTTP(f"Solicitud rechazada (HTTP {codigo}).")
                if codigo >= 500:
                    if intento < self._max_reintentos:
                        time.sleep(1.5 * (intento + 1))
                        continue
                    raise ErrorRespuestaHTTP(f"El servicio externo presenta fallas (HTTP {codigo}).")
                raise ErrorRespuestaHTTP(f"Respuesta HTTP no esperada ({codigo}).")
            except requests.Timeout as exc:
                if intento < self._max_reintentos:
                    time.sleep(1.0)
                    continue
                raise ErrorConexionAPI("La consulta demoró demasiado.") from exc
            except requests.ConnectionError as exc:
                if intento < self._max_reintentos:
                    time.sleep(1.0)
                    continue
                raise ErrorConexionAPI("No fue posible conectarse con el servicio externo.") from exc
            except requests.RequestException as exc:
                raise ErrorConexionAPI("Error de comunicación.") from exc
        raise ErrorConexionAPI("No fue posible completar la consulta.")

class ServicioEcoTech:
    def __init__(self, config: ConfiguracionSegura, cliente_http: ClienteHTTPSeguro, base_datos: GestorBaseDatos, archivo_registros: str = "ecotech_registros.json"):
        self._config = config
        self._http = cliente_http
        self._base_datos = base_datos
        self._archivo_registros = archivo_registros

    def registrar_accion(self, accion: str) -> None:
        usuario = self._http._auth.usuario_actual
        if usuario is None:
            return
        try:
            self._base_datos.registrar_accion(usuario, accion)
        except ErrorBaseDatos:
            pass

    def mostrar_paises_y_ciudades(self) -> None:
        try:
            respuesta_paises = self._http.get_json(self._config.endpoint("paises"), include_api_key=False)
            datos_paises = respuesta_paises.get("data")
            if not isinstance(datos_paises, list):
                raise ErrorDatosAPI("La respuesta del catálogo de países tiene un formato inválido.")
            paises = [p for p in datos_paises if isinstance(p, dict) and isinstance(p.get("country"), str) and p["country"].strip()]
            print(f"\nPaíses disponibles ({len(paises)}):")
            for indice, pais in enumerate(paises, start=1):
                print(f"{indice}. {pais['country']}")
            seleccion = input("Elija un país por número o nombre: ").strip()
            if not seleccion:
                return
            if seleccion.isdigit():
                pais_seleccionado = paises[int(seleccion) - 1]["country"]
            else:
                nombre_normalizado = ValidadorEntradas.normalizar_texto(seleccion)
                coincidencias = [p["country"] for p in paises if ValidadorEntradas.normalizar_texto(p["country"]) == nombre_normalizado]
                if not coincidencias:
                    raise ValueError("No se encontró el país indicado.")
                pais_seleccionado = coincidencias[0]
            respuesta_ciudades = self._http.post_json(self._config.endpoint("ciudades"), json_body={"country": pais_seleccionado}, include_api_key=False)
            datos_ciudades = respuesta_ciudades.get("data")
            ciudades = sorted({c.strip() for c in datos_ciudades if isinstance(c, str) and c.strip()}, key=ValidadorEntradas.normalizar_texto)
            print(f"\nCiudades de {pais_seleccionado} ({len(ciudades)}):")
            for indice, ciudad in enumerate(ciudades, start=1):
                print(f"{indice}. {ciudad}")
        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            print(f"No fue posible mostrar el catálogo: {err}")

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
        try:
            proyecto_valido = ValidadorEntradas.validar_proyecto(proyecto)
            partes = [p.strip() for p in ciudad.split(",")]
            ciudad_valida = ValidadorEntradas.validar_ciudad(partes[0])
            pais_solicitado = ValidadorEntradas.validar_ciudad(partes[1]) if len(partes) == 2 else None
            datos_geo = self._http.get_json(self._config.endpoint("geo"), params={"name": ciudad_valida, "count": 10, "language": "es"}, include_api_key=False)
            resultados = datos_geo.get("results")
            if not isinstance(resultados, list) or not resultados:
                raise ErrorDatosAPI(f"No se encontró ubicación para '{ciudad_valida}'.")
            ubicaciones = [r for r in resultados if isinstance(r, dict)]
            if pais_solicitado:
                pn = ValidadorEntradas.normalizar_texto(pais_solicitado)
                ubicaciones = [r for r in ubicaciones if isinstance(r.get("country"), str) and ValidadorEntradas.normalizar_texto(r["country"]) == pn]
            ubicacion = ubicaciones[0]
            lat = ubicacion.get("latitude")
            lon = ubicacion.get("longitude")
            datos_clima = self._http.get_json(self._config.endpoint("clima"), params={"latitude": lat, "longitude": lon, "current": "temperature_2m,relative_humidity_2m,weather_code", "timezone": "auto"}, include_api_key=False)
            actual = datos_clima.get("current")
            temp = actual.get("temperature_2m")
            hum = actual.get("relative_humidity_2m")
            codigo = actual.get("weather_code")
            hora_clima = actual.get("time")
            offset_utc = datos_clima.get("utc_offset_seconds")
            zona_horaria = datos_clima.get("timezone")
            hora_local = (datetime.now(timezone.utc) + timedelta(seconds=offset_utc)).strftime("%Y-%m-%d %H:%M:%S")
            estado, recomendacion = self._interpretar_clima(codigo)
            nombre_lugar = ", ".join([x for x in (ubicacion.get("name"), ubicacion.get("admin1"), ubicacion.get("country")) if x])
            registro = {"fecha_consulta": datetime.now().isoformat(timespec="seconds"), "hora_clima": hora_clima, "hora_local": hora_local, "zona_horaria": zona_horaria, "usuario": self._http._auth.usuario_actual, "tipo": "CLIMA_PROYECTO", "proyecto": proyecto_valido, "ciudad": nombre_lugar, "temperatura_c": float(temp), "humedad_pct": float(hum), "estado_climatico": estado, "recomendacion_operativa": recomendacion}
            print("Datos recibidos correctamente (HTTP 200).")
            print(f" - Proyecto: {registro['proyecto']} | {registro['ciudad']} | {registro['temperatura_c']} °C | Humedad: {registro['humedad_pct']}% | {registro['estado_climatico']}")
            print(f" - Hora local: {registro['hora_local']} ({registro['zona_horaria']})")
            print(f" - Hora del dato: {registro['hora_clima']}")
            print(f" - Planificación: {registro['recomendacion_operativa']}")
            self._guardar_registro(registro)
            return registro
        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            print(f"Aviso en consulta climática: {err}")
            return None

    def calcular_pago_internacional(self, monto: float | str, moneda_origen: str, moneda_destino: str) -> dict | None:
        try:
            monto_valido = ValidadorEntradas.validar_monto(monto)
            origen_valido = ValidadorEntradas.validar_moneda(moneda_origen)
            destino_valido = ValidadorEntradas.validar_moneda(moneda_destino)
            if origen_valido == destino_valido:
                raise ValueError("La moneda de origen y destino deben ser distintas.")
            datos = self._http.get_json(f"{self._config.endpoint('moneda').rstrip('/')}/{origen_valido}")
            if datos.get("result") != "success":
                raise ErrorDatosAPI("No fue posible obtener el tipo de cambio.")
            tasas = datos.get("rates")
            tasa = Decimal(str(tasas[destino_valido]))
            total = (monto_valido * tasa).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            registro = {"fecha_consulta": datetime.now().isoformat(timespec="seconds"), "usuario": self._http._auth.usuario_actual, "tipo": "PAGO_INTERNACIONAL", "moneda_origen": origen_valido, "moneda_destino": destino_valido, "monto_base": str(monto_valido), "tasa_cambio": str(tasa), "total_a_pagar": str(total)}
            print("Datos recibidos correctamente (HTTP 200).")
            print(f" - Pago: {registro['monto_base']} {registro['moneda_origen']} -> {registro['total_a_pagar']} {registro['moneda_destino']} (Tasa: {registro['tasa_cambio']})")
            self._guardar_registro(registro)
            return registro
        except (ValueError, PermissionError, ErrorConexionAPI, ErrorRespuestaHTTP, ErrorDatosAPI) as err:
            print(f"Aviso en cálculo de pago: {err}")
            return None

    def _guardar_registro(self, registro: dict) -> None:
        try:
            historial = []
            if os.path.exists(self._archivo_registros):
                with open(self._archivo_registros, "r", encoding="utf-8") as archivo:
                    historial = json.load(archivo)
            historial.append(registro)
            with open(self._archivo_registros, "w", encoding="utf-8") as archivo:
                json.dump(historial, archivo, indent=4, ensure_ascii=False)
            print(f"Consulta guardada en '{self._archivo_registros}'.")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"No fue posible guardar en JSON: {exc}")
        try:
            with self._base_datos.conectar() as conexion:
                cur = conexion.cursor()
                if registro["tipo"] == "CLIMA_PROYECTO":
                    cur.execute("INSERT INTO REGISTROS (FECHA_CONSULTA, HORA_CLIMA, HORA_LOCAL, ZONA_HORARIA, USUARIO, TIPO, PROYECTO, CIUDAD, TEMPERATURA_C, HUMEDAD_PCT, ESTADO_CLIMATICO, RECOMENDACION_OPERATIVA) VALUES (:fecha, :hora_clima, :hora_local, :zona_horaria, :usuario, :tipo, :proyecto, :ciudad, :temperatura, :humedad, :estado, :recomendacion)", {"fecha": registro["fecha_consulta"], "hora_clima": registro.get("hora_clima"), "hora_local": registro.get("hora_local"), "zona_horaria": registro.get("zona_horaria"), "usuario": registro["usuario"], "tipo": registro["tipo"], "proyecto": registro.get("proyecto"), "ciudad": registro.get("ciudad"), "temperatura": registro.get("temperatura_c"), "humedad": registro.get("humedad_pct"), "estado": registro.get("estado_climatico"), "recomendacion": registro.get("recomendacion_operativa")})
                else:
                    cur.execute("INSERT INTO REGISTROS (FECHA_CONSULTA, USUARIO, TIPO, MONEDA_ORIGEN, MONEDA_DESTINO, MONTO_BASE, TASA_CAMBIO, TOTAL_A_PAGAR) VALUES (:fecha, :usuario, :tipo, :origen, :destino, :base, :tasa, :total)", {"fecha": registro["fecha_consulta"], "usuario": registro["usuario"], "tipo": registro["tipo"], "origen": registro.get("moneda_origen"), "destino": registro.get("moneda_destino"), "base": registro.get("monto_base"), "tasa": registro.get("tasa_cambio"), "total": registro.get("total_a_pagar")})
                conexion.commit()
            print("Registros guardados correctamente en local.")
        except sqlite3.Error as exc:
            print("No fue posible guardar en local.")
            registrar_error("Guardar registro en local", exc)

def mostrar_historial(archivo: str) -> None:
    if not os.path.exists(archivo):
        print("Aún no existen registros guardados.")
        return
    with open(archivo, "r", encoding="utf-8") as f:
        datos = json.load(f)
    print(f"\nTotal de registros: {len(datos)} (últimos 5):")
    for item in datos[-5:]:
        print(f" - {item.get('fecha_consulta')} | {item.get('tipo')} | {item.get('proyecto') or ''} {item.get('ciudad') or ''} {item.get('monto_base') or ''}")

def ejecutar_menu(servicio: ServicioEcoTech) -> None:
    while True:
        print("\n=== MENÚ ECOTECH SOLUTIONS (LOCAL) ===")
        print("1. Consultar clima")
        print("2. Calcular pago internacional")
        print("3. Consultar registros guardados en local")
        print("4. Ver historial local")
        print("5. Cambiar contraseña")
        print("6. Explorar países y ciudades")
        print("7. Registrar proyecto y guardar su clima")
        print("8. Salir")
        opcion = input("Seleccione una opción: ").strip()
        servicio.registrar_accion(f"OPCION_{opcion}")
        if opcion in ("1", "7"):
            proyecto = input("Ingrese el nombre del proyecto: ")
            ciudad = input("Ingrese la ciudad y, opcionalmente, el país (ej. Santiago, Chile): ")
            servicio.consultar_clima_proyecto(proyecto, ciudad)
        elif opcion == "2":
            monto = input("Ingrese el monto base a pagar: ")
            origen = input("Ingrese moneda de origen (ej. USD, EUR, CLP): ")
            destino = input("Ingrese moneda de destino (ej. CLP, MXN, BRL, EUR): ")
            servicio.calcular_pago_internacional(monto, origen, destino)
        elif opcion == "3":
            usuario = servicio._http._auth.usuario_actual
            registros = servicio._base_datos.consultar_registros(usuario)
            print(f"Registros: {len(registros)}")
            for r in registros:
                print(r)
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
            print("Opción no válida.")

def _crear_contexto_ecotech():
    config = ConfiguracionSegura()
    base_datos = GestorBaseDatos(config)
    base_datos.inicializar_esquema()
    auth = GestorAutenticacion(base_datos)
    cliente_http = ClienteHTTPSeguro(auth, api_key=config.api_key(), timeout=10, max_reintentos=2)
    return auth, ServicioEcoTech(config, cliente_http, base_datos)

def menu_terminal() -> None:
    while True:
        print("\n=== ECOTECH SOLUTIONS - LOCAL ===")
        print("1. Clima")
        print("2. Pagos")
        print("3. Registros en local")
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
                password = getpass.getpass("Contraseña segura (12+, mayúscula, minúscula, número y símbolo): ")
                confirmacion = getpass.getpass("Repita la contraseña: ")
                auth.registrar_usuario(usuario, password, confirmacion)
                print("Cuenta creada correctamente en local.")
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
                if opcion in ("1", "7"):
                    proyecto = input("Ingrese el nombre del proyecto: ")
                    ciudad = input("Ingrese la ciudad y, opcionalmente, el país (ej. Santiago, Chile): ")
                    servicio.consultar_clima_proyecto(proyecto, ciudad)
                elif opcion == "2":
                    monto = input("Ingrese el monto base a pagar: ")
                    origen = input("Ingrese moneda de origen (ej. USD, EUR, CLP): ")
                    destino = input("Ingrese moneda de destino (ej. CLP, MXN, BRL, EUR): ")
                    servicio.calcular_pago_internacional(monto, origen, destino)
                elif opcion == "3":
                    registros = servicio._base_datos.consultar_registros(auth.usuario_actual)
                    print(f"Registros: {len(registros) if registros else 0}")
                    for r in (registros or []):
                        print(r)
                elif opcion == "4":
                    mostrar_historial(servicio._archivo_registros)
                elif opcion == "5":
                    auth.cambiar_contrasena()
                elif opcion == "6":
                    servicio.mostrar_paises_y_ciudades()
        except (ErrorConfiguracion, ErrorBaseDatos, RuntimeError, ValueError) as exc:
            print(f"No fue posible ejecutar la opción: {exc}")

if __name__ == "__main__":
    menu_terminal()