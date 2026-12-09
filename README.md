# EcoTech Solutions

Sistema Python para consultar clima asociado a proyectos, calcular pagos
internacionales y conservar consultas en Oracle y en un historial JSON local.
La interfaz gráfica con Flet se conecta a los servicios y validadores existentes;
no reemplaza la lógica de negocio.

## Inicio rápido

1. Crea un entorno virtual e instala las dependencias:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Copia `env.example` a `.env` y completa `ORACLE_USER`,
   `ORACLE_PASSWORD` y `ORACLE_DSN`. Los secretos se leen del entorno o de
   `.env`; este último está excluido de Git.
3. Para inicializar la cuenta `admin` en una base sin cuentas, configura
   `ECOTECH_ADMIN_PASSWORD` en `.env`. La clave inicial debe cambiarse al primer
   inicio de sesión. Para la demostración solicitada, la cuenta se llama
   `admin` y la clave inicial se establece fuera del repositorio.
4. Inicia la interfaz gráfica:

   ```powershell
   python main.py --flet
   ```

El menú de terminal sigue disponible con `python main.py --terminal` (también
es el comportamiento predeterminado si no se especifica una opción).

## Actores y flujo

- **Usuario autenticado:** consulta servicios, crea registros de consultas,
  revisa su historial y cambia su contraseña.
- **Administrador inicial (`admin`):** utiliza el mismo mecanismo de
  autenticación y almacenamiento de usuarios; la credencial inicial no se
  guarda en el código ni en este repositorio.
- **Servicios externos:** geocodificación/clima y tipos de cambio; se consumen
  mediante el cliente HTTPS existente, con timeout, reintentos limitados y
  comprobaciones de respuesta.
- **Oracle:** conserva credenciales protegidas con PBKDF2, acciones y registros.
  El historial JSON local mantiene las consultas de la instalación.

El inicio de sesión verifica usuario y contraseña contra Oracle. La cuenta
inicial marcada para cambio obligatorio no puede acceder a los módulos hasta
establecer una contraseña que cumpla la política. Los errores de conexión,
credenciales, datos y validación se notifican en la interfaz; los detalles
técnicos se registran sin escribir contraseñas en el log.

## Interfaz Flet

La presentación vive en `interfaz_flet.py`; `main.py` conserva configuración,
autenticación, validación, servicios y persistencia. Los módulos disponibles son:

- Clima y proyecto: formulario con validación reutilizada del dominio, resultado
  del servicio y persistencia de la consulta.
- Pago internacional: monto y monedas ISO, conversión con el servicio existente
  y persistencia.
- Registros Oracle e historial local: consulta y visualización de los datos
  guardados.
- Cambio de contraseña y creación de cuenta.

El sistema previo ofrece **alta y consulta** de registros, pero no operaciones
de modificación o eliminación sobre esos registros. La interfaz no presenta
acciones CRUD que no existan en la lógica actual.

## Seguridad, persistencia y errores

- No agregar `.env`, contraseñas, tokens ni claves al repositorio. Usa
  `env.example` solo como plantilla.
- La cuenta inicial se inserta solo si todavía no existe; no se restablece la
  contraseña en cada arranque. Las cuentas creadas mediante
  `ECOTECH_ADMIN_PASSWORD` deben cambiar esa clave al autenticar por primera vez.
- Las contraseñas de usuarios se almacenan como hash PBKDF2-HMAC-SHA256 con salt.
- Las consultas externas usan HTTPS, un timeout de 10 segundos y hasta dos
  reintentos; los endpoints pueden configurarse por entorno.
- El historial JSON y los registros Oracle son las fuentes persistentes; la
  interfaz solo presenta resultados.
- Los errores operacionales se muestran al usuario y se registran en
  `ecotech_errores.log` sin incluir valores secretos.

La conexión a Oracle y los servicios externos requieren configuración válida.
Las pruebas locales no reemplazan una verificación de disponibilidad de los
servicios remotos.

## Arquitectura

```text
Flet (interfaz_flet.py) ──┐
                          ├── GestorAutenticacion / ValidadorEntradas
Terminal (main.py) ───────┘             │
                                ServicioEcoTech
                                  /         \
                           Cliente HTTPS   Oracle + JSON
```

Separación de responsabilidades:

1. **Presentación:** formularios, navegación y mensajes de estado.
2. **Dominio y servicios:** autenticación, validaciones, consultas de clima y
   conversión monetaria.
3. **Persistencia e integración:** Oracle, JSON y cliente HTTPS.

## Plan de integración y verificación

1. Preparar dependencias y variables de entorno sin añadir secretos al control
   de versiones.
2. Inicializar el esquema y verificar la autenticación; la clave inicial queda
   marcada para cambio obligatorio.
3. Conectar los formularios Flet a los validadores y servicios existentes, y
   presentar resultados solo después de confirmar la persistencia.
4. Verificar inicio/cierre de sesión, validación de formularios, consultas
   externas con timeout/reintentos, lectura de Oracle e historial JSON, y
   mensajes ante fallos de conexión o datos.

## Prompts de referencia para la interfaz

1. “Integra Flet con las clases existentes de EcoTech Solutions. Mantén
   autenticación, validaciones, servicios y persistencia en sus componentes
   actuales; no dupliques reglas de negocio ni agregues operaciones que no
   existan.”
2. “Diseña una interfaz Flet con inicio de sesión vinculado al autenticador
   existente, navegación por clima/proyectos, pagos e historial. Presenta
   errores comprensibles, valida mediante los validadores del dominio y muestra
   los resultados persistidos sin almacenar datos únicamente en controles.”

## Verificaciones manuales sugeridas

1. Configura Oracle y `ECOTECH_ADMIN_PASSWORD`, inicia con la cuenta inicial y
   verifica que la interfaz requiera cambiar la clave antes de abrir módulos.
2. Consulta clima para una ciudad válida y revisa el resultado tanto en
   **Registros Oracle** como en **Historial local**.
3. Calcula un pago con dos monedas ISO diferentes y verifica el registro
   persistido.
4. Prueba entradas inválidas y una conexión Oracle/API no disponible; la
   ventana debe mantenerse abierta y mostrar un mensaje.
5. Reinicia la aplicación y verifica que los registros sigan disponibles.
