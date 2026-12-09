# EcoTech Solutions: menú de terminal

Ejecuta el menú con:

```powershell
python main.py --terminal
```

El menú conserva clima, pagos, registros Oracle, historial, cambio de contraseña, países/ciudades y registro de proyectos. La opción **9. Abrir app** abre el menú completo de operaciones en la terminal y **10. Crear cuenta** solicita los datos y registra la cuenta en Oracle.

Configura `ORACLE_USER`, `ORACLE_PASSWORD` y `ORACLE_DSN` en `.env` o en las variables de entorno. La contraseña requiere al menos 12 caracteres, mayúscula, minúscula, número y símbolo.

La conexión a Oracle y los servicios externos necesitan configuración válida; no se han probado contra servicios reales.
