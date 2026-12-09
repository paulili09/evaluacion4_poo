import json
import os

import flet as ft

import main as dominio
from main import (
    MAX_INTENTOS,
    ErrorAutenticacion,
    ErrorBaseDatos,
    ErrorConfiguracion,
    ServicioEcoTech,
    ValidadorEntradas,
    _crear_contexto_ecotech,
)


def main(page: ft.Page) -> None:
    page.title = "EcoTech Solutions"
    page.bgcolor = ft.Colors.GREY_50
    page.padding = 24
    page.scroll = ft.ScrollMode.AUTO

    estado: dict[str, object] = {
        "auth": None,
        "servicio": None,
        "intentos": 0,
    }
    raiz = ft.Column(expand=True, scroll=ft.ScrollMode.AUTO, spacing=18)
    page.add(raiz)

    def actualizar(mensaje: str = "", error: bool = False) -> ft.Text:
        return ft.Text(
            mensaje,
            color=ft.Colors.RED_700 if error else ft.Colors.GREEN_800,
            selectable=True,
        )

    def tarjeta(titulo: str, contenido: list[ft.Control]) -> ft.Control:
        return ft.Container(
            content=ft.Column(
                [ft.Text(titulo, size=22, weight=ft.FontWeight.BOLD), *contenido],
                spacing=14,
            ),
            padding=24,
            bgcolor=ft.Colors.WHITE,
            border_radius=12,
            border=ft.Border.all(1, ft.Colors.GREY_300),
            width=720,
        )

    def mostrar_inicio(mensaje: str = "", error: bool = False) -> None:
        usuario = ft.TextField(
            label="Usuario",
            value="admin",
            autofocus=True,
            max_length=20,
        )
        password = ft.TextField(
            label="Contraseña",
            password=True,
            can_reveal_password=True,
            on_submit=lambda _: iniciar_sesion(),
        )
        estado_login = actualizar(mensaje, error)
        boton_login = ft.FilledButton(
            "Iniciar sesión",
            icon=ft.Icons.LOGIN,
            on_click=lambda _: iniciar_sesion(),
        )

        def iniciar_sesion() -> None:
            if int(estado["intentos"]) >= MAX_INTENTOS:
                estado_login.value = "Límite de intentos alcanzado. Reinicie la aplicación."
                estado_login.color = ft.Colors.RED_700
                page.update()
                return
            try:
                if estado["auth"] is None:
                    auth, servicio = _crear_contexto_ecotech()
                    estado["auth"] = auth
                    estado["servicio"] = servicio
                auth = estado["auth"]
                if not auth.autenticar(usuario.value or "", password.value or ""):
                    estado["intentos"] = int(estado["intentos"]) + 1
                    restantes = MAX_INTENTOS - int(estado["intentos"])
                    estado_login.value = (
                        "Usuario o contraseña incorrectos."
                        if restantes
                        else "Acceso bloqueado tras varios intentos. Reinicie la aplicación."
                    )
                    estado_login.color = ft.Colors.RED_700
                    boton_login.disabled = restantes == 0
                    page.update()
                    return

                estado["intentos"] = 0
                if auth.cambio_contrasena_requerido:
                    mostrar_cambio_obligatorio(password.value or "")
                else:
                    mostrar_panel()
            except (
                ErrorConfiguracion,
                ErrorBaseDatos,
                dominio.oracledb.DatabaseError,
            ) as exc:
                dominio.registrar_error("Inicio de sesión Flet", exc)
                estado_login.value = str(exc)
                estado_login.color = ft.Colors.RED_700
                page.update()

        def mostrar_registro() -> None:
            nombre = ft.TextField(label="Nuevo usuario (3 a 20 caracteres)", max_length=20)
            clave = ft.TextField(
                label="Contraseña",
                password=True,
                can_reveal_password=True,
            )
            confirmacion = ft.TextField(
                label="Confirmar contraseña",
                password=True,
                can_reveal_password=True,
            )
            mensaje_registro = actualizar()

            def registrar(_: ft.ControlEvent) -> None:
                try:
                    if estado["auth"] is None:
                        auth, servicio = _crear_contexto_ecotech()
                        estado["auth"] = auth
                        estado["servicio"] = servicio
                    estado["auth"].registrar_usuario(
                        nombre.value or "",
                        clave.value or "",
                        confirmacion.value or "",
                    )
                    mensaje_registro.value = "Cuenta creada. Ya puede iniciar sesión."
                    mensaje_registro.color = ft.Colors.GREEN_800
                except (ErrorConfiguracion, ErrorBaseDatos, ValueError) as exc:
                    mensaje_registro.value = str(exc)
                    mensaje_registro.color = ft.Colors.RED_700
                page.update()

            raiz.controls = [
                ft.Text("EcoTech Solutions", size=32, weight=ft.FontWeight.BOLD),
                tarjeta(
                    "Crear cuenta",
                    [
                        nombre,
                        clave,
                        confirmacion,
                        ft.FilledButton("Crear cuenta", on_click=registrar),
                        mensaje_registro,
                        ft.TextButton(
                            "Volver al inicio de sesión",
                            on_click=lambda _: mostrar_inicio(),
                        ),
                    ],
                ),
            ]
            page.update()

        raiz.controls = [
            ft.Text("EcoTech Solutions", size=32, weight=ft.FontWeight.BOLD),
            ft.Text("Gestión de proyectos, clima y pagos internacionales"),
            tarjeta(
                "Acceso seguro",
                [
                    usuario,
                    password,
                    boton_login,
                    estado_login,
                    ft.TextButton("Crear una cuenta", on_click=lambda _: mostrar_registro()),
                    ft.Text(
                        "La cuenta inicial se configura mediante ECOTECH_ADMIN_PASSWORD. "
                        "Una contraseña inicial débil debe cambiarse al ingresar.",
                        size=12,
                        color=ft.Colors.GREY_700,
                    ),
                ],
            ),
        ]
        page.update()

    def mostrar_cambio_obligatorio(clave_actual: str) -> None:
        nueva = ft.TextField(
            label="Nueva contraseña segura",
            password=True,
            can_reveal_password=True,
        )
        confirmacion = ft.TextField(
            label="Confirmar contraseña",
            password=True,
            can_reveal_password=True,
        )
        mensaje = actualizar(
            "Debe cambiar la contraseña inicial antes de continuar.",
            error=True,
        )

        def guardar(_: ft.ControlEvent) -> None:
            try:
                estado["auth"].cambiar_contrasena_con_valores(
                    clave_actual,
                    nueva.value or "",
                    confirmacion.value or "",
                )
                mostrar_panel()
            except (ErrorAutenticacion, ErrorBaseDatos, ValueError) as exc:
                mensaje.value = str(exc)
                mensaje.color = ft.Colors.RED_700
                page.update()

        raiz.controls = [
            ft.Text("EcoTech Solutions", size=32, weight=ft.FontWeight.BOLD),
            tarjeta(
                "Actualizar contraseña",
                [
                    ft.Text(
                        "Mínimo 12 caracteres, con mayúscula, minúscula, número y símbolo."
                    ),
                    nueva,
                    confirmacion,
                    ft.FilledButton("Guardar contraseña", on_click=guardar),
                    mensaje,
                ],
            ),
        ]
        page.update()

    def mostrar_panel() -> None:
        servicio: ServicioEcoTech = estado["servicio"]
        contenido = ft.Column(expand=True, spacing=16, scroll=ft.ScrollMode.AUTO)
        usuario = servicio._http._auth.usuario_actual or ""

        def renderizar(titulo: str, controles: list[ft.Control]) -> None:
            contenido.controls = [ft.Text(titulo, size=26, weight=ft.FontWeight.BOLD), *controles]
            page.update()

        def formulario_clima() -> None:
            proyecto = ft.TextField(label="Nombre del proyecto", max_length=100)
            ciudad = ft.TextField(
                label="Ciudad y país opcional (ej. Santiago, Chile)",
                max_length=120,
            )
            resultado = actualizar()

            def consultar(_: ft.ControlEvent) -> None:
                try:
                    ValidadorEntradas.validar_proyecto(proyecto.value or "")
                    partes = (ciudad.value or "").split(",")
                    if len(partes) > 2:
                        raise ValueError(
                            "Ingrese la ciudad y, opcionalmente, el país separados por una coma."
                        )
                    ValidadorEntradas.validar_ciudad(partes[0])
                    if len(partes) == 2:
                        ValidadorEntradas.validar_ciudad(partes[1])
                    datos = servicio.consultar_clima_proyecto(
                        proyecto.value or "",
                        ciudad.value or "",
                    )
                    if datos is None:
                        resultado.value = servicio.ultimo_error or (
                            "No se pudo completar la consulta; revise la ubicación y la conexión."
                        )
                        resultado.color = ft.Colors.RED_700
                    else:
                        resultado.value = (
                            f"Proyecto: {datos['proyecto']}\n"
                            f"Ubicación: {datos['ciudad']}\n"
                            f"Clima: {datos['temperatura_c']} °C, "
                            f"{datos['humedad_pct']}% humedad, {datos['estado_climatico']}\n"
                            f"Recomendación: {datos['recomendacion_operativa']}\n"
                            f"Guardado en historial local y Oracle."
                        )
                        resultado.color = ft.Colors.GREEN_800
                except ValueError as exc:
                    resultado.value = str(exc)
                    resultado.color = ft.Colors.RED_700
                page.update()

            renderizar(
                "Clima y proyecto",
                [
                    ft.Text(
                        "Consulta meteorológica usada para planificación; "
                        "el resultado se guarda en el historial y en Oracle."
                    ),
                    proyecto,
                    ciudad,
                    ft.FilledButton("Consultar y guardar", icon=ft.Icons.CLOUD, on_click=consultar),
                    resultado,
                ],
            )

        def formulario_pago() -> None:
            monto = ft.TextField(label="Monto", keyboard_type=ft.KeyboardType.NUMBER)
            origen = ft.TextField(label="Moneda origen (ISO, ej. USD)", max_length=3)
            destino = ft.TextField(label="Moneda destino (ISO, ej. CLP)", max_length=3)
            resultado = actualizar()

            def calcular(_: ft.ControlEvent) -> None:
                try:
                    ValidadorEntradas.validar_monto(monto.value or "")
                    ValidadorEntradas.validar_moneda(origen.value or "")
                    ValidadorEntradas.validar_moneda(destino.value or "")
                    datos = servicio.calcular_pago_internacional(
                        monto.value or "",
                        origen.value or "",
                        destino.value or "",
                    )
                    if datos is None:
                        resultado.value = servicio.ultimo_error or (
                            "No se pudo obtener el tipo de cambio; revise la conexión."
                        )
                        resultado.color = ft.Colors.RED_700
                    else:
                        resultado.value = (
                            f"{datos['monto_base']} {datos['moneda_origen']} = "
                            f"{datos['total_a_pagar']} {datos['moneda_destino']}\n"
                            f"Tasa: {datos['tasa_cambio']}\n"
                            "La operación quedó guardada en el historial y en Oracle."
                        )
                        resultado.color = ft.Colors.GREEN_800
                except ValueError as exc:
                    resultado.value = str(exc)
                    resultado.color = ft.Colors.RED_700
                page.update()

            renderizar(
                "Pago internacional",
                [
                    ft.Text("El tipo de cambio se consulta al servicio externo configurado."),
                    monto,
                    ft.Row([origen, destino], wrap=True),
                    ft.FilledButton(
                        "Calcular y guardar",
                        icon=ft.Icons.CURRENCY_EXCHANGE,
                        on_click=calcular,
                    ),
                    resultado,
                ],
            )

        def mostrar_registros_oracle() -> None:
            try:
                registros = servicio._base_datos.consultar_registros(usuario, limite=50)
                elementos: list[ft.Control] = []
                for registro in registros:
                    (
                        identificador,
                        fecha,
                        _,
                        _,
                        _,
                        tipo,
                        proyecto,
                        ciudad,
                        temperatura,
                        _,
                        estado_climatico,
                        origen,
                        destino,
                        monto,
                        tasa,
                        total,
                    ) = registro
                    if tipo == "CLIMA_PROYECTO":
                        detalle = (
                            f"{proyecto or 'Proyecto'} · {ciudad or 'Ubicación no disponible'} · "
                            f"{temperatura if temperatura is not None else 'N/A'} °C · "
                            f"{estado_climatico or 'Sin estado'}"
                        )
                    else:
                        detalle = (
                            f"{monto or 'N/A'} {origen or ''} → "
                            f"{total or 'N/A'} {destino or ''} · tasa {tasa or 'N/A'}"
                        )
                    elementos.append(
                        ft.ListTile(
                            title=ft.Text(detalle),
                            subtitle=ft.Text(f"#{identificador} · {fecha} · {tipo}"),
                        )
                    )
                if not elementos:
                    elementos.append(ft.Text("No hay registros persistidos para este usuario."))
                renderizar(
                    "Registros en Oracle",
                    [
                        ft.Text("Consultas persistidas en Oracle; se muestran hasta 50."),
                        ft.FilledButton(
                            "Actualizar",
                            icon=ft.Icons.REFRESH,
                            on_click=lambda _: mostrar_registros_oracle(),
                        ),
                        *elementos,
                    ],
                )
            except (ErrorBaseDatos, dominio.oracledb.DatabaseError) as exc:
                mostrar_error_modulo("Registros Oracle", exc)

        def mostrar_historial() -> None:
            try:
                ruta = servicio._archivo_registros
                if not os.path.exists(ruta):
                    elementos = [ft.Text("Aún no existen registros guardados.")]
                else:
                    with open(ruta, "r", encoding="utf-8") as archivo:
                        datos = json.load(archivo)
                    if not isinstance(datos, list):
                        raise ValueError("El historial no tiene el formato esperado.")
                    elementos = [
                        ft.ListTile(
                            title=ft.Text(dominio._formatear_resumen_registro(item))
                        )
                        for item in reversed(datos[-50:])
                        if isinstance(item, dict)
                    ]
                    if not elementos:
                        elementos = [ft.Text("El historial está vacío.")]
                renderizar("Historial local", elementos)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                mostrar_error_modulo("Historial local", exc)

        def formulario_contrasena() -> None:
            actual = ft.TextField(
                label="Contraseña actual",
                password=True,
                can_reveal_password=True,
            )
            nueva = ft.TextField(
                label="Nueva contraseña",
                password=True,
                can_reveal_password=True,
            )
            confirmar = ft.TextField(
                label="Confirmar contraseña",
                password=True,
                can_reveal_password=True,
            )
            resultado = actualizar()

            def guardar(_: ft.ControlEvent) -> None:
                try:
                    servicio._http._auth.cambiar_contrasena_con_valores(
                        actual.value or "",
                        nueva.value or "",
                        confirmar.value or "",
                    )
                    resultado.value = "Contraseña actualizada correctamente."
                    resultado.color = ft.Colors.GREEN_800
                    actual.value = ""
                    nueva.value = ""
                    confirmar.value = ""
                except (ErrorAutenticacion, ErrorBaseDatos, ValueError) as exc:
                    resultado.value = str(exc)
                    resultado.color = ft.Colors.RED_700
                page.update()

            renderizar(
                "Cambiar contraseña",
                [
                    ft.Text(
                        "Mínimo 12 caracteres, con mayúscula, minúscula, número y símbolo."
                    ),
                    actual,
                    nueva,
                    confirmar,
                    ft.FilledButton("Actualizar contraseña", on_click=guardar),
                    resultado,
                ],
            )

        def mostrar_error_modulo(titulo: str, exc: Exception) -> None:
            dominio.registrar_error(titulo, exc)
            renderizar(
                titulo,
                [
                    ft.Text(
                        str(exc),
                        color=ft.Colors.RED_700,
                        selectable=True,
                    )
                ],
            )

        opciones = [
            ("Clima / proyecto", ft.Icons.CLOUD, formulario_clima),
            ("Pago internacional", ft.Icons.CURRENCY_EXCHANGE, formulario_pago),
            ("Registros Oracle", ft.Icons.STORAGE, mostrar_registros_oracle),
            ("Historial local", ft.Icons.HISTORY, mostrar_historial),
            ("Cambiar contraseña", ft.Icons.LOCK, formulario_contrasena),
        ]
        navegacion = ft.Column(
            [
                ft.Text("Módulos", weight=ft.FontWeight.BOLD),
                *[
                    ft.TextButton(
                        label,
                        icon=icono,
                        on_click=lambda _, callback=callback: callback(),
                    )
                    for label, icono, callback in opciones
                ],
                ft.Divider(),
                ft.TextButton(
                    "Cerrar sesión",
                    icon=ft.Icons.LOGOUT,
                    on_click=lambda _: cerrar_sesion(),
                ),
            ],
            width=220,
        )

        def cerrar_sesion() -> None:
            auth = estado["auth"]
            auth._autenticado = False
            auth._usuario = None
            estado["auth"] = None
            estado["servicio"] = None
            estado["intentos"] = 0
            mostrar_inicio()

        raiz.controls = [
            ft.Row(
                [
                    ft.Text("EcoTech Solutions", size=28, weight=ft.FontWeight.BOLD),
                    ft.Text(f"Sesión: {usuario}"),
                ],
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            ),
            ft.Divider(),
            ft.Row(
                [navegacion, ft.VerticalDivider(width=1), contenido],
                vertical_alignment=ft.CrossAxisAlignment.START,
                expand=True,
            ),
        ]
        formulario_clima()
        page.update()

    mostrar_inicio()


if __name__ == "__main__":
    ft.run(main)
