# IMPORTACIONES
# Librerías estándar, interfaz gráfica (tkinter), conexión a MySQL y cifrado (bcrypt).
import os
import sys
import json
import shutil
import subprocess
import time
import hashlib
import secrets
import csv
import re
import unicodedata
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
from datetime import datetime, timedelta

import mysql.connector
from mysql.connector import Error

try:
    # bcrypt es obligatorio: si falta, el programa se cierra indicando cómo instalarlo.
    import bcrypt
except ImportError:
    sys.exit("Falta la librería bcrypt. Instálala con:  pip install bcrypt")

# Librerías opcionales (solo mejoras visuales; el sistema funciona sin ellas)
try:
    import numpy as np
except ImportError:
    np = None
try:
    import openpyxl
    import openpyxl.utils
except ImportError:
    openpyxl = None
try:
    from PIL import Image, ImageTk
except ImportError:
    Image = ImageTk = None
try:
    import cv2          # reproducción de video dentro del programa
except ImportError:
    cv2 = None

# ============================================================
# ECOALERTA BOLIVIA
# Base de datos: ecoalerta_bolivia_v2
# ============================================================

# COLORES DE LA INTERFAZ (paleta verde ecológica usada en todas las pantallas)
VERDE = "#1B5E20"
VERDE_OSCURO = "#0F3D14"
VERDE_CLARO = "#E8F5E9"
FONDO = "#F4F6F4"
BLANCO = "#FFFFFF"
ROJO = "#B71C1C"
AZUL = "#1565C0"

# CONFIGURACIÓN DE LA BASE DE DATOS MySQL
# Se puede cambiar en tiempo de ejecución desde la pantalla «Conexión MySQL» del Administrador.
DB_CONFIG = {
    "host": "127.0.0.1",
    "port": 3306,
    "user": "root",
    "password": "12345",
    "database": "ecoalerta_bolivia_v2",
    "connection_timeout": 5
}

# Carpeta local donde se copian las evidencias (fotos, videos, PDF) de cada denuncia.
CARPETA_EVIDENCIAS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "evidencias"
)
os.makedirs(CARPETA_EVIDENCIAS, exist_ok=True)

# CATÁLOGOS Y ROLES DEL SISTEMA
# CATEGORIAS: lista de respaldo si no hay conexión con la BD.
CATEGORIAS = [
    "Incendios forestales",
    "Deforestación y tala ilegal",
    "Caza ilegal",
    "Tráfico de fauna silvestre",
    "Contaminación de ríos",
    "Destrucción de hábitats",
    "Minería ilegal"
]

# ESTADOS: ciclo de vida de una denuncia. ESTADOS_EDICION: estados de una solicitud de edición.
# ROLES_SISTEMA: todos los perfiles. ROLES_STAFF: perfiles internos (equipo administrativo).
ESTADOS = ["Recibida", "En revisión", "Derivada", "Concluido"]
ESTADOS_EDICION = ["Pendiente", "Aprobada", "Rechazada"]
ROLES_SISTEMA = ["Usuario", "Administrador", "Supervisor", "Analista"]
ROLES_STAFF = ["Administrador", "Supervisor", "Analista"]

# Correos opcionales que siempre actúan como Administrador General;
# si está vacío, se considera Admin General al primer 'Administrador' registrado (menor id).
ADMINS_GENERALES_CORREO = set()

# Seguridad del login / recuperación (se controla en memoria, no toca la BD)
MAX_INTENTOS = 5
MINUTOS_BLOQUEO = 5
PATRON_CORREO = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

# ============================================================
# CONTRASEÑAS: BCRYPT
# (los hashes antiguos pbkdf2_sha256 se siguen aceptando solo para
#  iniciar sesión y se convierten a bcrypt automáticamente)
# ============================================================

BCRYPT_COSTO = 12
MAX_BYTES_PASSWORD = 72   # límite propio de bcrypt


# Genera el hash bcrypt de una contraseña (máximo 72 bytes).
def generar_hash(password):
    datos = password.encode("utf-8")
    if len(datos) > MAX_BYTES_PASSWORD:
        raise ValueError("La contraseña no puede superar 72 bytes.")
    return bcrypt.hashpw(datos, bcrypt.gensalt(BCRYPT_COSTO)).decode("utf-8")


# Indica si un hash guardado ya está en formato bcrypt.
def es_hash_bcrypt(almacenado):
    return str(almacenado or "").startswith(("$2a$", "$2b$", "$2y$"))


# Compara una contraseña con su hash (bcrypt o pbkdf2 antiguo). Devuelve True/False.
def verificar_password(password, almacenado):
    try:
        if es_hash_bcrypt(almacenado):
            return bcrypt.checkpw(
                password.encode("utf-8"), almacenado.encode("utf-8")
            )

        algoritmo, iteraciones, salt, esperado = almacenado.split("$")
        if algoritmo != "pbkdf2_sha256":
            return False
        calculado = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            int(iteraciones)
        ).hex()
        return secrets.compare_digest(calculado, esperado)
    except (ValueError, TypeError, AttributeError):
        return False


# Normaliza texto (minúsculas, sin tildes) para comparar nombres en la recuperación de contraseña.
def normalizar_texto(texto):
    """Minúsculas, sin tildes y sin espacios repetidos (para comparar nombres)."""
    texto = unicodedata.normalize("NFD", str(texto or ""))
    texto = "".join(c for c in texto if unicodedata.category(c) != "Mn")
    return " ".join(texto.casefold().split())


# ============================================================
# CONEXIÓN MYSQL
# ============================================================

# Abre una conexión nueva a MySQL con los datos de DB_CONFIG.
def conectar_db():
    return mysql.connector.connect(**DB_CONFIG)


# Ejecuta un SELECT y devuelve una fila (uno=True) o todas las filas como diccionarios.
def consultar(sql, parametros=(), uno=False):
    conexion = conectar_db()
    cursor = None
    try:
        cursor = conexion.cursor(dictionary=True)
        cursor.execute(sql, parametros)
        resultado = cursor.fetchone() if uno else cursor.fetchall()
        return resultado
    finally:
        if cursor:
            cursor.close()
        conexion.close()


# Ejecuta INSERT/UPDATE/DELETE con commit (y rollback si falla). Devuelve el último id insertado.
def ejecutar(sql, parametros=()):
    conexion = conectar_db()
    cursor = None
    try:
        cursor = conexion.cursor()
        cursor.execute(sql, parametros)
        conexion.commit()
        return cursor.lastrowid
    except Exception:
        conexion.rollback()
        raise
    finally:
        if cursor:
            cursor.close()
        conexion.close()


# ============================================================
# CAPA DE CONSULTAS (TODA lectura/escritura a MySQL vive aquí)
# Solo usa tablas y columnas que YA existen en proyecto.sql:
# no crea, altera ni elimina nada del esquema.
# ============================================================

# CLASE SQL: contiene todas las sentencias SQL del sistema agrupadas por tema.
class SQL:
    """Todas las sentencias SQL del sistema, en un solo lugar."""

    # --- Usuarios / sesión ---
    LOGIN = (
        "SELECT * FROM usuarios WHERE correo=%s AND activo=1"
    )
    ACTUALIZAR_HASH = (
        "UPDATE usuarios SET password_hash=%s WHERE id=%s"
    )
    CREAR_USUARIO = (
        "INSERT INTO usuarios "
        "(nombre,apellido,ci,correo,password_hash,rol) "
        "VALUES (%s,%s,%s,%s,%s,%s)"
    )
    USUARIO_RECUPERACION = (
        "SELECT id, nombre, apellido, ci, correo, creado_en "
        "FROM usuarios "
        "WHERE correo=%s AND rol='Usuario' AND activo=1"
    )
    CAMBIAR_PASSWORD_CIUDADANO = (
        "UPDATE usuarios SET password_hash=%s "
        "WHERE id=%s AND rol='Usuario'"
    )
    LISTA_USUARIOS = (
        "SELECT id,nombre,apellido,ci,correo,rol,activo,creado_en,actualizado_en "
        "FROM usuarios ORDER BY id DESC"
    )
    USUARIOS_CIUDADANOS = (
        "SELECT id,nombre,apellido,ci,correo,rol,activo,creado_en,actualizado_en "
        "FROM usuarios WHERE rol='Usuario' ORDER BY id DESC"
    )
    USUARIOS_ADMIN_EQUIPO = (
        "SELECT id,nombre,apellido,ci,correo,rol,activo,creado_en,actualizado_en "
        "FROM usuarios WHERE rol IN ('Administrador','Supervisor','Analista') "
        "ORDER BY FIELD(rol,'Administrador','Supervisor','Analista'), id ASC"
    )
    PRIMER_ADMIN_ID = (
        "SELECT id FROM usuarios WHERE rol='Administrador' ORDER BY id ASC LIMIT 1"
    )
    EDITAR_USUARIO = (
        "UPDATE usuarios "
        "SET nombre=%s, apellido=%s, ci=%s, correo=%s, rol=%s, activo=%s "
        "WHERE id=%s"
    )
    CAMBIAR_ESTADO_USUARIO = (
        "UPDATE usuarios SET activo=%s WHERE id=%s"
    )

    # --- Catálogos ---
    DEPARTAMENTOS = "SELECT id,nombre FROM departamentos ORDER BY nombre"
    PROVINCIAS_DE = (
        "SELECT id,nombre FROM provincias "
        "WHERE departamento_id=%s ORDER BY nombre"
    )
    PROVINCIAS_TODAS = (
        "SELECT d.nombre AS dep, p.nombre AS prov FROM provincias p "
        "JOIN departamentos d ON d.id=p.departamento_id "
        "ORDER BY p.nombre"
    )
    PROVINCIA_ID = (
        "SELECT id FROM provincias WHERE departamento_id=%s AND nombre=%s"
    )
    CATEGORIAS = "SELECT id,nombre FROM categorias ORDER BY id"
    CATEGORIA_ID = "SELECT id FROM categorias WHERE nombre=%s"

    # --- Denuncias ---
    DENUNCIAS = """
        SELECT d.id, u.correo, c.nombre AS categoria,
               dep.nombre AS departamento, p.nombre AS provincia,
               d.comunidad, d.descripcion, d.estado,
               d.observaciones, d.creado_en, d.actualizado_en
        FROM denuncias d
        JOIN usuarios u ON u.id=d.usuario_id
        JOIN categorias c ON c.id=d.categoria_id
        JOIN departamentos dep ON dep.id=d.departamento_id
        JOIN provincias p ON p.id=d.provincia_id
    """
    DENUNCIAS_ORDEN = " ORDER BY d.creado_en DESC, d.id DESC"
    DENUNCIAS_DE_USUARIO = " WHERE d.usuario_id=%s "
    DENUNCIAS_SELECTOR = (
        "SELECT id,descripcion,creado_en FROM denuncias "
        "WHERE usuario_id=%s ORDER BY id DESC"
    )
    ESTADO_DENUNCIA = "SELECT estado FROM denuncias WHERE id=%s"
    CREAR_DENUNCIA = (
        "INSERT INTO denuncias "
        "(usuario_id,categoria_id,departamento_id,provincia_id,"
        "comunidad,descripcion,estado) "
        "VALUES (%s,%s,%s,%s,%s,%s,'Recibida')"
    )
    CREAR_EVIDENCIA = (
        "INSERT INTO evidencias "
        "(denuncia_id,nombre_archivo,ruta_archivo,tipo_archivo,tamano) "
        "VALUES (%s,%s,%s,%s,%s)"
    )
    ACTUALIZAR_ESTADO = (
        "UPDATE denuncias SET estado=%s,observaciones=%s WHERE id=%s"
    )
    CREAR_HISTORIAL = (
        "INSERT INTO historial_denuncias "
        "(denuncia_id,usuario_id,estado_anterior,estado_nuevo,observacion) "
        "VALUES (%s,%s,%s,%s,%s)"
    )

    # --- Detalle de una denuncia (vista del administrador/supervisor) ---
    DETALLE_DENUNCIA = """
        SELECT d.id, d.usuario_id, d.comunidad, d.descripcion, d.estado,
               d.observaciones, d.creado_en, d.actualizado_en,
               u.nombre, u.apellido, u.correo, u.ci,
               c.nombre AS categoria, dep.nombre AS departamento,
               p.nombre AS provincia,
               (SELECT COUNT(*) FROM denuncias x
                 WHERE x.usuario_id=d.usuario_id) AS total_ciudadano
        FROM denuncias d
        JOIN usuarios u ON u.id=d.usuario_id
        JOIN categorias c ON c.id=d.categoria_id
        JOIN departamentos dep ON dep.id=d.departamento_id
        JOIN provincias p ON p.id=d.provincia_id
        WHERE d.id=%s
    """
    EVIDENCIAS_DE = (
        "SELECT id,nombre_archivo,ruta_archivo,tipo_archivo,tamano,creado_en "
        "FROM evidencias WHERE denuncia_id=%s ORDER BY id"
    )
    HISTORIAL_DE = """
        SELECT h.id, h.creado_en, u.nombre, u.apellido, u.rol,
               h.estado_anterior, h.estado_nuevo, h.observacion
        FROM historial_denuncias h
        JOIN usuarios u ON u.id=h.usuario_id
        WHERE h.denuncia_id=%s
        ORDER BY h.creado_en DESC, h.id DESC
    """
    SOLICITUDES_DE_DENUNCIA = """
        SELECT s.id, s.motivo, s.estado, s.creado_en, s.resuelto_en,
               s.observacion_resolucion,
               r.nombre AS resp_nombre, r.apellido AS resp_apellido
        FROM solicitudes_edicion s
        LEFT JOIN usuarios r ON r.id=s.resuelto_por
        WHERE s.denuncia_id=%s
        ORDER BY s.creado_en DESC, s.id DESC
    """

    # --- Solicitudes de edición ---
    CREAR_SOLICITUD = (
        "INSERT INTO solicitudes_edicion "
        "(denuncia_id,usuario_id,motivo,cambios_solicitados) "
        "VALUES (%s,%s,%s,%s)"
    )
    SOLICITUDES_DE_USUARIO = (
        "SELECT id,denuncia_id,motivo,estado,creado_en "
        "FROM solicitudes_edicion WHERE usuario_id=%s "
        "ORDER BY creado_en DESC"
    )
    SOLICITUDES_TODAS = """
        SELECT s.id,s.denuncia_id,u.correo,s.motivo,
               s.estado,s.creado_en,
               (SELECT c.nombre FROM denuncias d
                JOIN categorias c ON c.id=d.categoria_id
                WHERE d.id=s.denuncia_id) AS categoria
        FROM solicitudes_edicion s
        JOIN usuarios u ON u.id=s.usuario_id
        ORDER BY s.creado_en DESC
    """
    ESTADO_SOLICITUD = "SELECT estado FROM solicitudes_edicion WHERE id=%s"
    RESOLVER_SOLICITUD = """
        UPDATE solicitudes_edicion
        SET estado=%s,resuelto_por=%s,
            observacion_resolucion=%s,resuelto_en=NOW()
        WHERE id=%s AND estado='Pendiente'
    """

    # --- Paneles generales / resúmenes ---
    RESUMEN_DENUNCIAS = (
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(estado IN ('Recibida','En revisión')),0) AS en_atencion, "
        "COALESCE(SUM(estado='Concluido'),0) AS concluidas "
        "FROM denuncias"
    )
    RESUMEN_USUARIOS = (
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(rol='Usuario'),0) AS ciudadanos, "
        "COALESCE(SUM(rol IN ('Administrador','Supervisor','Analista')),0) AS equipo "
        "FROM usuarios"
    )
    TOTAL_EVIDENCIAS = "SELECT COUNT(*) AS total FROM evidencias"
    RESUMEN_SOLICITUDES = (
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(estado='Pendiente'),0) AS pendientes "
        "FROM solicitudes_edicion"
    )
    CONTEO_POR_ESTADO = (
        "SELECT estado, COUNT(*) AS total FROM denuncias GROUP BY estado"
    )
    TOP_CATEGORIAS = (
        "SELECT c.nombre AS nombre, COUNT(*) AS total "
        "FROM denuncias d JOIN categorias c ON c.id=d.categoria_id "
        "GROUP BY c.id, c.nombre ORDER BY total DESC, c.nombre LIMIT %s"
    )
    TOP_DEPARTAMENTOS = (
        "SELECT dep.nombre AS nombre, COUNT(*) AS total "
        "FROM denuncias d JOIN departamentos dep ON dep.id=d.departamento_id "
        "GROUP BY dep.id, dep.nombre ORDER BY total DESC, dep.nombre LIMIT %s"
    )
    ULTIMAS_DENUNCIAS = """
        SELECT d.id, d.creado_en, c.nombre AS categoria,
               dep.nombre AS departamento, d.estado
        FROM denuncias d
        JOIN categorias c ON c.id=d.categoria_id
        JOIN departamentos dep ON dep.id=d.departamento_id
        ORDER BY d.creado_en DESC, d.id DESC
        LIMIT %s
    """


# CLASE DATOS: funciones de acceso a datos; cada una ejecuta una sentencia de la clase SQL.
class Datos:
    """Funciones de acceso a datos: cada una usa una consulta de SQL."""

    # --- Usuarios ---
    @staticmethod
    def usuario_login(correo):
        return consultar(SQL.LOGIN, (correo,), uno=True)

    @staticmethod
    def actualizar_hash(usuario_id, nuevo_hash):
        ejecutar(SQL.ACTUALIZAR_HASH, (nuevo_hash, usuario_id))

    @staticmethod
    def crear_usuario(nombre, apellido, ci, correo, hash_pw, rol):
        return ejecutar(
            SQL.CREAR_USUARIO, (nombre, apellido, ci, correo, hash_pw, rol)
        )

    @staticmethod
    def usuario_recuperacion(correo):
        return consultar(SQL.USUARIO_RECUPERACION, (correo,), uno=True)

    @staticmethod
    def cambiar_password_ciudadano(usuario_id, hash_pw):
        ejecutar(SQL.CAMBIAR_PASSWORD_CIUDADANO, (hash_pw, usuario_id))

    @staticmethod
    def usuarios():
        return consultar(SQL.LISTA_USUARIOS)

    @staticmethod
    def usuarios_ciudadanos():
        return consultar(SQL.USUARIOS_CIUDADANOS)

    @staticmethod
    def usuarios_admin_equipo():
        return consultar(SQL.USUARIOS_ADMIN_EQUIPO)

    @staticmethod
    def primer_admin_id():
        fila = consultar(SQL.PRIMER_ADMIN_ID, uno=True)
        return fila["id"] if fila else None

    @staticmethod
    def editar_usuario(usuario_id, nombre, apellido, ci, correo, rol, activo):
        ejecutar(
            SQL.EDITAR_USUARIO,
            (nombre, apellido, ci, correo, rol, int(bool(activo)), usuario_id)
        )

    @staticmethod
    def cambiar_estado_usuario(usuario_id, activo):
        ejecutar(SQL.CAMBIAR_ESTADO_USUARIO, (int(bool(activo)), usuario_id))

    # --- Catálogos ---
    @staticmethod
    def departamentos():
        return consultar(SQL.DEPARTAMENTOS)

    @staticmethod
    def provincias(departamento_id):
        return consultar(SQL.PROVINCIAS_DE, (departamento_id,))

    @staticmethod
    def provincias_por_departamento():
        """{departamento: [provincias]} para los filtros del buscador."""
        resultado = {}
        for r in consultar(SQL.PROVINCIAS_TODAS):
            resultado.setdefault(r["dep"], []).append(r["prov"])
        return resultado

    @staticmethod
    def provincia_id(departamento_id, nombre):
        return consultar(SQL.PROVINCIA_ID, (departamento_id, nombre), uno=True)

    @staticmethod
    def categorias():
        return consultar(SQL.CATEGORIAS)

    @staticmethod
    def categoria_id(nombre):
        return consultar(SQL.CATEGORIA_ID, (nombre,), uno=True)

    # --- Denuncias ---
    @staticmethod
    def denuncias(usuario_id=None):
        if usuario_id is not None:
            return consultar(
                SQL.DENUNCIAS + SQL.DENUNCIAS_DE_USUARIO + SQL.DENUNCIAS_ORDEN,
                (usuario_id,)
            )
        return consultar(SQL.DENUNCIAS + SQL.DENUNCIAS_ORDEN)

    @staticmethod
    def denuncias_de_usuario(usuario_id):
        return consultar(SQL.DENUNCIAS_SELECTOR, (usuario_id,))

    @staticmethod
    def estado_denuncia(denuncia_id):
        return consultar(SQL.ESTADO_DENUNCIA, (denuncia_id,), uno=True)

    @staticmethod
    def crear_denuncia(usuario_id, categoria_id, departamento_id,
                       provincia_id, comunidad, descripcion, archivos):
        """Inserta la denuncia y sus evidencias en una sola transacción."""
        conexion = conectar_db()
        cursor = None
        copiados = []
        try:
            cursor = conexion.cursor()
            cursor.execute(SQL.CREAR_DENUNCIA, (
                usuario_id, categoria_id, departamento_id,
                provincia_id, comunidad, descripcion
            ))
            denuncia_id = cursor.lastrowid

            for archivo in archivos:
                nombre = os.path.basename(archivo)
                destino = os.path.join(
                    CARPETA_EVIDENCIAS,
                    f"denuncia_{denuncia_id}_{secrets.token_hex(4)}_{nombre}"
                )
                shutil.copy2(archivo, destino)
                copiados.append(destino)
                cursor.execute(SQL.CREAR_EVIDENCIA, (
                    denuncia_id, nombre, destino,
                    os.path.splitext(nombre)[1].lower(),
                    os.path.getsize(destino)
                ))

            conexion.commit()
            return denuncia_id
        except Exception:
            conexion.rollback()
            for ruta in copiados:      # no dejar archivos huérfanos
                try:
                    os.remove(ruta)
                except OSError:
                    pass
            raise
        finally:
            if cursor:
                cursor.close()
            conexion.close()

    @staticmethod
    def cambiar_estado_denuncia(denuncia_id, usuario_id, anterior,
                                nuevo, observacion):
        """Actualiza el estado y registra el historial (misma transacción)."""
        conexion = conectar_db()
        cursor = None
        try:
            cursor = conexion.cursor()
            cursor.execute(
                SQL.ACTUALIZAR_ESTADO, (nuevo, observacion, denuncia_id)
            )
            cursor.execute(SQL.CREAR_HISTORIAL, (
                denuncia_id, usuario_id, anterior, nuevo, observacion
            ))
            conexion.commit()
        except Exception:
            conexion.rollback()
            raise
        finally:
            if cursor:
                cursor.close()
            conexion.close()

    # --- Detalle de denuncia ---
    @staticmethod
    def detalle_denuncia(denuncia_id):
        return consultar(SQL.DETALLE_DENUNCIA, (denuncia_id,), uno=True)

    @staticmethod
    def evidencias(denuncia_id):
        return consultar(SQL.EVIDENCIAS_DE, (denuncia_id,))

    @staticmethod
    def historial(denuncia_id):
        return consultar(SQL.HISTORIAL_DE, (denuncia_id,))

    @staticmethod
    def solicitudes_de_denuncia(denuncia_id):
        return consultar(SQL.SOLICITUDES_DE_DENUNCIA, (denuncia_id,))

    # --- Solicitudes de edición ---
    @staticmethod
    def crear_solicitud(denuncia_id, usuario_id, texto):
        return ejecutar(SQL.CREAR_SOLICITUD, (
            denuncia_id, usuario_id, texto,
            json.dumps({"solicitud": texto}, ensure_ascii=False)
        ))

    @staticmethod
    def solicitudes_de_usuario(usuario_id):
        return consultar(SQL.SOLICITUDES_DE_USUARIO, (usuario_id,))

    @staticmethod
    def solicitudes_todas():
        return consultar(SQL.SOLICITUDES_TODAS)

    @staticmethod
    def estado_solicitud(solicitud_id):
        return consultar(SQL.ESTADO_SOLICITUD, (solicitud_id,), uno=True)

    @staticmethod
    def resolver_solicitud(solicitud_id, decision, resuelto_por, observacion):
        ejecutar(SQL.RESOLVER_SOLICITUD, (
            decision, resuelto_por, observacion or "", solicitud_id
        ))

    # --- Paneles generales ---
    @staticmethod
    def resumen_denuncias(usuario_id=None):
        """Totales de denuncias (de un ciudadano o de toda la plataforma)."""
        if usuario_id is not None:
            fila = consultar(
                SQL.RESUMEN_DENUNCIAS + " WHERE usuario_id=%s",
                (usuario_id,), uno=True
            )
        else:
            fila = consultar(SQL.RESUMEN_DENUNCIAS, uno=True)
        fila = fila or {}
        return {k: int(fila.get(k) or 0)
                for k in ("total", "en_atencion", "concluidas")}

    @staticmethod
    def resumen_plataforma():
        usuarios = consultar(SQL.RESUMEN_USUARIOS, uno=True) or {}
        evid = consultar(SQL.TOTAL_EVIDENCIAS, uno=True) or {}
        sol = consultar(SQL.RESUMEN_SOLICITUDES, uno=True) or {}
        def n(d, k):
            return int(d.get(k) or 0)
        return {
            "ciudadanos": n(usuarios, "ciudadanos"),
            "equipo": n(usuarios, "equipo"),
            "evidencias": n(evid, "total"),
            "solicitudes": n(sol, "total"),
            "pendientes": n(sol, "pendientes"),
        }

    @staticmethod
    def conteo_por_estado():
        return {r["estado"]: int(r["total"])
                for r in consultar(SQL.CONTEO_POR_ESTADO)}

    @staticmethod
    def top_categorias(limite=5):
        return consultar(SQL.TOP_CATEGORIAS, (limite,))

    @staticmethod
    def top_departamentos(limite=5):
        return consultar(SQL.TOP_DEPARTAMENTOS, (limite,))

    @staticmethod
    def ultimas_denuncias(limite=5):
        return consultar(SQL.ULTIMAS_DENUNCIAS, (limite,))


# ============================================================
# AYUDAS DE FORMATO Y ARCHIVOS
# ============================================================

# AYUDAS DE FORMATO: colores por estado de denuncia y extensiones de archivo reconocidas.
COLORES_ESTADO = {            # estado: (fondo, texto)
    "Recibida": ("#E3F2FD", "#1565C0"),
    "En revisión": ("#FFF8E1", "#EF6C00"),
    "Derivada": ("#F3E5F5", "#6A1B9A"),
    "Concluido": ("#E8F5E9", "#1B5E20"),
}
EXT_IMAGEN = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp")
EXT_VIDEO = (".mp4", ".avi", ".mov", ".mkv", ".wmv", ".3gp", ".webm", ".m4v")


# Da formato DD/MM/AAAA HH:MM a una fecha.
def fmt_fecha(v):
    if v is None or v == "":
        return "—"
    if isinstance(v, datetime):
        return v.strftime("%d/%m/%Y %H:%M")
    return str(v)


# Convierte bytes a B / KB / MB / GB.
def fmt_tamano(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    for unidad in ("B", "KB", "MB", "GB"):
        if n < 1024 or unidad == "GB":
            return ("%d %s" % (n, unidad)) if unidad == "B" else "%.1f %s" % (n, unidad)
        n /= 1024


# Busca el archivo de una evidencia en su ruta guardada o en la carpeta de evidencias.
def resolver_ruta_evidencia(ruta):
    """Devuelve la ruta real del archivo (o None si ya no existe)."""
    if ruta and os.path.exists(ruta):
        return ruta
    alterna = os.path.join(CARPETA_EVIDENCIAS, os.path.basename(str(ruta or "")))
    return alterna if os.path.exists(alterna) else None


# Devuelve un icono según el tipo de archivo (imagen, video, PDF...).
def icono_archivo(ext):
    ext = (ext or "").lower()
    if ext in EXT_IMAGEN:
        return "🖼"
    if ext in EXT_VIDEO:
        return "🎬"
    if ext in (".mp3", ".wav", ".ogg", ".m4a", ".aac"):
        return "🎵"
    if ext == ".pdf":
        return "📕"
    if ext in (".doc", ".docx", ".txt", ".odt", ".xls", ".xlsx", ".csv"):
        return "📄"
    return "📎"


# Abre un archivo con el programa predeterminado del sistema operativo.
def abrir_archivo(ruta):
    """Abre un archivo con el programa predeterminado (Windows/Mac/Linux)."""
    if sys.platform.startswith("win"):
        os.startfile(ruta)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", ruta])
    else:
        subprocess.Popen(["xdg-open", ruta])


# ------------------------------------------------------------
# VISORES INTEGRADOS (imagen y video). No consultan la BD:
# solo reciben la ruta de un archivo que ya está en el equipo.
# ------------------------------------------------------------

# VISORES DE EVIDENCIAS (usados por Administrador/Supervisor en el detalle de denuncia)
# Miniatura de un video: primer cuadro con símbolo de «play».
def miniatura_video(ruta, tam=(470, 300)):
    """Primer cuadro del video con un símbolo de 'play' encima (o None)."""
    if cv2 is None or Image is None:
        return None
    try:
        from PIL import ImageDraw
        cap = cv2.VideoCapture(ruta)
        ok, cuadro = cap.read()
        cap.release()
        if not ok:
            return None
        im = Image.fromarray(cv2.cvtColor(cuadro, cv2.COLOR_BGR2RGB))
        im.thumbnail(tam)
        capa = Image.new("RGBA", im.size, (0, 0, 0, 0))
        d = ImageDraw.Draw(capa)
        cx, cy = im.width // 2, im.height // 2
        r = max(22, min(im.size) // 8)
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(0, 0, 0, 150))
        d.polygon([(cx - r // 3, cy - r // 2), (cx - r // 3, cy + r // 2),
                   (cx + r // 2, cy)], fill=(255, 255, 255, 235))
        return Image.alpha_composite(im.convert("RGBA"), capa).convert("RGB")
    except Exception:
        return None


# Ventana para ver una imagen: zoom, arrastre, ajustar y girar.
def visor_imagen(parent, ruta, titulo_ventana="Imagen"):
    """Ventana con la imagen completa: zoom, arrastre, ajuste y giro."""
    if Image is None:
        if messagebox.askyesno(
            "Ver imagen",
            "Para ver imágenes dentro del programa instala Pillow:\n"
            "  py -m pip install pillow\n\n"
            "¿Abrirla ahora con el visor del sistema?", parent=parent
        ):
            abrir_archivo(ruta)
        return
    try:
        original = Image.open(ruta)
        original.load()
        original = original.convert("RGB")
    except Exception as e:
        messagebox.showerror(
            "Ver imagen", "No se pudo abrir la imagen.\n%s" % e, parent=parent
        )
        return

    w = tk.Toplevel(parent)
    w.title(titulo_ventana)
    w.geometry("1000x740")
    w.minsize(560, 420)
    w.configure(bg="#1E1E1E")

    est = {"zoom": 1.0, "ajustar": True, "foto": None, "img": original,
           "job": None}

    barra = tk.Frame(w, bg="#2B2B2B")
    barra.pack(side="top", fill="x")
    lbl_zoom = tk.Label(barra, text="", bg="#2B2B2B", fg=BLANCO,
                        font=("Segoe UI", 9, "bold"))
    lbl_zoom.pack(side="right", padx=14)

    marco = tk.Frame(w, bg="#1E1E1E")
    marco.pack(fill="both", expand=True)
    lienzo = tk.Canvas(marco, bg="#1E1E1E", highlightthickness=0,
                       cursor="fleur")
    sx = ttk.Scrollbar(marco, orient="horizontal", command=lienzo.xview)
    sy = ttk.Scrollbar(marco, command=lienzo.yview)
    lienzo.configure(xscrollcommand=sx.set, yscrollcommand=sy.set)
    lienzo.grid(row=0, column=0, sticky="nsew")
    sy.grid(row=0, column=1, sticky="ns")
    sx.grid(row=1, column=0, sticky="ew")
    marco.rowconfigure(0, weight=1)
    marco.columnconfigure(0, weight=1)

    def dibujar():
        img = est["img"]
        cw = max(lienzo.winfo_width(), 50)
        ch = max(lienzo.winfo_height(), 50)
        if est["ajustar"]:
            est["zoom"] = min(cw / img.width, ch / img.height, 1.0)
        z = est["zoom"]
        nw = max(1, int(img.width * z))
        nh = max(1, int(img.height * z))
        if (nw, nh) == img.size:
            im = img
        else:
            im = img.resize(
                (nw, nh), Image.LANCZOS if z < 1 else Image.BICUBIC
            )
        foto = ImageTk.PhotoImage(im)
        est["foto"] = foto
        rw, rh = max(nw, cw), max(nh, ch)
        lienzo.delete("all")
        lienzo.create_image(rw // 2, rh // 2, image=foto)
        lienzo.configure(scrollregion=(0, 0, rw, rh))
        lbl_zoom.config(text="%d%%   ·   %d × %d px" % (
            round(z * 100), img.width, img.height))

    def zoom(factor):
        img = est["img"]
        nuevo = max(0.05, min(8.0, est["zoom"] * factor))
        if img.width * nuevo * img.height * nuevo > 6e7:   # límite de memoria
            return
        est["ajustar"] = False
        est["zoom"] = nuevo
        dibujar()

    def ajustar():
        est["ajustar"] = True
        dibujar()

    def tamano_real():
        est["ajustar"] = False
        est["zoom"] = 1.0
        dibujar()

    def girar():
        est["img"] = est["img"].rotate(-90, expand=True)
        dibujar()

    for texto, cmd in (("➖", lambda: zoom(1 / 1.25)), ("➕", lambda: zoom(1.25)),
                       ("Ajustar", ajustar), ("100%", tamano_real),
                       ("⟳ Girar", girar)):
        tk.Button(
            barra, text=texto, command=cmd, bg="#3C3C3C", fg=BLANCO,
            activebackground="#505050", activeforeground=BLANCO,
            relief="flat", cursor="hand2", padx=10, pady=4,
            font=("Segoe UI", 9, "bold")
        ).pack(side="left", padx=(8 if texto == "➖" else 2, 2), pady=6)
    tk.Button(
        barra, text="Abrir con el sistema",
        command=lambda: abrir_archivo(ruta), bg="#3C3C3C", fg=BLANCO,
        activebackground="#505050", activeforeground=BLANCO, relief="flat",
        cursor="hand2", padx=10, pady=4, font=("Segoe UI", 9)
    ).pack(side="left", padx=10)

    def rueda(ev):
        if ev.state & 0x0004:                         # Ctrl + rueda = zoom
            arriba = (ev.delta > 0) if ev.delta else (ev.num == 4)
            zoom(1.15 if arriba else 1 / 1.15)
        else:
            sentido = -1 if ((ev.delta > 0) if ev.delta else (ev.num == 4)) else 1
            lienzo.yview_scroll(sentido * 3, "units")

    lienzo.bind("<MouseWheel>", rueda)
    lienzo.bind("<Button-4>", rueda)
    lienzo.bind("<Button-5>", rueda)
    lienzo.bind("<ButtonPress-1>", lambda e: lienzo.scan_mark(e.x, e.y))
    lienzo.bind("<B1-Motion>", lambda e: lienzo.scan_dragto(e.x, e.y, gain=1))
    lienzo.bind("<Double-1>", lambda e: ajustar())

    def al_redimensionar(_=None):
        if est["ajustar"]:
            if est["job"]:
                w.after_cancel(est["job"])
            est["job"] = w.after(120, dibujar)

    lienzo.bind("<Configure>", al_redimensionar)
    w.bind("<Escape>", lambda e: w.destroy())
    w.bind("<plus>", lambda e: zoom(1.25))
    w.bind("<minus>", lambda e: zoom(1 / 1.25))
    w.after(80, dibujar)
    w.focus_set()


# Reproductor de video integrado: play/pausa, barra de avance y tiempo.
def reproductor_video(parent, ruta, titulo_ventana="Video"):
    """Reproductor integrado (OpenCV): play/pausa, barra de avance y tiempo.
    OpenCV no reproduce audio; para eso hay un botón con el reproductor
    del sistema."""
    def con_sistema():
        try:
            abrir_archivo(ruta)
        except OSError as e:
            messagebox.showerror("Video", str(e), parent=parent)

    if cv2 is None or Image is None:
        if messagebox.askyesno(
            "Reproducir video",
            "Para reproducir videos dentro del programa instala:\n"
            "  py -m pip install opencv-python pillow\n\n"
            "¿Abrirlo ahora con el reproductor del sistema?", parent=parent
        ):
            con_sistema()
        return

    cap = cv2.VideoCapture(ruta)
    if not cap.isOpened():
        cap.release()
        if messagebox.askyesno(
            "Reproducir video",
            "No se pudo decodificar este video dentro del programa.\n"
            "¿Abrirlo con el reproductor del sistema?", parent=parent
        ):
            con_sistema()
        return

    fps = cap.get(cv2.CAP_PROP_FPS) or 0
    if not (1 <= fps <= 120):
        fps = 25.0
    total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    total = total if total > 0 else 0

    w = tk.Toplevel(parent)
    w.title(titulo_ventana)
    w.geometry("960x700")
    w.minsize(560, 420)
    w.configure(bg="#111111")

    est = {"play": True, "idx": 0, "foto": None, "job": None,
           "cerrado": False, "fin": False}

    controles = tk.Frame(w, bg="#2B2B2B")
    controles.pack(side="bottom", fill="x")
    area = tk.Frame(w, bg="#000000")
    area.pack(side="top", fill="both", expand=True)
    area.pack_propagate(False)
    pantalla = tk.Label(area, bg="#000000")
    pantalla.place(relx=0.5, rely=0.5, anchor="center")

    def fmt(seg):
        seg = int(max(0, seg))
        return "%02d:%02d" % (seg // 60, seg % 60)

    def mostrar(cuadro):
        aw = max(area.winfo_width(), 80)
        ah = max(area.winfo_height(), 80)
        h0, w0 = cuadro.shape[:2]
        esc = min(aw / w0, ah / h0)
        nw, nh = max(1, int(w0 * esc)), max(1, int(h0 * esc))
        rgb = cv2.cvtColor(cuadro, cv2.COLOR_BGR2RGB)
        rgb = cv2.resize(
            rgb, (nw, nh),
            interpolation=cv2.INTER_AREA if esc < 1 else cv2.INTER_LINEAR
        )
        foto = ImageTk.PhotoImage(Image.fromarray(rgb))
        est["foto"] = foto
        pantalla.config(image=foto)

    btn = tk.Button(
        controles, text="⏸ Pausa", width=11, bg=VERDE, fg=BLANCO,
        activebackground=VERDE_OSCURO, activeforeground=BLANCO,
        relief="flat", cursor="hand2", font=("Segoe UI", 10, "bold")
    )
    btn.pack(side="left", padx=10, pady=8)

    def al_buscar(valor):
        if est["cerrado"]:
            return
        idx = int(float(valor))
        if abs(idx - est["idx"]) <= 1:     # cambio hecho por el propio reproductor
            return
        cap.set(cv2.CAP_PROP_POS_FRAMES, idx)
        ok, cuadro = cap.read()
        if ok:
            est["idx"] = idx
            est["fin"] = False
            mostrar(cuadro)
            lbl_t.config(text="%s / %s" % (
                fmt(idx / fps), fmt(total / fps) if total else "--:--"))

    escala = ttk.Scale(
        controles, from_=0, to=max(total - 1, 1), orient="horizontal",
        command=al_buscar
    )
    escala.pack(side="left", fill="x", expand=True, padx=6)
    if not total:
        escala.state(["disabled"])

    lbl_t = tk.Label(controles, text="00:00 / --:--", bg="#2B2B2B",
                     fg=BLANCO, font=("Segoe UI", 9, "bold"), width=13)
    lbl_t.pack(side="left", padx=4)
    tk.Button(
        controles, text="🔊 Con sonido", command=con_sistema, bg="#3C3C3C",
        fg=BLANCO, activebackground="#505050", activeforeground=BLANCO,
        relief="flat", cursor="hand2", font=("Segoe UI", 9), padx=8
    ).pack(side="left", padx=(6, 10))
    tk.Label(
        w, text="Vista integrada sin audio · Espacio = pausa · Esc = cerrar",
        bg="#111111", fg="#9E9E9E", font=("Segoe UI", 8)
    ).pack(side="bottom", pady=2)

    def actualizar_barra():
        lbl_t.config(text="%s / %s" % (
            fmt(est["idx"] / fps), fmt(total / fps) if total else "--:--"))
        if total:
            escala.set(est["idx"])

    def paso():
        est["job"] = None
        if est["cerrado"]:
            return
        t0 = time.perf_counter()
        if est["play"]:
            ok, cuadro = cap.read()
            if not ok:
                est["play"] = False
                est["fin"] = True
                btn.config(text="↻ Repetir")
                return
            est["idx"] += 1
            mostrar(cuadro)
            actualizar_barra()
        espera = max(1, int(1000.0 / fps - (time.perf_counter() - t0) * 1000))
        est["job"] = w.after(espera, paso)

    def alternar(_=None):
        if est["fin"]:
            cap.set(cv2.CAP_PROP_POS_FRAMES, 0)
            est.update(idx=0, fin=False, play=True)
            btn.config(text="⏸ Pausa")
            paso()
            return
        est["play"] = not est["play"]
        btn.config(text="⏸ Pausa" if est["play"] else "▶ Reproducir")

    btn.config(command=alternar)

    def al_destruir(ev):
        if ev.widget is w:
            est["cerrado"] = True
            if est["job"]:
                try:
                    w.after_cancel(est["job"])
                except Exception:
                    pass
            cap.release()

    w.bind("<Destroy>", al_destruir)
    w.bind("<space>", alternar)
    w.bind("<Escape>", lambda e: w.destroy())
    w.after(150, paso)
    w.focus_set()


# Elige el visor adecuado según el tipo de archivo.
def ver_evidencia_archivo(parent, ruta, nombre, ext):
    """Abre cada evidencia con el visor adecuado a su tipo."""
    ext = (ext or "").lower()
    if ext in EXT_IMAGEN:
        visor_imagen(parent, ruta, nombre)
    elif ext in EXT_VIDEO:
        reproductor_video(parent, ruta, nombre)
    else:
        abrir_archivo(ruta)


# ============================================================
# FUNCIONES DE INTERFAZ
# ============================================================

# COMPONENTES VISUALES REUTILIZABLES (los usan todas las pantallas)
# Elimina todos los widgets de un contenedor (para cambiar de pantalla).
def limpiar(frame):
    for widget in frame.winfo_children():
        widget.destroy()


# Título y subtítulo de cada pantalla.
def titulo(parent, texto, subtitulo=""):
    tk.Label(
        parent,
        text=texto,
        bg=FONDO,
        fg=VERDE,
        font=("Segoe UI", 21, "bold")
    ).pack(anchor="w", padx=22, pady=(18, 3))

    if subtitulo:
        tk.Label(
            parent,
            text=subtitulo,
            bg=FONDO,
            fg="#555555",
            font=("Segoe UI", 10)
        ).pack(anchor="w", padx=22, pady=(0, 12))


# Campo de texto con etiqueta (con opción de ocultar caracteres para contraseñas).
def entrada(parent, etiqueta, ocultar=False, ancho=42):
    tk.Label(
        parent, text=etiqueta, bg=BLANCO,
        fg="#333333", font=("Segoe UI", 9, "bold")
    ).pack(anchor="w", pady=(8, 2))

    campo = ttk.Entry(
        parent,
        width=ancho,
        show="*" if ocultar else ""
    )
    campo.pack(fill="x")
    return campo


# Tabla (Treeview) con barras de desplazamiento y ordenamiento por columna.
def tabla(parent, columnas, anchos=None):
    contenedor = tk.Frame(parent, bg=FONDO)
    contenedor.pack(fill="both", expand=True, padx=20, pady=10)

    scroll_y = ttk.Scrollbar(contenedor)
    scroll_x = ttk.Scrollbar(contenedor, orient="horizontal")

    tv = ttk.Treeview(
        contenedor,
        columns=columnas,
        show="headings",
        yscrollcommand=scroll_y.set,
        xscrollcommand=scroll_x.set
    )

    scroll_y.config(command=tv.yview)
    scroll_x.config(command=tv.xview)

    for i, col in enumerate(columnas):
        tv.heading(col, text=col, command=lambda c=col: ordenar_tabla(tv, c, False))
        tv.column(
            col,
            width=anchos[i] if anchos else 130,
            anchor="w"
        )

    tv.grid(row=0, column=0, sticky="nsew")
    scroll_y.grid(row=0, column=1, sticky="ns")
    scroll_x.grid(row=1, column=0, sticky="ew")

    contenedor.rowconfigure(0, weight=1)
    contenedor.columnconfigure(0, weight=1)

    return tv


# ============================================================
# MEJORAS DE INTERFAZ (solo visuales / lectura: no modifican la BD)
# Logo, buscador, exportación a Excel y plano cartesiano
# ============================================================

# Oscurece un color hexadecimal (efecto al pasar el mouse sobre un botón).
def _oscurecer(h):
    r, g, b = (int(h[i:i + 2], 16) for i in (1, 3, 5))
    return "#%02x%02x%02x" % (int(r * .8), int(g * .8), int(b * .8))


# Botón con estilo propio de la aplicación.
def boton(parent, texto, comando, color=VERDE):
    b = tk.Button(
        parent,
        text=texto,
        command=comando,
        bg=color,
        fg=BLANCO,
        activebackground=_oscurecer(color),
        activeforeground=BLANCO,
        relief="flat",
        cursor="hand2",
        font=("Segoe UI", 10, "bold"),
        padx=12,
        pady=7
    )
    b.bind("<Enter>", lambda e: b.config(bg=_oscurecer(color)))
    b.bind("<Leave>", lambda e: b.config(bg=color))
    return b


# Ordena una tabla al hacer clic en el encabezado (numérico o alfabético).
def ordenar_tabla(tv, col, invertir):
    datos = [(tv.set(k, col), k) for k in tv.get_children("")]
    try:
        datos.sort(key=lambda t: float(t[0]), reverse=invertir)
    except ValueError:
        datos.sort(key=lambda t: t[0].lower(), reverse=invertir)
    for i, (_, k) in enumerate(datos):
        tv.move(k, "", i)
    tv.heading(col, command=lambda: ordenar_tabla(tv, col, not invertir))


# Carga el logo desde la carpeta assets (o devuelve None si no existe).
def cargar_logo(alto):
    """Carga assets/logo_oso.jpeg (o cualquier logo*.jpg/png). Devuelve None si no existe."""
    if Image is None:
        return None
    base = os.path.dirname(os.path.abspath(__file__))
    candidatos = []
    for carpeta in (os.path.join(base, "assets"), base):
        if os.path.isdir(carpeta):
            candidatos += [
                os.path.join(carpeta, f) for f in sorted(os.listdir(carpeta))
                if f.lower().startswith("logo") and f.lower().endswith((".jpg", ".jpeg", ".png"))
            ]
    if not candidatos:
        return None
    try:
        im = Image.open(candidatos[0]).convert("RGB")
        ancho = int(im.width * alto / im.height)
        return ImageTk.PhotoImage(im.resize((ancho, alto), Image.LANCZOS))
    except Exception:
        return None


# Convierte un valor a datetime.
def a_fecha(v):
    if isinstance(v, datetime):
        return v
    try:
        return datetime.strptime(str(v)[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return datetime.now()


# BUSCADOR: filtros por categoría, departamento, provincia, estado y texto libre.
# Devuelve una función que entrega las filas filtradas (se usa en varias pantallas).
def barra_busqueda(parent, filas, al_cambiar):
    """Buscador: texto + categoría + departamento + estado.
    Devuelve una función que entrega las filas filtradas (no consulta la BD)."""
    caja = tk.Frame(parent, bg=FONDO)
    caja.pack(fill="x", padx=20, pady=(0, 4))
    v = {}

    def combo(clave, etiqueta, valores, ancho):
        tk.Label(caja, text=etiqueta, bg=FONDO, font=("Segoe UI", 9, "bold")).pack(side="left")
        c = ttk.Combobox(caja, values=valores, state="readonly", width=ancho)
        c.current(0)
        c.pack(side="left", padx=(3, 10))
        c.bind("<<ComboboxSelected>>", lambda e: al_cambiar())
        v[clave] = c

    # Departamentos y provincias completos (solo lectura)
    try:
        todos_deps = [r["nombre"] for r in Datos.departamentos()]
        provs = Datos.provincias_por_departamento()
    except Exception:
        todos_deps = sorted({f["departamento"] for f in filas})
        provs = {}
        for f in filas:
            provs.setdefault(f["departamento"], set()).add(f["provincia"])
        provs = {k: sorted(x) for k, x in provs.items()}

    combo("c", "Categoría", ["Todas"] + sorted({f["categoria"] for f in filas}), 21)
    combo("d", "Departamento", ["Todos"] + todos_deps, 12)
    combo("p", "Provincia", ["Todas"], 15)
    combo("e", "Estado", ["Todos"] + ESTADOS, 11)

    def actualizar_provincias():
        dep = v["d"].get()
        lista = provs.get(dep, []) if dep != "Todos" else []
        v["p"]["values"] = ["Todas"] + list(lista)
        v["p"].current(0)
        v["p"].config(state="readonly" if lista else "disabled")

    def cambio_depto(_=None):
        actualizar_provincias()
        al_cambiar()

    v["d"].bind("<<ComboboxSelected>>", cambio_depto)
    actualizar_provincias()
    tk.Label(caja, text="🔍", bg=FONDO).pack(side="left")
    t = ttk.Entry(caja, width=20)
    t.pack(side="left", padx=3)
    t.bind("<KeyRelease>", lambda e: al_cambiar())
    v["t"] = t

    def reiniciar():
        for k, x in v.items():
            if k == "t":
                x.delete(0, "end")
            else:
                x.current(0)
        actualizar_provincias()
        al_cambiar()

    tk.Button(caja, text="✖ Limpiar", command=reiniciar, relief="flat", bg=VERDE_CLARO, fg=VERDE,
              cursor="hand2", font=("Segoe UI", 9, "bold")).pack(side="left", padx=6)
    cuenta = tk.Label(caja, text="", bg=FONDO, fg=VERDE, font=("Segoe UI", 9, "bold"))
    cuenta.pack(side="right")

    def obtener():
        txt = v["t"].get().strip().lower()
        salida = []
        for f in filas:
            if v["c"].get() != "Todas" and f["categoria"] != v["c"].get():
                continue
            if v["d"].get() != "Todos" and f["departamento"] != v["d"].get():
                continue
            if v["p"].get() not in ("", "Todas") and f["provincia"] != v["p"].get():
                continue
            if v["e"].get() != "Todos" and f["estado"] != v["e"].get():
                continue
            if txt:
                pajar = " ".join(str(f.get(k, "")) for k in (
                    "correo", "categoria", "departamento", "provincia",
                    "comunidad", "descripcion", "estado")).lower()
                if txt not in pajar:
                    continue
            salida.append(f)
        cuenta.config(text="Mostrando %d de %d" % (len(salida), len(filas)))
        return salida

    obtener.depto = lambda: v["d"].get()
    obtener.provincias_de = lambda dep: list(provs.get(dep, []))
    return obtener


# EXPORTACIÓN A EXCEL / CSV: columnas y funciones auxiliares.
COLUMNAS_EXCEL = ["correo", "categoria", "departamento", "provincia",
                  "comunidad", "descripcion", "estado", "observaciones",
                  "creado_en", "actualizado_en"]


def _valor_celda(v):
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M")
    return v


# Exporta las filas filtradas a CSV (respaldo si no está openpyxl).
def exportar_csv_filas(filas, nombre="ecoalerta_denuncias"):
    ruta = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("Archivo CSV", "*.csv")],
                                        initialfile=nombre + ".csv")
    if not ruta:
        return
    try:
        with open(ruta, "w", newline="", encoding="utf-8-sig") as a:
            w = csv.writer(a, delimiter=";")
            w.writerow(COLUMNAS_EXCEL)
            for f in filas:
                w.writerow([_valor_celda(f.get(c)) for c in COLUMNAS_EXCEL])
        messagebox.showinfo("Exportación", "Archivo exportado correctamente.")
    except OSError as e:
        messagebox.showerror("Exportación", str(e))


# Exporta las filas filtradas a un libro de Excel (.xlsx) con formato.
def exportar_excel(filas, nombre="ecoalerta_denuncias"):
    """Exporta las filas recibidas a un libro de Excel (.xlsx) con formato."""
    if not filas:
        messagebox.showinfo("Exportación", "No hay registros para exportar con esos filtros.")
        return
    if openpyxl is None:
        if messagebox.askyesno("Excel", "Falta la librería openpyxl (py -m pip install openpyxl).\n"
                                        "¿Exportar mientras tanto en CSV compatible con Excel?"):
            exportar_csv_filas(filas, nombre)
        return
    ruta = filedialog.asksaveasfilename(defaultextension=".xlsx", filetypes=[("Libro de Excel", "*.xlsx")],
                                        initialfile=nombre + ".xlsx")
    if not ruta:
        return
    try:
        from openpyxl.styles import Font, PatternFill, Alignment
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Denuncias"
        ws.append([c.replace("_", " ").upper() for c in COLUMNAS_EXCEL])
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor="1B5E20")
            c.alignment = Alignment(horizontal="center")
        for f in filas:
            ws.append([_valor_celda(f.get(c)) for c in COLUMNAS_EXCEL])
        anchos = {"id": 8, "correo": 28, "categoria": 28, "departamento": 16, "provincia": 20,
                  "comunidad": 20, "descripcion": 55, "estado": 14, "observaciones": 35,
                  "creado_en": 18, "actualizado_en": 18}
        for i, c in enumerate(COLUMNAS_EXCEL, 1):
            ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = anchos[c]
        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        wb.save(ruta)
        messagebox.showinfo("Exportación", "Excel guardado correctamente (%d registros)." % len(filas))
    except OSError as e:
        messagebox.showerror("Exportación", "No se pudo guardar (¿el archivo está abierto en Excel?).\n" + str(e))


# GRÁFICOS: curva suave (spline) que pasa por todos los puntos.
def curva_suave(x, y, n=24):
    """Curva suave (spline Catmull-Rom) que pasa por todos los puntos."""
    x = np.asarray(x, float)
    y = np.asarray(y, float)
    if len(x) < 3:
        return x, y
    P = np.concatenate([[2 * y[0] - y[1]], y, [2 * y[-1] - y[-2]]])
    xs, ys = [], []
    t = np.linspace(0, 1, n, endpoint=False)
    for i in range(len(x) - 1):
        p0, p1, p2, p3 = P[i], P[i + 1], P[i + 2], P[i + 3]
        ys.append(.5 * (2 * p1 + (-p0 + p2) * t + (2 * p0 - 5 * p1 + 4 * p2 - p3) * t ** 2
                        + (-p0 + 3 * p1 - 3 * p2 + p3) * t ** 3))
        xs.append(x[i] + (x[i + 1] - x[i]) * t)
    xs.append([x[-1]])
    ys.append([y[-1]])
    return np.concatenate(xs), np.concatenate(ys)


# Dibuja el plano cartesiano de las estadísticas (ejes, cuadrícula, puntos y etiquetas).
def plano_cartesiano(fg, ax, etiquetas, valores, xnom, ynom="Denuncias",
                     extra=None, suave=True, valores_txt=True, grid=True):

    n = len(valores)
    x = np.arange(1, n + 1)
    y = np.asarray(valores, float)
    sx, sy = curva_suave(x, y) if suave else (x, y)
    sy = np.clip(sy, 0, None)
    top = max(4, int(max(y.max(), max(extra[0]) if extra else 0)) + 2)
    ax.set_xlim(0, n + 1)
    ax.set_ylim(0, top)
    ax.set_xticks(x)
    ax.set_yticks(range(0, top + 1))
    ax.grid(grid, color="black", lw=.8)
    ax.set_axisbelow(True)
    ax.plot(sx, sy, color="#1E88E5", lw=4, solid_capstyle="round", zorder=3, label="Todas")
    ax.plot(x, y, "o", color="#E53935", ms=10, mfc="none", mew=2.6, zorder=4)
    if extra:
        ev = np.asarray(extra[0], float)
        ex_, ey_ = curva_suave(x, ev) if suave else (x, ev)
        ax.plot(ex_, np.clip(ey_, 0, None), color="#43A047", lw=3, ls="--", zorder=3, label=extra[1])
        ax.plot(x, ev, "s", color="#43A047", ms=7, zorder=4)
        ax.legend(loc="upper right", fontsize=8)
    for xi, yi in (zip(x, y) if valores_txt else []):
        ax.annotate("%g" % yi, (xi, yi), textcoords="offset points", xytext=(0, 11), ha="center",
                    fontsize=8, color="#E53935", fontweight="bold")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_linewidth(2.4)
    ax.plot(1, 0, ">k", transform=ax.get_yaxis_transform(), clip_on=False, ms=10)
    ax.plot(0, 1, "^k", transform=ax.get_xaxis_transform(), clip_on=False, ms=10)
    ax.tick_params(labelsize=10)
    ax.text(0.0, 1.04, ynom, transform=ax.transAxes, color="#FB8C00", fontsize=15, fontweight="bold")
    ax.text(1.0, -0.12, xnom, transform=ax.transAxes, color="#FB8C00", fontsize=15, fontweight="bold", ha="right")
    it = ["%d = %s" % (i + 1, e) for i, e in enumerate(etiquetas)]
    m = (len(it) + 1) // 2 if len(it) > 5 else len(it)
    fg.text(0.5, 0.01, "   ".join(it[:m]) + ("\n" + "   ".join(it[m:]) if it[m:] else ""),
            ha="center", fontsize=8, color="#333")
    fg.tight_layout(rect=(0, .1, 1, .97))


# ============================================================
# APLICACIÓN
# ============================================================

# ============================================================
# CLASE PRINCIPAL DE LA APLICACIÓN (ventana de tkinter)
# Contiene todas las pantallas, organizadas por perfil:
#   - LOGIN / REGISTRO / RECUPERAR CONTRASEÑA (acceso al sistema)
#   - INTERFAZ DEL DENUNCIANTE (rol «Usuario»)
#   - INTERFAZ DE ADMINISTRADOR / SUPERVISOR / ANALISTA
# ============================================================
class EcoAlerta(tk.Tk):

    # Configura la ventana principal, el estilo y abre la pantalla de login.
    def __init__(self):
        super().__init__()

        self.title("EcoAlerta Bolivia | Sistema de denuncias ambientales")
        self.geometry("1250x760")
        self.minsize(1050, 650)
        self.configure(bg=FONDO)

        estilo = ttk.Style(self)
        estilo.theme_use("clam")
        estilo.configure("Treeview", rowheight=27)
        estilo.configure(
            "Treeview.Heading",
            font=("Segoe UI", 9, "bold")
        )

        self.usuario = None
        self.contenido = None
        self.archivos = []
        self.intentos = {}   # clave -> (fallos, bloqueado_hasta)

        self.mostrar_login()

    # Indica si el usuario en sesión es el Administrador General (permisos totales).
    def es_admin_general(self):
        """Determina si el usuario en sesión es el Administrador General."""
        if not self.usuario or self.usuario.get("rol") != "Administrador":
            return False
        correo = str(self.usuario.get("correo") or "").strip().lower()
        if ADMINS_GENERALES_CORREO:
            return correo in {c.strip().lower() for c in ADMINS_GENERALES_CORREO}
        try:
            primer_id = Datos.primer_admin_id()
            return primer_id is not None and self.usuario.get("id") == primer_id
        except Error:
            return True

    # --------------------------------------------------------
    # LOGIN
    # --------------------------------------------------------

    # [LOGIN] Pantalla de inicio de sesión (la ven todos los perfiles).
    # Izquierda: logo y nombre del sistema. Derecha: formulario de acceso.
    def mostrar_login(self):
        limpiar(self)
        self.usuario = None

        principal = tk.Frame(self, bg=VERDE)
        principal.pack(fill="both", expand=True)

        # Panel izquierdo: logo y presentación de EcoAlerta Bolivia.
        izquierda = tk.Frame(principal, bg=VERDE)
        izquierda.pack(side="left", fill="both", expand=True)

        self.logo_login = cargar_logo(280)
        if self.logo_login:
            tarjeta = tk.Frame(
                izquierda, bg=BLANCO, padx=14, pady=10,
                highlightthickness=4, highlightbackground="#A5D6A7"
            )
            tarjeta.pack(pady=(50, 16))
            tk.Label(tarjeta, image=self.logo_login, bg=BLANCO).pack()
        else:
            tk.Label(
                izquierda,
                text="🐻",
                bg=VERDE,
                fg=BLANCO,
                font=("Segoe UI", 75)
            ).pack(pady=(100, 10))

        tk.Label(
            izquierda,
            text="EcoAlerta Bolivia",
            bg=VERDE,
            fg=BLANCO,
            font=("Segoe UI", 31, "bold")
        ).pack()

        tk.Label(
            izquierda,
            text="Sistema de denuncias ambientales\n"
                 "Protección de la flora y fauna boliviana",
            bg=VERDE,
            fg="#C8E6C9",
            font=("Segoe UI", 13),
            justify="center"
        ).pack(pady=12)

        # Panel derecho: formulario de inicio de sesión.
        derecha = tk.Frame(principal, bg=BLANCO, width=470)
        derecha.pack(side="right", fill="both")
        derecha.pack_propagate(False)

        tk.Label(
            derecha,
            text="Iniciar sesión",
            bg=BLANCO,
            fg=VERDE,
            font=("Segoe UI", 23, "bold")
        ).pack(pady=(100, 8))

        tk.Label(
            derecha,
            text="El sistema reconocerá automáticamente tu perfil",
            bg=BLANCO,
            fg="#666666"
        ).pack(pady=(0, 22))

        # Campos de correo y contraseña (Enter pasa al siguiente campo / inicia sesión).
        formulario = tk.Frame(derecha, bg=BLANCO)
        formulario.pack(fill="x", padx=55)

        self.login_correo = entrada(formulario, "Correo electrónico")
        self.login_password = entrada(
            formulario, "Contraseña", ocultar=True
        )

        self.login_password.bind(
            "<Return>", lambda e: self.entrar()
        )
        self.login_correo.bind(
            "<Return>", lambda e: self.login_password.focus_set()
        )
        self.login_correo.focus_set()

        ver = tk.BooleanVar(value=False)
        tk.Checkbutton(
            formulario,
            text="Mostrar contraseña",
            variable=ver,
            bg=BLANCO,
            activebackground=BLANCO,
            font=("Segoe UI", 9),
            command=lambda: self.login_password.config(
                show="" if ver.get() else "*"
            )
        ).pack(anchor="w", pady=(6, 0))

        # Enlace «¿Olvidaste tu contraseña?» (abre la recuperación para denunciantes).
        olvido = tk.Label(
            formulario,
            text="¿Olvidaste tu contraseña?",
            bg=BLANCO,
            fg=AZUL,
            cursor="hand2",
            font=("Segoe UI", 9, "underline")
        )
        olvido.pack(anchor="w", pady=(8, 0))
        olvido.bind("<Button-1>", lambda e: self.recuperar_password())

        # Botón para iniciar sesión.
        # Botón para crear una cuenta ciudadana (abre el registro de denunciante).
        boton(
            derecha,
            "INICIAR SESIÓN",
            self.entrar
        ).pack(fill="x", padx=55, pady=22)

        tk.Label(
            derecha,
            text="¿No tienes cuenta de denunciante?",
            bg=BLANCO,
            fg="#555555"
        ).pack()

        boton(
            derecha,
            "CREAR CUENTA CIUDADANA",
            self.registro,
            "#2E7D32"
        ).pack(fill="x", padx=55, pady=8)

    # [LOGIN] Valida las credenciales: campos vacíos, bloqueo por intentos, correo/contraseña y rol.
    def entrar(self):
        correo = self.login_correo.get().strip().lower()
        password = self.login_password.get()

        if not correo or not password:
            messagebox.showwarning(
                "Datos incompletos",
                "Ingresa tu correo y contraseña."
            )
            return

        # Control de intentos fallidos: bloquea temporalmente tras varios errores.
        clave = "login:" + correo
        espera = self._segundos_bloqueo(clave)
        if espera:
            messagebox.showerror(
                "Acceso bloqueado",
                "Demasiados intentos fallidos.\n"
                "Intenta de nuevo en %d segundos." % espera
            )
            return

        try:
            # Busca al usuario activo por correo y verifica su contraseña.
            usuario = Datos.usuario_login(correo)

            if not usuario or not verificar_password(
                password, usuario["password_hash"]
            ):
                self._registrar_fallo(clave)
                messagebox.showerror(
                    "Acceso denegado",
                    "Correo o contraseña incorrectos."
                )
                return

            # Acceso correcto: se reinician los intentos fallidos.
            self.intentos.pop(clave, None)

            # Cuentas antiguas (pbkdf2): se convierten a bcrypt al entrar
            if not es_hash_bcrypt(usuario["password_hash"]):
                try:
                    nuevo_hash = generar_hash(password)
                    Datos.actualizar_hash(usuario["id"], nuevo_hash)
                    usuario["password_hash"] = nuevo_hash
                except (Error, ValueError):
                    pass

            # Guarda la sesión y abre el panel según el rol del usuario.
            self.usuario = usuario
            self.mostrar_panel()

        except Error as e:
            messagebox.showerror(
                "Error de conexión MySQL",
                str(e)
            )

    # --------------------------------------------------------
    # REGISTRO CIUDADANO
    # --------------------------------------------------------

    # [REGISTRO] Ventana para crear una cuenta de denunciante (rol «Usuario»).
    def registro(self):
        ventana = tk.Toplevel(self)
        ventana.title("Registro de denunciante")
        ventana.geometry("440x560")
        ventana.configure(bg=BLANCO)
        ventana.transient(self)
        ventana.grab_set()

        tk.Label(
            ventana,
            text="Crear cuenta ciudadana",
            bg=BLANCO,
            fg=VERDE,
            font=("Segoe UI", 18, "bold")
        ).pack(pady=18)

        f = tk.Frame(ventana, bg=BLANCO)
        f.pack(fill="x", padx=35)

        nombre = entrada(f, "Nombre")
        apellido = entrada(f, "Apellido")
        ci = entrada(f, "Carnet de identidad")
        correo = entrada(f, "Correo electrónico (@gmail.com)")
        password = entrada(f, "Contraseña", True)
        confirmar = entrada(f, "Confirmar contraseña", True)

        # Valida nombre, CI, correo @gmail.com y contraseña; luego crea la cuenta con contraseña cifrada.
        def guardar():
            n = nombre.get().strip()
            a = apellido.get().strip()
            documento = ci.get().strip()
            email = correo.get().strip().lower()
            pw = password.get()

            if not all([n, a, documento, email, pw]):
                messagebox.showwarning(
                    "Registro", "Completa todos los campos."
                )
                return

            if not n.replace(" ", "").isalpha() or not a.replace(" ", "").isalpha():
                messagebox.showwarning(
                    "Registro", "Nombre y apellido solo deben contener letras."
                )
                return

            if not documento.isdigit():
                messagebox.showwarning(
                    "Registro", "El CI debe contener solo números."
                )
                return

            if not email.endswith("@gmail.com") or not PATRON_CORREO.match(email):
                messagebox.showwarning(
                    "Registro", "Ingresa un correo válido terminado en @gmail.com."
                )
                return

            if len(pw) < 8 or len(pw.encode("utf-8")) > MAX_BYTES_PASSWORD:
                messagebox.showwarning(
                    "Contraseña", "Usa entre 8 y 72 caracteres."
                )
                return

            if pw != confirmar.get():
                messagebox.showwarning(
                    "Contraseña", "Las contraseñas no coinciden."
                )
                return

            try:
                Datos.crear_usuario(
                    n, a, documento, email, generar_hash(pw), "Usuario"
                )
                messagebox.showinfo(
                    "Registro exitoso",
                    "Tu cuenta fue creada correctamente."
                )
                ventana.destroy()

            except Error as e:
                if getattr(e, "errno", None) == 1062:
                    messagebox.showerror(
                        "Registro",
                        "Ya existe una cuenta con ese correo o carnet de identidad."
                    )
                else:
                    messagebox.showerror("Registro", str(e))

        boton(ventana, "REGISTRARME", guardar).pack(
            fill="x", padx=35, pady=22
        )

    # --------------------------------------------------------
    # CONTROL DE INTENTOS (en memoria, sin tocar la BD)
    # --------------------------------------------------------

    # Devuelve los segundos que faltan de bloqueo (0 si no está bloqueado).
    def _segundos_bloqueo(self, clave):
        datos = self.intentos.get(clave)
        if not datos:
            return 0
        _, hasta = datos
        if hasta:
            restante = (hasta - datetime.now()).total_seconds()
            if restante > 0:
                return int(restante) + 1
            self.intentos.pop(clave, None)
        return 0

    # Suma un intento fallido y bloquea al llegar al máximo permitido.
    def _registrar_fallo(self, clave):
        fallos, _ = self.intentos.get(clave, (0, None))
        fallos += 1
        hasta = None
        if fallos >= MAX_INTENTOS:
            hasta = datetime.now() + timedelta(minutes=MINUTOS_BLOQUEO)
        self.intentos[clave] = (fallos, hasta)

    # --------------------------------------------------------
    # RECUPERAR CONTRASEÑA (SOLO DENUNCIANTES)
    # Solo lee y luego actualiza password_hash; la columna
    # actualizado_en se refresca sola (ON UPDATE CURRENT_TIMESTAMP).
    # --------------------------------------------------------

    # [RECUPERAR CONTRASEÑA] Solo para denunciantes. Dos pasos: verificar identidad y definir nueva contraseña.
    def recuperar_password(self):
        ventana = tk.Toplevel(self)
        ventana.title("Recuperar contraseña")
        ventana.geometry("460x640")
        ventana.configure(bg=BLANCO)
        ventana.transient(self)
        ventana.grab_set()

        # Paso 1: el usuario ingresa nombre, apellido, CI, correo y fecha de registro.
        def paso_verificar():
            limpiar(ventana)

            tk.Label(
                ventana, text="Recuperar contraseña",
                bg=BLANCO, fg=VERDE, font=("Segoe UI", 18, "bold")
            ).pack(pady=(18, 4))

            tk.Label(
                ventana,
                text="Para cuentas de denunciante. Todos los datos\n"
                     "deben coincidir con los de tu registro.",
                bg=BLANCO, fg="#666666", justify="center"
            ).pack(pady=(0, 6))

            f = tk.Frame(ventana, bg=BLANCO)
            f.pack(fill="x", padx=35)

            nombre = entrada(f, "Nombre")
            apellido = entrada(f, "Apellido")
            ci = entrada(f, "Carnet de identidad")
            correo = entrada(f, "Correo electrónico")
            fecha = entrada(f, "Fecha en que creaste tu cuenta (DD/MM/AAAA)")

            # Compara los datos ingresados con los de la BD; si no coinciden cuenta como intento fallido.
            def verificar():
                n = normalizar_texto(nombre.get())
                a = normalizar_texto(apellido.get())
                documento = ci.get().strip()
                email = correo.get().strip().lower()
                fecha_txt = fecha.get().strip()

                if not all([n, a, documento, email, fecha_txt]):
                    messagebox.showwarning(
                        "Recuperar contraseña", "Completa todos los campos."
                    )
                    return

                try:
                    fecha_reg = datetime.strptime(fecha_txt, "%d/%m/%Y").date()
                except ValueError:
                    messagebox.showwarning(
                        "Recuperar contraseña",
                        "La fecha debe tener el formato DD/MM/AAAA.\n"
                        "Ejemplo: 05/03/2026"
                    )
                    return

                clave = "recuperar:" + email
                espera = self._segundos_bloqueo(clave)
                if espera:
                    messagebox.showerror(
                        "Recuperar contraseña",
                        "Demasiados intentos fallidos.\n"
                        "Intenta de nuevo en %d segundos." % espera
                    )
                    return

                try:
                    u = Datos.usuario_recuperacion(email)
                except Error as e:
                    messagebox.showerror("MySQL", str(e))
                    return

                coincide = bool(
                    u
                    and u["creado_en"] is not None
                    and (u["ci"] or "") == documento
                    and normalizar_texto(u["nombre"]) == n
                    and normalizar_texto(u["apellido"]) == a
                    and a_fecha(u["creado_en"]).date() == fecha_reg
                )

                if not coincide:
                    self._registrar_fallo(clave)
                    messagebox.showerror(
                        "Recuperar contraseña",
                        "Los datos no coinciden con ninguna cuenta de denunciante.\n"
                        "Revisa la información e inténtalo de nuevo."
                    )
                    return

                self.intentos.pop(clave, None)
                paso_nueva(u)

            boton(ventana, "VERIFICAR MIS DATOS", verificar).pack(
                fill="x", padx=35, pady=(22, 6)
            )
            boton(ventana, "CANCELAR", ventana.destroy, "#757575").pack(
                fill="x", padx=35, pady=4
            )

        # Paso 2: el usuario verificado escribe su nueva contraseña.
        def paso_nueva(u):
            limpiar(ventana)

            tk.Label(
                ventana, text="Nueva contraseña",
                bg=BLANCO, fg=VERDE, font=("Segoe UI", 18, "bold")
            ).pack(pady=(30, 4))

            tk.Label(
                ventana,
                text="Datos verificados. Hola, %s." % u["nombre"],
                bg=BLANCO, fg="#666666"
            ).pack(pady=(0, 10))

            f = tk.Frame(ventana, bg=BLANCO)
            f.pack(fill="x", padx=35)

            nueva = entrada(f, "Nueva contraseña (mínimo 8 caracteres)", True)
            confirmar = entrada(f, "Confirmar nueva contraseña", True)

            # Valida la nueva contraseña y la guarda cifrada en la BD.
            def cambiar():
                pw = nueva.get()

                if len(pw) < 8 or len(pw.encode("utf-8")) > MAX_BYTES_PASSWORD:
                    messagebox.showwarning(
                        "Contraseña", "Usa entre 8 y 72 caracteres."
                    )
                    return

                if pw != confirmar.get():
                    messagebox.showwarning(
                        "Contraseña", "Las contraseñas no coinciden."
                    )
                    return

                try:
                    Datos.cambiar_password_ciudadano(
                        u["id"], generar_hash(pw)
                    )
                except Error as e:
                    messagebox.showerror("MySQL", str(e))
                    return

                messagebox.showinfo(
                    "Contraseña actualizada",
                    "Tu contraseña fue cambiada correctamente.\n"
                    "Ya puedes iniciar sesión."
                )
                ventana.destroy()

                self.login_correo.delete(0, "end")
                self.login_correo.insert(0, u["correo"])
                self.login_password.delete(0, "end")
                self.login_password.focus_set()

            boton(ventana, "GUARDAR NUEVA CONTRASEÑA", cambiar).pack(
                fill="x", padx=35, pady=(22, 6)
            )
            boton(ventana, "CANCELAR", ventana.destroy, "#757575").pack(
                fill="x", padx=35, pady=4
            )

        paso_verificar()

    # --------------------------------------------------------
    # PANEL PRINCIPAL Y PERMISOS
    # --------------------------------------------------------

    # [PANEL PRINCIPAL] Estructura común tras el login: encabezado, menú lateral y área de contenido.
    # El menú cambia según el rol (Usuario, Administrador, Supervisor, Analista).
    def mostrar_panel(self):
        limpiar(self)

        rol = self.usuario["rol"]
        es_gen = self.es_admin_general()
        etiqueta_rol = f"{rol} General" if es_gen else rol

        # Encabezado: logo, nombre del sistema y usuario en sesión con su rol.
        encabezado = tk.Frame(self, bg=VERDE_OSCURO, height=65)
        encabezado.pack(fill="x")

        self.logo_encabezado = cargar_logo(48)
        if self.logo_encabezado:
            caja_logo = tk.Frame(encabezado, bg=BLANCO, padx=4, pady=2)
            caja_logo.pack(side="left", padx=(16, 0), pady=7)
            tk.Label(caja_logo, image=self.logo_encabezado, bg=BLANCO).pack()

        tk.Label(
            encabezado,
            text="ECOALERTA BOLIVIA",
            bg=VERDE_OSCURO,
            fg=BLANCO,
            font=("Segoe UI", 17, "bold")
        ).pack(side="left", padx=22, pady=15)

        tk.Label(
            encabezado,
            text=f"{self.usuario['nombre']} {self.usuario['apellido']}  |  {etiqueta_rol}",
            bg=VERDE_OSCURO,
            fg="#C8E6C9",
            font=("Segoe UI", 10, "bold")
        ).pack(side="right", padx=20)

        cuerpo = tk.Frame(self, bg=FONDO)
        cuerpo.pack(fill="both", expand=True)

        # Menú lateral izquierdo y área de contenido derecha.
        menu = tk.Frame(cuerpo, bg="#E8F5E9", width=225)
        menu.pack(side="left", fill="y")
        menu.pack_propagate(False)

        self.contenido = tk.Frame(cuerpo, bg=FONDO)
        self.contenido.pack(side="right", fill="both", expand=True)

        # Opciones del menú según el perfil (texto del botón, función que abre).
        opciones = []

        # MENÚ DEL DENUNCIANTE: inicio, nueva denuncia, mis denuncias y solicitar edición.
        if rol == "Usuario":
            opciones = [
                ("Inicio", self.v_inicio),
                ("Nueva denuncia", self.v_nueva_denuncia),
                ("Mis denuncias", self.v_mis_denuncias),
                ("Solicitar edición", self.v_solicitar_edicion)
            ]

        # MENÚ DEL ADMINISTRADOR: acceso completo (denuncias, edición, usuarios, estadísticas, exportar, MySQL).
        elif rol == "Administrador":
            opciones = [
                ("Panel general", self.v_inicio),
                ("Gestión de denuncias", self.v_denuncias),
                ("Gestión de edición", self.v_solicitudes),
                ("Usuarios y perfiles", self.v_usuarios),
                ("Estadísticas", self.v_estadisticas),
                ("Exportar información", self.v_exportar),
                ("Conexión MySQL", self.v_mysql)
            ]

        # MENÚ DEL SUPERVISOR: gestiona denuncias y solicitudes de edición.
        elif rol == "Supervisor":
            opciones = [
                ("Panel general", self.v_inicio),
                ("Gestión de denuncias", self.v_denuncias),
                ("Solicitudes de edición", self.v_solicitudes)
            ]

        # MENÚ DEL ANALISTA: panel general, estadísticas y exportación (solo análisis).
        elif rol == "Analista":
            opciones = [
                ("Panel general", self.v_inicio),
                ("Estadísticas", self.v_estadisticas),
                ("Exportar información", self.v_exportar)
            ]

        # Crea un botón por cada opción del menú, más el botón «Cerrar sesión».
        for texto, funcion in opciones:
            boton(
                menu, texto, funcion, VERDE
            ).pack(fill="x", padx=12, pady=5)

        tk.Frame(menu, bg="#A5D6A7", height=1).pack(
            fill="x", padx=12, pady=15
        )

        boton(
            menu, "Cerrar sesión", self.mostrar_login, ROJO
        ).pack(fill="x", padx=12, pady=5)

        # Muestra la pantalla de inicio al entrar.
        self.v_inicio()

    # --------------------------------------------------------
    # INICIO / RESUMEN
    # --------------------------------------------------------

    # [INICIO] Panel principal con tarjetas de resumen.
    # Denunciante: ve solo sus cifras. Admin/Supervisor: ve cifras globales y las últimas denuncias.
    def v_inicio(self):
        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Panel principal",
            "Sistema centralizado de denuncias ambientales de Bolivia."
        )

        rol = self.usuario["rol"]

        # El Analista tiene un panel general independiente del centro
        # de análisis: indicadores globales, distribución y actividad reciente.
        # El Analista tiene su propio panel general (v_panel_analista).
        if rol == "Analista":
            self.v_panel_analista()
            return

        try:
            # Tarjetas: SQL.RESUMEN_DENUNCIAS (total / en atención / concluidas)
            r = Datos.resumen_denuncias(
                self.usuario["id"] if rol == "Usuario" else None
            )
            datos = {"total": r["total"]}
            pendientes = {"total": r["en_atencion"]}
            concluidas = {"total": r["concluidas"]}
            es_staff = rol in ("Administrador", "Supervisor")
            if es_staff:
                # SQL.RESUMEN_SOLICITUDES + SQL.TOTAL_EVIDENCIAS
                plataforma = Datos.resumen_plataforma()
                # SQL.ULTIMAS_DENUNCIAS (tabla de últimas denuncias)
                ultimas = Datos.ultimas_denuncias(6)

            caja = tk.Frame(self.contenido, bg=FONDO)
            caja.pack(fill="x", padx=20, pady=20)

            tarjetas = [
                ("Denuncias visibles", datos["total"], VERDE),
                ("En atención", pendientes["total"], "#EF6C00"),
                ("Concluidas", concluidas["total"], AZUL)
            ]
            if es_staff:
                tarjetas += [
                    ("Solicitudes pendientes", plataforma["pendientes"], ROJO),
                    ("Evidencias adjuntas", plataforma["evidencias"], "#6A1B9A")
                ]

            for texto, valor, color in tarjetas:
                card = tk.Frame(
                    caja, bg=BLANCO, padx=25, pady=22,
                    highlightbackground="#DDDDDD",
                    highlightthickness=1
                )
                card.pack(side="left", fill="both", expand=True, padx=7)

                tk.Label(
                    card, text=texto, bg=BLANCO,
                    fg="#555555", font=("Segoe UI", 10)
                ).pack()

                tk.Label(
                    card, text=str(valor), bg=BLANCO,
                    fg=color, font=("Segoe UI", 28, "bold")
                ).pack(pady=8)

            if es_staff:
                self.bloque_ultimas_denuncias(
                    self.contenido, ultimas, con_detalle=True
                )

            tk.Label(
                self.contenido,
                text="Protegemos nuestro patrimonio natural.\n"
                     "Cada reporte ciudadano ayuda a conservar la Amazonía boliviana.",
                bg=VERDE_CLARO,
                fg=VERDE,
                font=("Segoe UI", 14, "bold"),
                justify="center",
                pady=30 if not es_staff else 14
            ).pack(fill="x", padx=28, pady=25 if not es_staff else 8)

        except Error as e:
            messagebox.showerror("MySQL", str(e))

    # [INTERFAZ DEL ANALISTA] Panel general: indicadores globales, estados, rankings y actividad reciente.
    def v_panel_analista(self):
        """Resumen ejecutivo global; el módulo Estadísticas conserva sus gráficos."""
        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Panel general del Analista",
            "Resumen global de EcoAlerta Bolivia: registros, usuarios, evidencias y actividad."
        )

        try:
            conteo = Datos.conteo_por_estado()
            plataforma = Datos.resumen_plataforma()
            top_cat = Datos.top_categorias(5)
            top_dep = Datos.top_departamentos(5)
            denuncias = Datos.ultimas_denuncias(5)
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        estados = {e: int(conteo.get(e, 0)) for e in ESTADOS}
        total = sum(conteo.values())
        categorias = {r["nombre"]: int(r["total"]) for r in top_cat}
        departamentos = {r["nombre"]: int(r["total"]) for r in top_dep}
        usuarios = {"ciudadanos": plataforma["ciudadanos"],
                    "equipo": plataforma["equipo"]}
        evidencias = {"total": plataforma["evidencias"]}
        solicitudes = {"total": plataforma["solicitudes"],
                       "pendientes": plataforma["pendientes"]}

        def numero(dato, clave):
            return int((dato or {}).get(clave) or 0)

        # Tarjetas ejecutivas con datos de toda la plataforma.
        tarjetas = [
            ("DENUNCIAS REGISTRADAS", total, VERDE),
            ("CIUDADANOS REGISTRADOS", numero(usuarios, "ciudadanos"), AZUL),
            ("EQUIPO ADMINISTRATIVO", numero(usuarios, "equipo"), "#6A1B9A"),
            ("EVIDENCIAS ADJUNTAS", numero(evidencias, "total"), "#EF6C00"),
            ("SOLICITUDES PENDIENTES", numero(solicitudes, "pendientes"), ROJO),
        ]
        fila = tk.Frame(self.contenido, bg=FONDO)
        fila.pack(fill="x", padx=18, pady=(14, 10))
        for texto, valor, color in tarjetas:
            tarjeta = tk.Frame(
                fila, bg=BLANCO, padx=12, pady=14,
                highlightbackground="#D9E1DA", highlightthickness=1
            )
            tarjeta.pack(side="left", fill="both", expand=True, padx=5)
            tk.Label(
                tarjeta, text=texto, bg=BLANCO, fg="#59635B",
                font=("Segoe UI", 8, "bold"), wraplength=145, justify="center"
            ).pack(fill="x")
            tk.Label(
                tarjeta, text=f"{valor:,}", bg=BLANCO, fg=color,
                font=("Segoe UI", 23, "bold")
            ).pack(pady=(7, 1))

        # Distribución global por estado y ranking por categoría/departamento.
        zona = tk.Frame(self.contenido, bg=FONDO)
        zona.pack(fill="both", expand=True, padx=23, pady=8)

        def crear_bloque(padre, encabezado):
            bloque = tk.Frame(
                padre, bg=BLANCO, padx=15, pady=12,
                highlightbackground="#D9E1DA", highlightthickness=1
            )
            tk.Label(
                bloque, text=encabezado, bg=BLANCO, fg=VERDE_OSCURO,
                font=("Segoe UI", 11, "bold")
            ).pack(anchor="w", pady=(0, 9))
            return bloque

        izquierda = tk.Frame(zona, bg=FONDO)
        izquierda.pack(side="left", fill="both", expand=True, padx=(0, 7))
        derecha = tk.Frame(zona, bg=FONDO)
        derecha.pack(side="left", fill="both", expand=True, padx=(7, 0))

        bloque_estado = crear_bloque(izquierda, "ESTADO DE TODAS LAS DENUNCIAS")
        bloque_estado.pack(fill="x", pady=(0, 12))
        for estado in ESTADOS:
            cantidad = estados[estado]
            porcentaje = (cantidad / total * 100) if total else 0
            linea = tk.Frame(bloque_estado, bg=BLANCO)
            linea.pack(fill="x", pady=4)
            tk.Label(
                linea, text=estado, width=16, anchor="w",
                bg=BLANCO, fg="#424B44", font=("Segoe UI", 9)
            ).pack(side="left")
            barra_fondo = tk.Frame(linea, bg="#E8EEE9", height=13)
            barra_fondo.pack(side="left", fill="x", expand=True, padx=6)
            barra_fondo.pack_propagate(False)
            if total:
                tk.Frame(
                    barra_fondo, bg=VERDE if estado == "Concluido" else "#E59A36",
                    width=max(2, int(180 * porcentaje / 100))
                ).pack(side="left", fill="y")
            tk.Label(
                linea, text=f"{cantidad}  ({porcentaje:.1f}%)",
                width=13, anchor="e", bg=BLANCO, fg="#424B44",
                font=("Segoe UI", 9, "bold")
            ).pack(side="right")

        bloque_solicitudes = crear_bloque(
            izquierda, "SOLICITUDES DE EDICIÓN"
        )
        bloque_solicitudes.pack(fill="x")
        tk.Label(
            bloque_solicitudes,
            text=f"Total recibidas: {numero(solicitudes, 'total')}\n"
                 f"Pendientes de revisión: {numero(solicitudes, 'pendientes')}",
            bg=BLANCO, fg="#424B44", justify="left",
            font=("Segoe UI", 10), pady=4
        ).pack(anchor="w")

        bloque_cat = crear_bloque(derecha, "CATEGORÍAS CON MÁS DENUNCIAS")
        bloque_cat.pack(fill="x", pady=(0, 12))
        ranking_cat = sorted(categorias.items(), key=lambda x: x[1], reverse=True)[:5]
        if ranking_cat:
            for nombre, cantidad in ranking_cat:
                tk.Label(
                    bloque_cat, text=f"• {nombre}: {cantidad}",
                    bg=BLANCO, fg="#424B44", anchor="w",
                    font=("Segoe UI", 9), wraplength=390, justify="left"
                ).pack(fill="x", pady=2)
        else:
            tk.Label(bloque_cat, text="Todavía no hay denuncias registradas.",
                     bg=BLANCO, fg="#777777").pack(anchor="w")

        bloque_dep = crear_bloque(derecha, "DEPARTAMENTOS CON MÁS DENUNCIAS")
        bloque_dep.pack(fill="x")
        ranking_dep = sorted(departamentos.items(), key=lambda x: x[1], reverse=True)[:5]
        if ranking_dep:
            for nombre, cantidad in ranking_dep:
                proporcion = (cantidad / total * 100) if total else 0
                tk.Label(
                    bloque_dep, text=f"• {nombre}: {cantidad} ({proporcion:.1f}%)",
                    bg=BLANCO, fg="#424B44", anchor="w",
                    font=("Segoe UI", 9)
                ).pack(fill="x", pady=2)
        else:
            tk.Label(bloque_dep, text="Todavía no hay datos por departamento.",
                     bg=BLANCO, fg="#777777").pack(anchor="w")

        # Actividad reciente de toda la plataforma.
        self.bloque_ultimas_denuncias(self.contenido, denuncias)

    # --------------------------------------------------------
    # UBICACIONES
    # --------------------------------------------------------

    # Ayudas de ubicación: departamentos y provincias desde la BD.
    def cargar_departamentos(self):
        return Datos.departamentos()

    def cargar_provincias(self, departamento_id):
        return Datos.provincias(departamento_id)

    # --------------------------------------------------------
    # NUEVA DENUNCIA
    # --------------------------------------------------------

    # [INTERFAZ DEL DENUNCIANTE] Formulario para registrar una denuncia ambiental.
    # Categoría, ubicación (departamento/provincia/comunidad), descripción y evidencias.
    def v_nueva_denuncia(self):
        if self.usuario["rol"] != "Usuario":
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Registrar denuncia ambiental",
            "Describe los hechos y adjunta las evidencias disponibles."
        )

        formulario = tk.Frame(self.contenido, bg=BLANCO, padx=22, pady=15)
        formulario.pack(fill="both", expand=True, padx=22, pady=8)

        tk.Label(
            formulario, text="Categoría",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        # Selector de categoría de la denuncia.
        categoria = ttk.Combobox(
            formulario, values=self.nombres_categorias(),
            state="readonly", width=48
        )
        categoria.pack(anchor="w", pady=5)
        categoria.current(0)

        departamentos = self.cargar_departamentos()
        mapa_deptos = {d["nombre"]: d["id"] for d in departamentos}

        if not departamentos:
            messagebox.showwarning(
                "Datos faltantes",
                "La tabla «departamentos» está vacía.\n"
                "Ejecuta el archivo datos_iniciales.sql en MySQL Workbench "
                "para cargar departamentos, provincias y categorías."
            )

        tk.Label(
            formulario, text="Departamento",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(8, 0))

        departamento = ttk.Combobox(
            formulario, values=list(mapa_deptos),
            state="readonly", width=48
        )
        departamento.pack(anchor="w", pady=5)

        tk.Label(
            formulario, text="Provincia",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(8, 0))

        provincia = ttk.Combobox(
            formulario, state="readonly", width=48
        )
        provincia.pack(anchor="w", pady=5)

        info_prov = tk.Label(
            formulario,
            text="Elige un departamento para ver sus provincias.",
            bg=BLANCO, fg="#777777", font=("Segoe UI", 8)
        )
        info_prov.pack(anchor="w")

        tk.Label(
            formulario, text="Comunidad (opcional)",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(8, 0))

        comunidad = ttk.Entry(formulario, width=51)
        comunidad.pack(anchor="w", pady=5)

        tk.Label(
            formulario, text="Descripción de los hechos",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(8, 0))

        descripcion = tk.Text(formulario, height=5, width=75)
        descripcion.pack(fill="x", pady=5)

        # Al elegir un departamento se cargan solo sus provincias.
        def cambiar_departamento(event=None):
            nombre = departamento.get()
            if not nombre:
                return
            filas = self.cargar_provincias(mapa_deptos[nombre])
            provincia["values"] = [p["nombre"] for p in filas]
            provincia.set("")
            info_prov.config(
                text="%d provincias de %s: elige una de la lista."
                     % (len(filas), nombre),
                fg=VERDE
            )
            # abre la lista de provincias automáticamente
            provincia.after(
                120,
                lambda: (provincia.focus_set(),
                         provincia.event_generate("<Down>"))
            )

        departamento.bind(
            "<<ComboboxSelected>>", cambiar_departamento
        )

        # Adjuntar evidencias (imágenes, videos, PDF).
        def seleccionar_archivos():
            archivos = filedialog.askopenfilenames(
                title="Seleccionar evidencias",
                filetypes=[
                    ("Archivos permitidos",
                     "*.jpg *.jpeg *.png *.mp4 *.mov *.pdf"),
                    ("Todos los archivos", "*.*")
                ]
            )
            self.archivos = list(archivos)
            lista.delete(0, tk.END)
            for archivo in self.archivos:
                lista.insert(tk.END, os.path.basename(archivo))

        tk.Label(
            formulario, text="Evidencias",
            bg=BLANCO, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(8, 0))

        fila = tk.Frame(formulario, bg=BLANCO)
        fila.pack(fill="x")

        lista = tk.Listbox(fila, height=3)
        lista.pack(side="left", fill="x", expand=True)

        acciones = tk.Frame(fila, bg=BLANCO)
        acciones.pack(side="left", padx=10)

        boton(
            acciones, "Agregar archivos", seleccionar_archivos,
            AZUL
        ).pack(fill="x", pady=3)

        # Quitar una evidencia de la lista antes de guardar.
        def quitar_archivo():
            seleccion = lista.curselection()
            if not seleccion:
                return
            indice = seleccion[0]
            lista.delete(indice)
            self.archivos.pop(indice)

        boton(
            acciones, "Quitar archivo", quitar_archivo, ROJO
        ).pack(fill="x", pady=3)

        # Valida los datos, pide confirmación y guarda la denuncia con sus evidencias.
        def guardar():
            texto = descripcion.get("1.0", "end").strip()

            if not departamento.get() or not provincia.get():
                messagebox.showwarning(
                    "Ubicación", "Selecciona departamento y provincia."
                )
                return

            if not texto:
                messagebox.showwarning(
                    "Descripción", "La descripción es obligatoria."
                )
                return

            if not messagebox.askyesno(
                "Confirmar denuncia",
                "¿Estás seguro de guardar esta denuncia?"
            ):
                return

            try:
                depto_id = mapa_deptos[departamento.get()]

                prov = Datos.provincia_id(depto_id, provincia.get())
                cat = Datos.categoria_id(categoria.get())

                if not prov or not cat:
                    messagebox.showerror(
                        "Datos", "No se encontró la categoría o provincia."
                    )
                    return

                Datos.crear_denuncia(
                    self.usuario["id"], cat["id"], depto_id, prov["id"],
                    comunidad.get().strip(), texto, self.archivos
                )

                self.archivos = []

                messagebox.showinfo(
                    "Denuncia registrada",
                    f"Tu denuncia fue guardada correctamente.\n"
                    f"Puedes seguir su estado en «Mis denuncias»."
                )

                self.v_mis_denuncias()

            except (Error, ValueError, OSError) as e:
                messagebox.showerror("Error al guardar", str(e))

        boton(
            formulario, "GUARDAR DENUNCIA", guardar
        ).pack(anchor="e", pady=14)

    # --------------------------------------------------------
    # CONSULTA DE DENUNCIAS
    # --------------------------------------------------------

    # Consulta denuncias: solo las propias (denunciante) o todas (staff).
    def obtener_denuncias(self, propias=False):
        return Datos.denuncias(self.usuario["id"] if propias else None)

    # [INTERFAZ DEL DENUNCIANTE] «Mis denuncias»: tabla con el estado y seguimiento de sus reportes.
    def v_mis_denuncias(self):
        if self.usuario["rol"] != "Usuario":
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Mis denuncias",
            "Consulta el estado y seguimiento de tus reportes."
        )

        filas = self.obtener_denuncias(propias=True)


        columnas = (
            "Categoría", "Departamento", "Provincia",
            "Estado", "Creado en", "Actualizado en", "Descripción"
        )
        def refrescar():
            tv.delete(*tv.get_children())
            for d in obtener():
                tv.insert(
                    "", "end",
                    values=(
                        d["categoria"], d["departamento"],
                        d["provincia"], d["estado"], d["creado_en"],
                        d["actualizado_en"], d["descripcion"][:80]
                    )
                )

        obtener = barra_busqueda(self.contenido, filas, refrescar)
        tv = tabla(self.contenido, columnas, (180, 120, 130, 110, 150, 150, 300))
        refrescar()

    # --------------------------------------------------------
    # GESTIÓN ADMINISTRATIVA DE DENUNCIAS
    # --------------------------------------------------------

    # [INTERFAZ DE ADMINISTRADOR / SUPERVISOR] Gestión de denuncias.
    # Tabla con buscador; doble clic abre el detalle; permite cambiar estado y exportar a Excel.
    def v_denuncias(self):
        if self.usuario["rol"] not in ("Administrador", "Supervisor"):
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Gestión de denuncias",
            "Doble clic sobre una denuncia para ver su detalle completo."
        )

        try:
            filas = self.obtener_denuncias()
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        columnas = (
            "Usuario", "Categoría", "Departamento",
            "Provincia", "Comunidad", "Estado", "Creado en", "Actualizado en"
        )

        def refrescar():
            tv.delete(*tv.get_children())
            for d in obtener():
                tv.insert(
                    "", "end", iid=str(d["id"]), tags=(d["estado"],),
                    values=(
                        d["correo"], d["categoria"],
                        d["departamento"], d["provincia"],
                        d["comunidad"] or "—",
                        d["estado"], d["creado_en"], d["actualizado_en"]
                    )
                )

        obtener = barra_busqueda(self.contenido, filas, refrescar)

        tv = tabla(
            self.contenido, columnas,
            (180, 180, 115, 125, 135, 105, 145, 145)
        )
        for estado, (fondo, _) in COLORES_ESTADO.items():
            tv.tag_configure(estado, background=fondo)
        refrescar()

        acciones = tk.Frame(self.contenido, bg=FONDO)
        acciones.pack(fill="x", padx=20, pady=8)

        # Devuelve el id de la denuncia seleccionada (o avisa si no hay ninguna).
        def seleccion():
            elegido = tv.selection()
            if not elegido:
                messagebox.showwarning(
                    "Seleccionar", "Selecciona una denuncia."
                )
                return None
            return int(elegido[0])

        def ver_detalle():
            denuncia_id = seleccion()
            if denuncia_id is not None:
                self.mostrar_detalle_denuncia(denuncia_id, self.v_denuncias)

        def cambiar_estado():
            denuncia_id = seleccion()
            if denuncia_id is not None:
                self.ventana_estado_denuncia(denuncia_id, self.v_denuncias)

        def doble_clic(evento):
            fila = tv.identify_row(evento.y)
            if fila:
                self.mostrar_detalle_denuncia(int(fila), self.v_denuncias)

        # Doble clic en una fila abre el detalle completo de la denuncia.
        tv.bind("<Double-1>", doble_clic)

        boton(
            acciones, "Ver detalle", ver_detalle, AZUL
        ).pack(side="left", padx=4)

        boton(
            acciones, "Cambiar estado / observación", cambiar_estado
        ).pack(side="left", padx=4)

        boton(
            acciones, "Exportar a Excel",
            lambda: exportar_excel(obtener()), AZUL
        ).pack(side="right", padx=4)

    # [ADMIN / SUPERVISOR] Ventana para cambiar el estado de una denuncia y dejar observaciones (queda en el historial).
    def ventana_estado_denuncia(self, denuncia_id, al_terminar=None):
        """Ventana para cambiar el estado y dejar observaciones."""
        ventana = tk.Toplevel(self)
        ventana.title("Actualizar denuncia")
        ventana.geometry("460x380")
        ventana.configure(bg=BLANCO)
        ventana.transient(self)
        ventana.grab_set()

        try:
            actual = Datos.estado_denuncia(denuncia_id)
        except Error as e:
            ventana.destroy()
            messagebox.showerror("MySQL", str(e))
            return
        if not actual:
            ventana.destroy()
            return

        tk.Label(
            ventana, text="Actualizar estado de la denuncia",
            bg=BLANCO, fg=VERDE, font=("Segoe UI", 15, "bold")
        ).pack(pady=(15, 2))
        tk.Label(
            ventana, text="Estado actual: %s" % actual["estado"],
            bg=BLANCO, fg="#555555", font=("Segoe UI", 10)
        ).pack(pady=(0, 10))

        tk.Label(ventana, text="Nuevo estado:", bg=BLANCO).pack(
            anchor="w", padx=25
        )
        estado = ttk.Combobox(ventana, values=ESTADOS, state="readonly")
        estado.pack(fill="x", padx=25, pady=5)
        estado.set(
            actual["estado"] if actual["estado"] in ESTADOS else "En revisión"
        )

        tk.Label(ventana, text="Observaciones:", bg=BLANCO).pack(
            anchor="w", padx=25
        )
        obs = tk.Text(ventana, height=7, wrap="word")
        obs.pack(fill="x", padx=25, pady=5)

        def guardar():
            nuevo = estado.get()
            if nuevo not in ESTADOS:
                return
            observacion = obs.get("1.0", "end").strip()
            try:
                anterior = Datos.estado_denuncia(denuncia_id)
                if not anterior:
                    return
                Datos.cambiar_estado_denuncia(
                    denuncia_id, self.usuario["id"],
                    anterior["estado"], nuevo, observacion
                )
            except Error as e:
                messagebox.showerror("MySQL", str(e))
                return
            ventana.destroy()
            if al_terminar:
                al_terminar()

        boton(ventana, "GUARDAR ACTUALIZACIÓN", guardar).pack(pady=12)

    # [ADMIN / SUPERVISOR] Vista completa de una denuncia en 4 pestañas:
    # Resumen, Evidencias (con vista previa), Historial de estados y Solicitudes de edición.
    def mostrar_detalle_denuncia(self, denuncia_id, al_cambiar=None):
        """Vista completa de una denuncia para Administrador/Supervisor."""
        if self.usuario["rol"] not in ("Administrador", "Supervisor"):
            return

        try:
            d = Datos.detalle_denuncia(denuncia_id)
            if not d:
                messagebox.showwarning(
                    "Detalle", "No se encontró la denuncia."
                )
                return
            evidencias = Datos.evidencias(denuncia_id)
            historial = Datos.historial(denuncia_id)
            solicitudes = Datos.solicitudes_de_denuncia(denuncia_id)
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        fondo_e, texto_e = COLORES_ESTADO.get(d["estado"], (VERDE_CLARO, VERDE))
        dias = max(0, (datetime.now() - a_fecha(d["creado_en"])).days)
        ubicacion = "  ·  ".join(
            x for x in (d["departamento"], d["provincia"], d["comunidad"]) if x
        )

        v = tk.Toplevel(self)
        v.title("Detalle de denuncia | %s" % d["categoria"])
        v.geometry("1040x800")
        v.minsize(920, 660)
        v.configure(bg=FONDO)

        # ---------- Cabecera ----------
        cab = tk.Frame(v, bg=VERDE_OSCURO)
        cab.pack(fill="x")
        tk.Label(
            cab, text="DETALLE DE DENUNCIA", bg=VERDE_OSCURO,
            fg="#C8E6C9", font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=22, pady=(14, 0))
        tk.Label(
            cab, text=d["categoria"], bg=VERDE_OSCURO, fg=BLANCO,
            font=("Segoe UI", 20, "bold")
        ).pack(anchor="w", padx=22)
        tk.Label(
            cab, text="📍  " + ubicacion, bg=VERDE_OSCURO, fg="#E8F5E9",
            font=("Segoe UI", 10)
        ).pack(anchor="w", padx=22, pady=(2, 0))
        linea = tk.Frame(cab, bg=VERDE_OSCURO)
        linea.pack(fill="x", padx=22, pady=(8, 14))
        tk.Label(
            linea, text="  %s  " % d["estado"].upper(),
            bg=fondo_e, fg=texto_e, font=("Segoe UI", 9, "bold"), pady=2
        ).pack(side="left")
        tk.Label(
            linea,
            text="Registrada: %s    ·    Última actualización: %s    ·    "
                 "Hace %d día(s)" % (
                     fmt_fecha(d["creado_en"]),
                     fmt_fecha(d["actualizado_en"]), dias
                 ),
            bg=VERDE_OSCURO, fg="#C8E6C9", font=("Segoe UI", 9)
        ).pack(side="left", padx=14)

        # ---------- Pie con acciones (se empaqueta antes del cuerpo) ----------
        pie = tk.Frame(v, bg=FONDO)
        pie.pack(side="bottom", fill="x", padx=18, pady=10)

        def refrescar_y_cerrar():
            v.destroy()
            if al_cambiar:
                al_cambiar()

        def resumen_texto():
            return (
                "DETALLE DE DENUNCIA\nCategoría: %s\nEstado: %s\n"
                "Ciudadano: %s %s (%s)\n"
                "Ubicación: %s / %s / %s\n"
                "Registrada: %s\n\nDescripción:\n%s\n\nObservaciones:\n%s" % (
                    d["categoria"], d["estado"],
                    d["nombre"], d["apellido"], d["correo"],
                    d["departamento"], d["provincia"],
                    d["comunidad"] or "Comunidad no indicada",
                    fmt_fecha(d["creado_en"]), d["descripcion"],
                    d["observaciones"] or "Sin observaciones"
                )
            )

        def copiar():
            v.clipboard_clear()
            v.clipboard_append(resumen_texto())
            messagebox.showinfo(
                "Copiado",
                "El resumen de la denuncia se copió al portapapeles.",
                parent=v
            )

        boton(
            pie, "Cambiar estado / observación",
            lambda: self.ventana_estado_denuncia(
                denuncia_id, refrescar_y_cerrar
            )
        ).pack(side="left")
        boton(pie, "Copiar resumen", copiar, AZUL).pack(side="left", padx=8)
        boton(pie, "Cerrar", v.destroy, "#757575").pack(side="right")

        # ---------- Piezas reutilizables ----------
        def tarjeta(padre, encabezado, pares, acento=VERDE):
            c = tk.Frame(
                padre, bg=BLANCO,
                highlightbackground="#D9E1DA", highlightthickness=1
            )
            tk.Frame(c, bg=acento, width=5).pack(side="left", fill="y")
            cuerpo = tk.Frame(c, bg=BLANCO, padx=14, pady=10)
            cuerpo.pack(side="left", fill="both", expand=True)
            tk.Label(
                cuerpo, text=encabezado, bg=BLANCO, fg=VERDE_OSCURO,
                font=("Segoe UI", 10, "bold")
            ).pack(anchor="w", pady=(0, 6))
            for clave, valor in pares:
                fila = tk.Frame(cuerpo, bg=BLANCO)
                fila.pack(fill="x", pady=2)
                tk.Label(
                    fila, text=clave.upper(), bg=BLANCO, fg="#6B746D",
                    font=("Segoe UI", 8, "bold")
                ).pack(anchor="w")
                tk.Label(
                    fila, text=str(valor), bg=BLANCO, fg="#222222",
                    font=("Segoe UI", 11), wraplength=240, justify="left"
                ).pack(anchor="w")
            return c

        def bloque_texto(padre, encabezado, texto, alto, vacio, acento=VERDE):
            c = tk.Frame(
                padre, bg=BLANCO,
                highlightbackground="#D9E1DA", highlightthickness=1
            )
            tk.Frame(c, bg=acento, width=5).pack(side="left", fill="y")
            cuerpo = tk.Frame(c, bg=BLANCO, padx=14, pady=10)
            cuerpo.pack(side="left", fill="both", expand=True)
            tk.Label(
                cuerpo, text=encabezado, bg=BLANCO, fg=VERDE_OSCURO,
                font=("Segoe UI", 10, "bold")
            ).pack(anchor="w", pady=(0, 6))
            marco = tk.Frame(cuerpo, bg=BLANCO)
            marco.pack(fill="both", expand=True)
            sb = ttk.Scrollbar(marco)
            caja = tk.Text(
                marco, height=alto, wrap="word", relief="flat",
                bg="#FAFBFA", font=("Segoe UI", 11), padx=10, pady=8,
                spacing3=3, yscrollcommand=sb.set
            )
            sb.config(command=caja.yview)
            caja.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            caja.insert("1.0", texto if texto else vacio)
            if not texto:
                caja.config(fg="#888888")
            caja.config(state="disabled")
            return c

        def lector(padre, tv, textos):
            """Panel que muestra completo el texto de la fila elegida."""
            caja = tk.Label(
                padre, bg=BLANCO, fg="#555555", anchor="w", justify="left",
                wraplength=900, padx=14, pady=10, font=("Segoe UI", 10),
                highlightbackground="#D9E1DA", highlightthickness=1,
                text="Selecciona una fila para leer su contenido completo."
            )
            caja.pack(fill="x", padx=20, pady=(0, 12))

            def mostrar(_=None):
                elegido = tv.selection()
                if elegido:
                    caja.config(text=textos.get(elegido[0], ""), fg="#222222")

            tv.bind("<<TreeviewSelect>>", mostrar)

        # Contenedor de pestañas del detalle de la denuncia.
        libro = ttk.Notebook(v)
        libro.pack(fill="both", expand=True, padx=18, pady=(12, 0))

        # ======================= Pestaña 1: Resumen =======================
        t_resumen = tk.Frame(libro, bg=FONDO)
        libro.add(t_resumen, text="  📋 Resumen  ")

        # Línea de progreso del estado
        paso = ESTADOS.index(d["estado"]) if d["estado"] in ESTADOS else 0
        progreso = tk.Frame(
            t_resumen, bg=BLANCO,
            highlightbackground="#D9E1DA", highlightthickness=1
        )
        progreso.pack(fill="x", padx=10, pady=(12, 6))
        interior = tk.Frame(progreso, bg=BLANCO, padx=16, pady=12)
        interior.pack(fill="x")
        for i, nombre_estado in enumerate(ESTADOS):
            alcanzado = i <= paso
            color_paso = VERDE if alcanzado else "#CFD8D1"
            if alcanzado and i == paso:
                color_paso = texto_e
            tk.Label(
                interior,
                text=("✓" if i < paso else str(i + 1)),
                bg=color_paso, fg=BLANCO, width=3,
                font=("Segoe UI", 10, "bold")
            ).pack(side="left")
            tk.Label(
                interior, text=" " + nombre_estado, bg=BLANCO,
                fg="#222222" if alcanzado else "#8A938C",
                font=("Segoe UI", 10, "bold" if i == paso else "normal")
            ).pack(side="left")
            if i < len(ESTADOS) - 1:
                tk.Frame(
                    interior, height=3,
                    bg=VERDE if i < paso else "#CFD8D1"
                ).pack(side="left", fill="x", expand=True, padx=10)

        fila_tarjetas = tk.Frame(t_resumen, bg=FONDO)
        fila_tarjetas.pack(fill="x", padx=10, pady=6)
        for i in range(3):
            fila_tarjetas.columnconfigure(i, weight=1, uniform="tj")

        tarjeta(fila_tarjetas, "CIUDADANO", [
            ("Nombre", "%s %s" % (d["nombre"], d["apellido"])),
            ("Correo", d["correo"]),
            ("Carnet de identidad", d["ci"] or "No registrado"),
            ("Denuncias registradas", d["total_ciudadano"]),
        ], AZUL).grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        tarjeta(fila_tarjetas, "UBICACIÓN", [
            ("Departamento", d["departamento"]),
            ("Provincia", d["provincia"]),
            ("Comunidad", d["comunidad"] or "No indicada"),
        ], VERDE).grid(row=0, column=1, sticky="nsew", padx=6)

        tarjeta(fila_tarjetas, "SEGUIMIENTO", [
            ("Estado actual", d["estado"]),
            ("Evidencias adjuntas", len(evidencias)),
            ("Cambios de estado", len(historial)),
            ("Solicitudes de edición", len(solicitudes)),
        ], "#EF6C00").grid(row=0, column=2, sticky="nsew", padx=(6, 0))

        bloque_texto(
            t_resumen, "DESCRIPCIÓN DE LOS HECHOS", d["descripcion"], 7,
            "Sin descripción."
        ).pack(fill="both", expand=True, padx=10, pady=6)
        bloque_texto(
            t_resumen, "OBSERVACIONES DEL EQUIPO", d["observaciones"], 3,
            "Aún no hay observaciones registradas.", "#6A1B9A"
        ).pack(fill="x", padx=10, pady=(0, 10))

        # ====================== Pestaña 2: Evidencias =====================
        t_evid = tk.Frame(libro, bg=FONDO)
        libro.add(t_evid, text="  📎 Evidencias (%d)  " % len(evidencias))

        if not evidencias:
            tk.Label(
                t_evid, text="Esta denuncia no tiene evidencias adjuntas.",
                bg=FONDO, fg="#777777", font=("Segoe UI", 12)
            ).pack(pady=50)
        else:
            panel = ttk.PanedWindow(t_evid, orient="horizontal")
            panel.pack(fill="both", expand=True, padx=10, pady=10)
            izq = tk.Frame(panel, bg=FONDO)
            der = tk.Frame(
                panel, bg=BLANCO,
                highlightbackground="#D9E1DA", highlightthickness=1
            )
            panel.add(izq, weight=2)
            panel.add(der, weight=3)

            tk.Label(
                izq, text="ARCHIVOS ADJUNTOS (%d)" % len(evidencias),
                bg=FONDO, fg=VERDE_OSCURO, font=("Segoe UI", 10, "bold")
            ).pack(anchor="w", padx=20, pady=(4, 0))
            tv_e = tabla(
                izq, ("Tipo", "Archivo", "Tamaño", "Estado"),
                (60, 200, 70, 90)
            )
            por_iid = {}
            for ev in evidencias:
                iid = str(ev["id"])
                por_iid[iid] = ev
                ext = (ev["tipo_archivo"] or
                       os.path.splitext(ev["nombre_archivo"])[1]).lower()
                existe = resolver_ruta_evidencia(ev["ruta_archivo"]) is not None
                tv_e.insert("", "end", iid=iid, values=(
                    "%s %s" % (icono_archivo(ext), ext or ""),
                    ev["nombre_archivo"], fmt_tamano(ev["tamano"]),
                    "Disponible" if existe else "No encontrado"
                ))

            tk.Label(
                der, text="VISTA PREVIA", bg=BLANCO, fg=VERDE_OSCURO,
                font=("Segoe UI", 10, "bold")
            ).pack(anchor="w", padx=16, pady=(12, 6))
            marco_img = tk.Frame(der, bg="#F1F4F2", width=480, height=310)
            marco_img.pack(padx=16)
            marco_img.pack_propagate(False)
            vista = tk.Label(
                marco_img, bg="#F1F4F2", fg="#6B746D", justify="center",
                font=("Segoe UI", 11), wraplength=440,
                text="Selecciona una evidencia de la lista."
            )
            vista.pack(fill="both", expand=True)
            vista._foto_ref = None

            info = tk.Frame(der, bg=BLANCO)
            info.pack(fill="x", padx=16, pady=10)
            datos_ev = {}
            for clave in ("Nombre", "Tipo", "Tamaño", "Subido el", "Ubicación"):
                fila = tk.Frame(info, bg=BLANCO)
                fila.pack(fill="x", pady=2)
                tk.Label(
                    fila, text=clave.upper(), width=11, anchor="w",
                    bg=BLANCO, fg="#6B746D", font=("Segoe UI", 8, "bold")
                ).pack(side="left", anchor="n")
                datos_ev[clave] = tk.Label(
                    fila, text="—", bg=BLANCO, fg="#222222", anchor="w",
                    justify="left", wraplength=380, font=("Segoe UI", 10)
                )
                datos_ev[clave].pack(side="left", fill="x", expand=True)

            def elegida():
                sel = tv_e.selection()
                if not sel:
                    messagebox.showwarning(
                        "Evidencia", "Selecciona una evidencia.", parent=v
                    )
                    return None, None
                ev = por_iid[sel[0]]
                return ev, resolver_ruta_evidencia(ev["ruta_archivo"])

            def previsualizar(_=None):
                sel = tv_e.selection()
                if not sel:
                    return
                ev = por_iid[sel[0]]
                ruta = resolver_ruta_evidencia(ev["ruta_archivo"])
                ext = (ev["tipo_archivo"] or
                       os.path.splitext(ev["nombre_archivo"])[1]).lower()
                def limpiar_imagen_vista():
                    try:
                        vista.config(image="")
                    except tk.TclError:
                        pass
                    vista.image = None
                    vista._foto_ref = None

                def poner_imagen_vista(foto_obj):
                    vista._foto_ref = foto_obj
                    vista.image = foto_obj
                    vista.config(image=foto_obj, text="")

                limpiar_imagen_vista()
                datos_ev["Nombre"].config(text=ev["nombre_archivo"])
                datos_ev["Tipo"].config(
                    text="%s %s" % (icono_archivo(ext), ext or "—")
                )
                datos_ev["Tamaño"].config(text=fmt_tamano(ev["tamano"]))
                datos_ev["Subido el"].config(text=fmt_fecha(ev["creado_en"]))
                datos_ev["Ubicación"].config(
                    text=ruta or "⚠ No se encontró: %s" % ev["ruta_archivo"],
                    fg="#222222" if ruta else ROJO
                )

                # Texto y estado del botón principal según el tipo
                if ext in EXT_IMAGEN:
                    btn_ver.config(text="🔍 Ver imagen")
                elif ext in EXT_VIDEO:
                    btn_ver.config(text="▶ Reproducir video")
                else:
                    btn_ver.config(text="📂 Abrir archivo")
                vista.config(cursor="hand2" if ruta else "")

                if ruta and ext in EXT_IMAGEN:
                    if Image is None:
                        vista.config(
                            text="Instala Pillow para ver la imagen aquí:\n"
                                 "py -m pip install pillow"
                        )
                        return
                    try:
                        im = Image.open(ruta).convert("RGB")
                        im.thumbnail((470, 300))
                        foto = ImageTk.PhotoImage(im)
                        poner_imagen_vista(foto)
                        return
                    except Exception:
                        pass
                if ruta and ext in EXT_VIDEO:
                    mini = miniatura_video(ruta)
                    if mini is not None:
                        foto = ImageTk.PhotoImage(mini)
                        poner_imagen_vista(foto)
                        return
                    vista.config(
                        text="🎬\n\n%s\n\nPulsa «Reproducir video» para verlo." % (
                            ev["nombre_archivo"]) + (
                            "" if cv2 else
                            "\n(Para verlo dentro del programa: "
                            "py -m pip install opencv-python)")
                    )
                    return
                vista.config(
                    text="%s\n\n%s\n\n%s" % (
                        icono_archivo(ext), ev["nombre_archivo"],
                        "Sin vista previa para este tipo de archivo."
                        if ruta else "⚠ El archivo ya no está en el equipo."
                    )
                )

            tv_e.bind("<<TreeviewSelect>>", previsualizar)

            def ver(_=None):
                ev, ruta = elegida()
                if not ev:
                    return
                if not ruta:
                    messagebox.showerror(
                        "Evidencia",
                        "No se encontró el archivo en:\n%s" % ev["ruta_archivo"],
                        parent=v
                    )
                    return
                ext = (ev["tipo_archivo"] or
                       os.path.splitext(ev["nombre_archivo"])[1]).lower()
                try:
                    ver_evidencia_archivo(v, ruta, ev["nombre_archivo"], ext)
                except OSError as e:
                    messagebox.showerror("Evidencia", str(e), parent=v)

            vista.bind("<Button-1>", lambda e: ver())

            def abrir():
                ev, ruta = elegida()
                if not ev:
                    return
                if not ruta:
                    messagebox.showerror(
                        "Evidencia",
                        "No se encontró el archivo en:\n%s" % ev["ruta_archivo"],
                        parent=v
                    )
                    return
                try:
                    abrir_archivo(ruta)
                except OSError as e:
                    messagebox.showerror("Evidencia", str(e), parent=v)

            def abrir_carpeta():
                ev, ruta = elegida()
                if ev and ruta:
                    try:
                        abrir_archivo(os.path.dirname(ruta))
                    except OSError as e:
                        messagebox.showerror("Evidencia", str(e), parent=v)
                elif ev:
                    messagebox.showerror(
                        "Evidencia", "No se encontró el archivo.", parent=v
                    )

            def copiar_ruta():
                ev, ruta = elegida()
                if ev:
                    v.clipboard_clear()
                    v.clipboard_append(ruta or ev["ruta_archivo"])

            def mover(delta):
                ids = tv_e.get_children()
                sel = tv_e.selection()
                i = ids.index(sel[0]) if sel else -1
                j = max(0, min(len(ids) - 1, i + delta))
                tv_e.selection_set(ids[j])
                tv_e.see(ids[j])

            barra = tk.Frame(der, bg=BLANCO)
            barra.pack(fill="x", padx=16, pady=(0, 6))
            btn_ver = boton(barra, "🔍 Ver", ver, VERDE)
            btn_ver.pack(side="left")
            boton(barra, "◀ Anterior", lambda: mover(-1), "#757575").pack(
                side="left", padx=(10, 4)
            )
            boton(barra, "Siguiente ▶", lambda: mover(1), "#757575").pack(
                side="left"
            )

            barra2 = tk.Frame(der, bg=BLANCO)
            barra2.pack(fill="x", padx=16, pady=(0, 14))
            boton(barra2, "Abrir con el sistema", abrir, AZUL).pack(side="left")
            boton(barra2, "Ver carpeta", abrir_carpeta).pack(side="left", padx=6)
            boton(barra2, "Copiar ruta", copiar_ruta, "#6A1B9A").pack(side="left")
            tv_e.bind("<Double-1>", lambda e: ver())

            primero = tv_e.get_children()[0]
            tv_e.selection_set(primero)

        # ======================= Pestaña 3: Historial =====================
        t_hist = tk.Frame(libro, bg=FONDO)
        libro.add(t_hist, text="  🕒 Historial (%d)  " % len(historial))
        if not historial:
            tk.Label(
                t_hist,
                text="Todavía no se registraron cambios de estado.",
                bg=FONDO, fg="#777777", font=("Segoe UI", 12)
            ).pack(pady=50)
        else:
            tv_h = tabla(
                t_hist, ("Fecha", "Responsable", "Cambio", "Observación"),
                (130, 200, 190, 320)
            )
            for est, (fondo, _) in COLORES_ESTADO.items():
                tv_h.tag_configure(est, background=fondo)
            textos_h = {}
            for h in historial:
                iid = str(h["id"])
                textos_h[iid] = (
                    "%s — %s %s (%s)\nCambio: %s  →  %s\n\n%s" % (
                        fmt_fecha(h["creado_en"]), h["nombre"],
                        h["apellido"], h["rol"],
                        h["estado_anterior"] or "—",
                        h["estado_nuevo"] or "—",
                        h["observacion"] or "Sin observación."
                    )
                )
                tv_h.insert(
                    "", "end", iid=iid, tags=(h["estado_nuevo"] or "",),
                    values=(
                        fmt_fecha(h["creado_en"]),
                        "%s %s (%s)" % (h["nombre"], h["apellido"], h["rol"]),
                        "%s  →  %s" % (h["estado_anterior"] or "—",
                                        h["estado_nuevo"] or "—"),
                        (h["observacion"] or "—").replace("\n", " ")
                    )
                )
            lector(t_hist, tv_h, textos_h)

        # =================== Pestaña 4: Solicitudes ======================
        t_sol = tk.Frame(libro, bg=FONDO)
        libro.add(t_sol, text="  ✏️ Solicitudes (%d)  " % len(solicitudes))
        if not solicitudes:
            tk.Label(
                t_sol,
                text="El ciudadano no pidió ediciones sobre esta denuncia.",
                bg=FONDO, fg="#777777", font=("Segoe UI", 12)
            ).pack(pady=50)
        else:
            tv_s = tabla(
                t_sol,
                ("Fecha", "Estado", "Motivo", "Resuelta", "Respuesta"),
                (120, 90, 300, 160, 220)
            )
            for est, col in (("Pendiente", "#FFF8E1"), ("Aprobada", "#E8F5E9"),
                             ("Rechazada", "#FDECEA")):
                tv_s.tag_configure(est, background=col)
            textos_s = {}
            for s in solicitudes:
                iid = str(s["id"])
                quien = ("%s %s" % (s["resp_nombre"], s["resp_apellido"])
                         if s["resp_nombre"] else "—")
                resp = ("%s · %s" % (fmt_fecha(s["resuelto_en"]), quien)
                        if s["resuelto_en"] else "Pendiente")
                textos_s[iid] = (
                    "Solicitud del %s — %s\n\nMotivo:\n%s\n\n"
                    "Respuesta (%s):\n%s" % (
                        fmt_fecha(s["creado_en"]), s["estado"], s["motivo"],
                        resp, s["observacion_resolucion"] or "Sin respuesta."
                    )
                )
                tv_s.insert(
                    "", "end", iid=iid, tags=(s["estado"],),
                    values=(
                        fmt_fecha(s["creado_en"]), s["estado"],
                        (s["motivo"] or "").replace("\n", " "), resp,
                        (s["observacion_resolucion"] or "—").replace("\n", " ")
                    )
                )
            lector(t_sol, tv_s, textos_s)

    # --------------------------------------------------------
    # BLOQUE REUTILIZABLE: ÚLTIMAS DENUNCIAS (paneles generales)
    # --------------------------------------------------------

    # Bloque reutilizable: tabla de las últimas denuncias registradas (paneles generales).
    def bloque_ultimas_denuncias(self, padre, ultimas, con_detalle=False):
        reciente = tk.Frame(
            padre, bg=BLANCO, padx=12, pady=10,
            highlightbackground="#D9E1DA", highlightthickness=1
        )
        reciente.pack(fill="x", padx=23, pady=(3, 16))
        encabezado = "ÚLTIMAS %d DENUNCIAS REGISTRADAS" % len(ultimas)
        if con_detalle:
            encabezado += "   (doble clic para ver el detalle)"
        tk.Label(
            reciente, text=encabezado, bg=BLANCO, fg=VERDE_OSCURO,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(0, 6))
        grilla = ttk.Treeview(
            reciente,
            columns=("Fecha", "Categoría", "Departamento", "Estado"),
            show="headings", height=5
        )
        for col, ancho in (
            ("Fecha", 145), ("Categoría", 240),
            ("Departamento", 170), ("Estado", 130)
        ):
            grilla.heading(col, text=col)
            grilla.column(col, width=ancho, anchor="w")
        for estado, (fondo, _) in COLORES_ESTADO.items():
            grilla.tag_configure(estado, background=fondo)
        for d in ultimas:
            grilla.insert(
                "", "end", iid=str(d["id"]), tags=(d["estado"],),
                values=(
                    fmt_fecha(d["creado_en"]), d["categoria"],
                    d["departamento"], d["estado"]
                )
            )
        grilla.pack(fill="x")
        if con_detalle:
            def abrir(evento):
                fila = grilla.identify_row(evento.y)
                if fila:
                    self.mostrar_detalle_denuncia(int(fila), self.v_inicio)
            grilla.bind("<Double-1>", abrir)

    # Categorías desde la BD (con respaldo local si no hay conexión).
    def nombres_categorias(self):
        """Categorías desde la BD (con respaldo local si no hay conexión)."""
        try:
            nombres = [c["nombre"] for c in Datos.categorias()]
        except Error:
            nombres = []
        return nombres or list(CATEGORIAS)

    # --------------------------------------------------------
    # SOLICITUDES DE EDICIÓN
    # --------------------------------------------------------

    # [INTERFAZ DEL DENUNCIANTE] Solicitar la modificación de una denuncia propia y ver el estado de sus solicitudes.
    def v_solicitar_edicion(self):
        if self.usuario["rol"] != "Usuario":
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Solicitar modificación",
            "El administrador o supervisor revisará tu solicitud."
        )

        mis = Datos.denuncias_de_usuario(self.usuario["id"])

        f = tk.Frame(self.contenido, bg=BLANCO, padx=20, pady=20)
        f.pack(fill="x", padx=22, pady=10)

        tk.Label(
            f, text="Selecciona tu denuncia:",
            bg=BLANCO
        ).pack(anchor="w")

        opciones = {}
        for d in mis:
            etiqueta = f"{str(d['creado_en'])[:16]}  ·  {d['descripcion'][:55]}"
            while etiqueta in opciones:
                etiqueta += " "
            opciones[etiqueta] = d["id"]

        combo = ttk.Combobox(
            f, values=list(opciones), state="readonly", width=65
        )
        combo.pack(anchor="w", pady=8)

        tk.Label(
            f, text="Explica qué dato deseas corregir:",
            bg=BLANCO
        ).pack(anchor="w", pady=(8, 0))

        motivo = tk.Text(f, height=6)
        motivo.pack(fill="x", pady=8)

        # Valida y registra la solicitud de edición.
        def enviar():
            if combo.get() not in opciones:
                messagebox.showwarning(
                    "Solicitud", "Selecciona una denuncia."
                )
                return

            texto = motivo.get("1.0", "end").strip()
            if len(texto) < 5:
                messagebox.showwarning(
                    "Solicitud", "Explica qué deseas corregir."
                )
                return

            try:
                Datos.crear_solicitud(
                    opciones[combo.get()], self.usuario["id"], texto
                )

                messagebox.showinfo(
                    "Solicitud enviada",
                    "Tu solicitud quedó registrada para revisión."
                )
                motivo.delete("1.0", "end")

            except Error as e:
                messagebox.showerror("MySQL", str(e))

        boton(f, "ENVIAR SOLICITUD", enviar).pack(anchor="e", pady=8)

        solicitudes = Datos.solicitudes_de_usuario(self.usuario["id"])

        tv = tabla(
            self.contenido,
            ("Motivo", "Estado", "Fecha"),
            (450, 110, 150)
        )

        for s in solicitudes:
            tv.insert(
                "", "end",
                values=(
                    s["motivo"],
                    s["estado"], s["creado_en"]
                )
            )

    # [INTERFAZ DE ADMINISTRADOR / SUPERVISOR] Gestión de solicitudes de edición: aprobar o rechazar.
    def v_solicitudes(self):
        if self.usuario["rol"] not in ("Administrador", "Supervisor"):
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Gestión de solicitudes de edición",
            "Aprobar o rechazar solicitudes sin alterar el estado de la denuncia."
        )

        solicitudes = Datos.solicitudes_todas()

        tv = tabla(
            self.contenido,
            ("Ciudadano", "Categoría", "Motivo", "Estado", "Fecha"),
            (170, 170, 330, 100, 150)
        )

        for s in solicitudes:
            tv.insert(
                "", "end", iid=str(s["id"]),
                values=(
                    s["correo"], s["categoria"],
                    s["motivo"], s["estado"], s["creado_en"]
                )
            )

        acciones = tk.Frame(self.contenido, bg=FONDO)
        acciones.pack(fill="x", padx=20, pady=8)

        # Resuelve la solicitud seleccionada (Aprobada/Rechazada) con una observación opcional.
        def resolver(decision):
            seleccionado = tv.selection()
            if not seleccionado:
                messagebox.showwarning(
                    "Seleccionar", "Selecciona una solicitud."
                )
                return

            solicitud_id = int(seleccionado[0])

            solicitud = Datos.estado_solicitud(solicitud_id)

            if not solicitud or solicitud["estado"] != "Pendiente":
                messagebox.showwarning(
                    "Solicitud", "La solicitud ya fue resuelta."
                )
                return

            observacion = simpledialog.askstring(
                "Resolución",
                "Observación de la resolución (opcional):",
                parent=self
            )

            try:
                Datos.resolver_solicitud(
                    solicitud_id, decision, self.usuario["id"], observacion
                )

                self.v_solicitudes()

            except Error as e:
                messagebox.showerror("MySQL", str(e))

        boton(
            acciones, "APROBAR", lambda: resolver("Aprobada")
        ).pack(side="left", padx=5)

        boton(
            acciones, "RECHAZAR",
            lambda: resolver("Rechazada"), ROJO
        ).pack(side="left", padx=5)

    # --------------------------------------------------------
    # ADMINISTRACIÓN DE USUARIOS Y PERFILES DE ADMIN
    # --------------------------------------------------------

    # [INTERFAZ DEL ADMINISTRADOR] Usuarios y perfiles.
    # Dos apartados: ciudadanos y equipo administrativo. Solo el Administrador General puede crear/editar/activar.
    def v_usuarios(self):
        if self.usuario["rol"] != "Administrador":
            return

        limpiar(self.contenido)
        es_gen = self.es_admin_general()

        titulo(
            self.contenido,
            "Usuarios y perfiles de admin",
        )

        # Aviso que indica si la sesión es de Administrador General o de solo lectura.
        aviso_bg = VERDE_CLARO if es_gen else "#FFF8E1"
        aviso_fg = VERDE_OSCURO if es_gen else "#8D4004"
        aviso_txt = (
            "✔ Sesión con potestad de Administrador General: puedes crear cuentas, "
            "editar cualquier dato/rol y activar o desactivar otros administradores."
            if es_gen else
            "ℹ Vista en modo lectura para este administrador: solo el Administrador General "
            "puede editar cualquier parte o desactivar a otros administradores."
        )
        tk.Label(
            self.contenido, text=aviso_txt, bg=aviso_bg, fg=aviso_fg,
            font=("Segoe UI", 9, "bold"), anchor="w", padx=14, pady=8
        ).pack(fill="x", padx=20, pady=(0, 8))

        try:
            ciudadanos = Datos.usuarios_ciudadanos()
            equipo_admin = Datos.usuarios_admin_equipo()
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        por_id = {u["id"]: u for u in (ciudadanos + equipo_admin)}

        # Ventana para editar nombre, apellido, CI, correo, rol y estado de un usuario.
        def abrir_editor_usuario(usuario_obj):
            if not es_gen:
                messagebox.showwarning(
                    "Permiso restringido",
                    "Solo el Administrador General puede editar datos de usuarios o perfiles."
                )
                return

            win = tk.Toplevel(self)
            win.title("Editar usuario")
            win.geometry("450x610")
            win.configure(bg=BLANCO)
            win.transient(self)
            win.grab_set()

            f = tk.Frame(win, bg=BLANCO, padx=30, pady=16)
            f.pack(fill="both", expand=True)

            tk.Label(
                f, text="Editar registro de usuario",
                bg=BLANCO, fg=VERDE, font=("Segoe UI", 16, "bold")
            ).pack(pady=(0, 8))

            nombre = entrada(f, "Nombre")
            apellido = entrada(f, "Apellido")
            ci = entrada(f, "CI")
            correo = entrada(f, "Correo electrónico")

            nombre.insert(0, usuario_obj["nombre"] or "")
            apellido.insert(0, usuario_obj["apellido"] or "")
            ci.insert(0, usuario_obj["ci"] or "")
            correo.insert(0, usuario_obj["correo"] or "")

            tk.Label(
                f, text="Rol / Perfil", bg=BLANCO,
                fg="#333333", font=("Segoe UI", 9, "bold")
            ).pack(anchor="w", pady=(8, 2))
            rol_combo = ttk.Combobox(
                f, values=ROLES_SISTEMA, state="readonly"
            )
            rol_combo.pack(fill="x")
            rol_combo.set(
                usuario_obj["rol"] if usuario_obj["rol"] in ROLES_SISTEMA else "Usuario"
            )

            activo_var = tk.BooleanVar(value=bool(usuario_obj["activo"]))
            chk_activo = tk.Checkbutton(
                f, text="Cuenta activa (activo = 1)", variable=activo_var,
                bg=BLANCO, activebackground=BLANCO, font=("Segoe UI", 9, "bold")
            )
            chk_activo.pack(anchor="w", pady=(12, 4))

            if usuario_obj["id"] == self.usuario["id"] and usuario_obj["rol"] == "Administrador":
                chk_activo.config(state="disabled")
                tk.Label(
                    f, text="No puedes desactivar tu propia cuenta en sesión.",
                    bg=BLANCO, fg="#777777", font=("Segoe UI", 8)
                ).pack(anchor="w")

            def guardar_cambios():
                n = nombre.get().strip()
                a = apellido.get().strip()
                documento = ci.get().strip() or None
                email = correo.get().strip().lower()
                nuevo_rol = rol_combo.get()
                nuevo_activo = 1 if activo_var.get() else 0

                if usuario_obj["id"] == self.usuario["id"] and nuevo_activo == 0:
                    messagebox.showwarning(
                        "Acción no permitida",
                        "No puedes desactivar tu propio usuario actual."
                    )
                    return

                if not all([n, a, email, nuevo_rol]):
                    messagebox.showwarning(
                        "Datos incompletos",
                        "Nombre, apellido, correo y rol son obligatorios."
                    )
                    return

                if not PATRON_CORREO.match(email):
                    messagebox.showwarning(
                        "Correo inválido", "Ingresa un correo electrónico válido."
                    )
                    return

                try:
                    Datos.editar_usuario(
                        usuario_obj["id"], n, a, documento,
                        email, nuevo_rol, nuevo_activo
                    )
                    if usuario_obj["id"] == self.usuario["id"]:
                        self.usuario.update({
                            "nombre": n, "apellido": a, "ci": documento,
                            "correo": email, "rol": nuevo_rol, "activo": nuevo_activo
                        })
                    messagebox.showinfo(
                        "Actualizado",
                        "Los datos del usuario fueron actualizados."
                    )
                    win.destroy()
                    self.v_usuarios()
                except Error as e:
                    messagebox.showerror("MySQL", str(e))

            boton(f, "GUARDAR CAMBIOS", guardar_cambios).pack(
                fill="x", pady=(18, 6)
            )
            boton(f, "CANCELAR", win.destroy, "#757575").pack(fill="x")

        # Activa o desactiva una cuenta (no permite desactivarse a sí mismo).
        def alternar_activo(usuario_obj):
            if not es_gen:
                messagebox.showwarning(
                    "Permiso restringido",
                    "Solo el Administrador General puede activar o desactivar usuarios o administradores."
                )
                return

            if usuario_obj["id"] == self.usuario["id"]:
                messagebox.showwarning(
                    "Acción no permitida",
                    "No puedes desactivarte a ti mismo."
                )
                return

            esta_activo = bool(usuario_obj["activo"])
            nuevo_estado = 0 if esta_activo else 1
            accion_txt = "desactivar" if esta_activo else "activar"
            tipo_txt = "administrador" if usuario_obj["rol"] == "Administrador" else "usuario"

            if not messagebox.askyesno(
                "Confirmar cambio de estado",
                f"¿Deseas {accion_txt} al {tipo_txt} «{usuario_obj['nombre']} {usuario_obj['apellido']}» ({usuario_obj['correo']})?"
            ):
                return

            try:
                Datos.cambiar_estado_usuario(usuario_obj["id"], nuevo_estado)
                messagebox.showinfo(
                    "Estado actualizado",
                    f"Cuenta {'activada' if nuevo_estado else 'desactivada'} correctamente."
                )
                self.v_usuarios()
            except Error as e:
                messagebox.showerror("MySQL", str(e))

        # Ventana para crear cuentas internas (Administrador, Supervisor, Analista) con correo @ecoalerta.bo.
        def crear_personal():
            if not es_gen:
                messagebox.showwarning(
                    "Permiso restringido",
                    "Solo el Administrador General puede crear cuentas internas."
                )
                return

            ventana = tk.Toplevel(self)
            ventana.title("Crear cuenta administrativa / perfil")
            ventana.geometry("430x560")
            ventana.configure(bg=BLANCO)
            ventana.grab_set()

            f = tk.Frame(ventana, bg=BLANCO)
            f.pack(fill="x", padx=30, pady=15)

            tk.Label(
                f, text="Nueva cuenta interna",
                bg=BLANCO, fg=VERDE,
                font=("Segoe UI", 16, "bold")
            ).pack(pady=10)

            nombre = entrada(f, "Nombre")
            apellido = entrada(f, "Apellido")
            ci = entrada(f, "CI")
            correo = entrada(f, "Correo @ecoalerta.bo")
            password = entrada(f, "Contraseña", True)

            tk.Label(
                f, text="Perfil administrativo",
                bg=BLANCO
            ).pack(anchor="w", pady=(10, 2))

            rol = ttk.Combobox(
                f,
                values=ROLES_STAFF,
                state="readonly"
            )
            rol.pack(fill="x")
            rol.set("Supervisor")

            def guardar():
                n = nombre.get().strip()
                a = apellido.get().strip()
                documento = ci.get().strip()
                email = correo.get().strip().lower()
                pw = password.get()

                if not all([n, a, documento, email, pw]):
                    messagebox.showwarning(
                        "Datos", "Completa todos los campos."
                    )
                    return

                if not n.replace(" ", "").isalpha() or not a.replace(" ", "").isalpha():
                    messagebox.showwarning(
                        "Nombre", "Nombre y apellido deben contener letras."
                    )
                    return

                if not documento.isdigit():
                    messagebox.showwarning(
                        "CI", "El CI debe contener solo números."
                    )
                    return

                if not email.endswith("@ecoalerta.bo"):
                    messagebox.showwarning(
                        "Correo", "Usa un correo @ecoalerta.bo."
                    )
                    return

                if len(pw) < 8 or len(pw.encode("utf-8")) > MAX_BYTES_PASSWORD:
                    messagebox.showwarning(
                        "Contraseña", "Usa entre 8 y 72 caracteres."
                    )
                    return

                try:
                    Datos.crear_usuario(
                        n, a, documento, email,
                        generar_hash(pw), rol.get()
                    )

                    messagebox.showinfo(
                        "Cuenta creada",
                        "La cuenta administrativa fue creada."
                    )
                    ventana.destroy()
                    self.v_usuarios()

                except Error as e:
                    messagebox.showerror("MySQL", str(e))

            boton(f, "CREAR CUENTA", guardar).pack(
                fill="x", pady=20
            )

        # Construye una pestaña con la tabla de usuarios y sus botones de acción.
        def construir_apartado(padre, lista_usuarios, es_admin_tab=False):
            marco_tab = tk.Frame(padre, bg=FONDO)

            tv = tabla(
                marco_tab,
                ("Nombre", "Apellido", "CI", "Correo", "Rol", "Estado", "Creado en", "Actualizado en"),
                (125, 125, 100, 225, 135, 85, 145, 145)
            )
            tv.tag_configure("activo_tag", background="#E8F5E9")
            tv.tag_configure("inactivo_tag", background="#FDECEA")

            for u in lista_usuarios:
                etiqueta_rol = u["rol"]
                if u["rol"] == "Administrador" and (
                    (ADMINS_GENERALES_CORREO and str(u["correo"]).lower() in {c.lower() for c in ADMINS_GENERALES_CORREO})
                    or (not ADMINS_GENERALES_CORREO and u["id"] == Datos.primer_admin_id())
                ):
                    etiqueta_rol = "Administrador General"
                estado_txt = "Activo" if u["activo"] else "Inactivo"
                tv.insert(
                    "", "end", iid=str(u["id"]),
                    tags=("activo_tag" if u["activo"] else "inactivo_tag",),
                    values=(
                        u["nombre"], u["apellido"],
                        u["ci"] or "—", u["correo"], etiqueta_rol,
                        estado_txt, fmt_fecha(u["creado_en"]),
                        fmt_fecha(u["actualizado_en"])
                    )
                )

            def obtener_elegido():
                sel = tv.selection()
                if not sel:
                    messagebox.showwarning(
                        "Seleccionar", "Selecciona un registro de la tabla."
                    )
                    return None
                return por_id.get(int(sel[0]))

            def al_doble_clic(evento):
                fila = tv.identify_row(evento.y)
                if fila and es_gen:
                    u_obj = por_id.get(int(fila))
                    if u_obj:
                        abrir_editor_usuario(u_obj)

            tv.bind("<Double-1>", al_doble_clic)

            barra_acc = tk.Frame(marco_tab, bg=FONDO)
            barra_acc.pack(fill="x", padx=20, pady=(2, 10))

            if es_gen:
                boton(
                    barra_acc, "Editar registro",
                    lambda: (lambda u_o: abrir_editor_usuario(u_o) if u_o else None)(obtener_elegido()),
                    AZUL
                ).pack(side="left", padx=(0, 6))

                texto_toggle = (
                    "Activar / Desactivar admin o perfil"
                    if es_admin_tab else
                    "Activar / Desactivar usuario"
                )
                boton(
                    barra_acc, texto_toggle,
                    lambda: (lambda u_o: alternar_activo(u_o) if u_o else None)(obtener_elegido()),
                    ROJO
                ).pack(side="left", padx=6)

                if es_admin_tab:
                    boton(
                        barra_acc, "Crear perfil (Admin / Supervisor / Analista)",
                        crear_personal, VERDE
                    ).pack(side="right")

            return marco_tab

        # Pestañas: Apartado 1 (ciudadanos) y Apartado 2 (equipo administrativo).
        cuaderno = ttk.Notebook(self.contenido)
        cuaderno.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        tab_usuarios = construir_apartado(
            cuaderno, ciudadanos, es_admin_tab=False
        )
        tab_admins = construir_apartado(
            cuaderno, equipo_admin, es_admin_tab=True
        )

        cuaderno.add(tab_usuarios, text=f"  👤 Apartado 1: Usuarios ciudadanos ({len(ciudadanos)})  ")
        cuaderno.add(tab_admins, text=f"  🛡️ Apartado 2: Perfiles de admin y equipo ({len(equipo_admin)})  ")

    # --------------------------------------------------------
    # ESTADÍSTICAS
    # --------------------------------------------------------

    # [INTERFAZ DEL ADMINISTRADOR / ANALISTA] Centro de análisis: gráficos interactivos de las denuncias.
    def v_estadisticas(self):
        if self.usuario["rol"] not in ("Administrador", "Analista"):
            return

        es_usuario = self.usuario["rol"] == "Usuario"

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Estadísticas ambientales" if es_usuario else "Centro de análisis ambiental",
            "Resumen general de denuncias"
            
        )

        try:
            import matplotlib
            matplotlib.use("TkAgg")
            from matplotlib.figure import Figure
            from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
            if np is None:
                raise ImportError
        except ImportError:
            messagebox.showwarning(
                "Gráficos",
                "Instala matplotlib para visualizar las estadísticas:\npy -m pip install matplotlib"
            )
            return

        try:
            filas = self.obtener_denuncias()
            if es_usuario:
                # El ciudadano ve solo cifras: se ocultan datos personales y textos
                filas = [dict(f, correo="", descripcion="", comunidad="",
                              observaciones="") for f in filas]
            deps = [d["nombre"] for d in self.cargar_departamentos()]
            cats = [c["nombre"] for c in Datos.categorias()]
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        cats = cats or sorted({f["categoria"] for f in filas})
        deps = deps or sorted({f["departamento"] for f in filas})
        admin = self.usuario["rol"] == "Administrador"
        obtener = barra_busqueda(self.contenido, filas, lambda: dibujar())

        # Tipos de gráfico disponibles.
        tipos = [
            "Plano cartesiano: denuncias por departamento",
            "Plano cartesiano: denuncias por provincia",
            "Plano cartesiano: denuncias por categoría",
            "Plano cartesiano: denuncias por estado",
            "Plano cartesiano: evolución semanal",
            "Barras por categoría",
            "Circular por estado",
            "Comparación por departamento",
            "Mapa de calor: departamento × categoría"
        ]

        fila1 = tk.Frame(self.contenido, bg=FONDO)
        fila1.pack(fill="x", padx=20, pady=3)
        tp = ttk.Combobox(fila1, values=tipos, state="readonly", width=44)
        tp.current(0)
        tp.pack(side="left")
        tp.bind("<<ComboboxSelected>>", lambda e: dibujar())
        if not es_usuario:
            boton(fila1, "Exportar Excel", lambda: exportar_excel(obtener()), AZUL).pack(side="left", padx=8)
        boton(fila1, "Guardar imagen", lambda: guardar_imagen(), "#6A1B9A").pack(side="left")

        fila2 = tk.Frame(self.contenido, bg=FONDO)
        fila2.pack(fill="x", padx=20)
        suave = tk.BooleanVar(value=True)
        valores_v = tk.BooleanVar(value=True)
        cuadricula = tk.BooleanVar(value=True)
        for var, texto in [(suave, "Curva suave"), (valores_v, "Mostrar valores"), (cuadricula, "Cuadrícula")]:
            tk.Checkbutton(fila2, text=texto, variable=var, command=lambda: dibujar(),
                           bg=FONDO, activebackground=FONDO).pack(side="left", padx=4)
        tk.Label(fila2, text="   Superponer solo estado:", bg=FONDO).pack(side="left")
        comparar = ttk.Combobox(fila2, values=["Ninguno"] + ESTADOS, state="readonly", width=12)
        comparar.current(0)
        comparar.pack(side="left", padx=4)
        comparar.bind("<<ComboboxSelected>>", lambda e: dibujar())
        tk.Label(fila2, text="(en planos por departamento, categoría y semana)", bg=FONDO,
                 fg="#777777", font=("Segoe UI", 8)).pack(side="left")

        lbl_exp = tk.Label(self.contenido, text="", bg=VERDE_CLARO, fg=VERDE, wraplength=900,
                           justify="left", padx=10, pady=4)
        lbl_exp.pack(fill="x", padx=20, pady=(4, 0))
        lbl_res = tk.Label(self.contenido, text="", bg="#FFF8E1", fg="#5D4037", wraplength=900,
                           justify="left", padx=10, pady=4, font=("Segoe UI", 10, "bold"))
        lbl_res.pack(fill="x", padx=20)

        cuerpo = tk.Frame(self.contenido, bg=FONDO)
        cuerpo.pack(fill="both", expand=True, padx=20, pady=6)

        panel = tk.Frame(cuerpo, bg=BLANCO, width=330, padx=8, pady=8)
        panel.pack(side="right", fill="y", padx=(8, 0))
        panel.pack_propagate(False)
        lbl_panel = tk.Label(panel, text="", bg=BLANCO, wraplength=305, justify="left",
                             font=("Segoe UI", 10, "bold"))
        lbl_panel.pack(anchor="w")
        marco = tk.Frame(panel, bg=BLANCO)
        marco.pack(fill="both", expand=True, pady=6)
        sb = ttk.Scrollbar(marco)
        pt = ttk.Treeview(marco, columns=("Categoría", "Estado"), show="headings", height=12,
                          yscrollcommand=sb.set)
        sb.config(command=pt.yview)
        for c, a in zip(("Categoría", "Estado"), (200, 100)):
            pt.heading(c, text=c)
            pt.column(c, width=a)
        for e, col in zip(ESTADOS, ["#E3F2FD", "#FFF8E1", "#F3E5F5", "#E8F5E9"]):
            pt.tag_configure(e, background=col)
        pt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        seleccion = []
        por_id = {f["id"]: f for f in filas}

        def mostrar(etiqueta=None, rs=()):
            seleccion[:] = rs
            pt.delete(*pt.get_children())
            lbl_panel.config(
                text="👆 Pasa el mouse sobre un punto, barra o celda y haz clic para ver sus denuncias aquí."
                if etiqueta is None else "📍 %s — %d denuncia(s)" % (etiqueta, len(rs)))
            for r in rs:
                pt.insert("", "end", iid=str(r["id"]), values=(r["categoria"], r["estado"]),
                          tags=(r["estado"],))

        def detalle(_=None):
            if es_usuario:
                return
            s = pt.selection()
            r = por_id.get(int(s[0])) if s else None
            if r:
                messagebox.showinfo(
                    "Detalle de la denuncia",
                    "%s\n%s · %s\nEstado: %s\n\n%s" % (r["categoria"], r["departamento"], r["provincia"],
                                                      r["estado"], r["descripcion"]))

        pt.bind("<Double-1>", detalle)
        if not es_usuario:
            boton(panel, "Exportar este grupo",
                  lambda: exportar_excel(seleccion) if seleccion else
                  messagebox.showinfo("Sin selección", "Haz clic primero en un punto, barra o celda."),
                  AZUL).pack(fill="x")

        caja = tk.Frame(cuerpo)
        caja.pack(side="left", fill="both", expand=True)
        actual = {}

        # Guarda el gráfico actual como imagen PNG.
        def guardar_imagen():
            if "fg" not in actual:
                return
            ruta = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("Imagen PNG", "*.png")],
                                                initialfile="grafico_ecoalerta")
            if ruta:
                actual["fg"].savefig(ruta, dpi=150)
                messagebox.showinfo("Guardado", "Imagen guardada:\n" + ruta)

        def resumen(et, v):
            if not sum(v):
                return "📌 Sin datos con esos filtros."
            i, j = int(np.argmax(v)), int(np.argmin(v))
            return "📌 Mayor: %s (%d) · Menor: %s (%d) · Promedio: %.1f · Total: %d" % (
                et[i], v[i], et[j], v[j], sum(v) / len(v), sum(v))

        # Dibuja el gráfico elegido aplicando los filtros del buscador.
        def dibujar():
            limpiar(caja)
            mostrar()
            rows = obtener()
            fg = Figure(figsize=(7, 4.4))
            ax = fg.add_subplot(111)
            t = tp.get()
            actual["fg"] = fg
            cnt = lambda clave, lst: [sum(r[clave] == x for r in rows) for x in lst]
            corto = [c.split()[0] for c in cats]
            pick = None
            lbl_res.config(text="")
            ov = comparar.get()

            if t.startswith("Plano"):
                fe = None
                if "provincia" in t:
                    dsel = obtener.depto()
                    for r in rows:
                        r["prov_clave"] = (r["provincia"] if dsel != "Todos"
                                           else "%s (%s)" % (r["provincia"], r["departamento"]))
                    if dsel != "Todos":
                        et = obtener.provincias_de(dsel) or sorted({r["prov_clave"] for r in rows})
                    else:
                        et = sorted({r["prov_clave"] for r in rows}) or ["sin datos"]
                    et, v, xn, campo = et, cnt("prov_clave", et), "Prov.", "prov_clave"
                elif "departamento" in t:
                    et, v, xn, campo = deps, cnt("departamento", deps), "Dep.", "departamento"
                elif "categoría" in t:
                    et, v, xn, campo = cats, cnt("categoria", cats), "Cat.", "categoria"
                elif "estado" in t:
                    et, v, xn, campo = ESTADOS, cnt("estado", ESTADOS), "Estado", "estado"
                else:
                    xn, campo = "Semana", None
                    if rows:
                        fe = [a_fecha(r["creado_en"]) for r in rows]
                        ini = min(fe)
                        n = (max(fe) - ini).days // 7 + 1
                        v = [0] * n
                        for f in fe:
                            v[(f - ini).days // 7] += 1
                        et = ["semana del " + (ini + timedelta(weeks=i)).strftime("%d/%m") for i in range(n)]
                    else:
                        et, v = ["sin datos"], [0]
                if campo is None and fe:
                    sub = lambda i: [r for r, f in zip(rows, fe) if (f - ini).days // 7 == i]
                else:
                    sub = lambda i: [r for r in rows if r.get(campo) == et[i]]
                extra = None
                if ov != "Ninguno" and campo != "estado":
                    r2 = [r for r in rows if r["estado"] == ov]
                    if campo is None and fe:
                        ev = [0] * len(v)
                        for r in r2:
                            ev[(a_fecha(r["creado_en"]) - ini).days // 7] += 1
                    else:
                        ev = [sum(r[campo] == e for r in r2) for e in et] if campo else [0] * len(v)
                    extra = (ev, "Solo " + ov)
                plano_cartesiano(fg, ax, et, v, xn, extra=extra, suave=suave.get(),
                                 valores_txt=valores_v.get(), grid=cuadricula.get())
               
                def pick(x, y, et=et, v=v, sub=sub):
                    i = int(round(x)) - 1
                    if 0 <= i < len(v) and abs(x - round(x)) < .35:
                        return (et[i], sub(i), (i + 1, v[i]))
                    return None

            elif t.startswith("Barras"):
                v = cnt("categoria", cats)
                ax.bar(corto, v, color=VERDE)
                ax.set_ylabel("Denuncias")
                if valores_v.get():
                    ax.bar_label(ax.containers[0])
                if cuadricula.get():
                    ax.grid(axis="y", alpha=.3)
                ax.tick_params(axis="x", rotation=25, labelsize=8)

                def pick(x, y, v=v):
                    i = int(round(x))
                    if 0 <= i < len(cats) and abs(x - i) < .45:
                        return (cats[i], [r for r in rows if r["categoria"] == cats[i]], (i, v[i]))
                    return None

                lbl_res.config(text=resumen(cats, v))
                lbl_exp.config(text="Cada barra muestra cuántas denuncias hay por categoría. La más alta es el problema más reportado.")

            elif t.startswith("Circular"):
                v = cnt("estado", ESTADOS)
                ax.pie([x or 0.001 for x in v], labels=ESTADOS,
                       autopct=lambda p: "%.0f%%" % p if p > 1 else "",
                       colors=["#90CAF9", "#FFE082", "#CE93D8", "#A5D6A7"])
                lbl_res.config(text=resumen(ESTADOS, v))
                lbl_exp.config(text="Porcentaje de denuncias según su estado de seguimiento.")

            elif t.startswith("Comparación"):
                bot = np.zeros(len(deps))
                for c in cats:
                    y = np.array([sum(r["departamento"] == d and r["categoria"] == c for r in rows) for d in deps])
                    ax.bar(deps, y, bottom=bot, label=c.split()[0])
                    bot += y
                ax.legend(fontsize=7)
                ax.tick_params(axis="x", rotation=30, labelsize=8)
                if cuadricula.get():
                    ax.grid(axis="y", alpha=.3)

                def pick(x, y, bot=bot):
                    i = int(round(x))
                    if 0 <= i < len(deps) and abs(x - i) < .45:
                        return (deps[i], [r for r in rows if r["departamento"] == deps[i]], (i, bot[i]))
                    return None

                lbl_res.config(text=resumen(deps, [int(x) for x in bot]))
                lbl_exp.config(text="Barras apiladas: total por departamento y qué categorías lo componen.")

            else:
                m = np.array([[sum(r["departamento"] == d and r["categoria"] == c for r in rows) for c in cats] for d in deps])
                im = ax.imshow(m, cmap="YlOrRd")
                ax.set_xticks(range(len(cats)))
                ax.set_xticklabels(corto, rotation=30, fontsize=8)
                ax.set_yticks(range(len(deps)))
                ax.set_yticklabels(deps)
                if valores_v.get():
                    for i in range(len(deps)):
                        for j in range(len(cats)):
                            ax.text(j, i, m[i, j], ha="center", va="center", fontsize=8)
                fg.colorbar(im, ax=ax)

                def pick(x, y):
                    j, i = int(round(x)), int(round(y))
                    if 0 <= i < len(deps) and 0 <= j < len(cats):
                        return ("%s · %s" % (deps[i], cats[j]),
                                [r for r in rows if r["departamento"] == deps[i] and r["categoria"] == cats[j]], (j, i))
                    return None

                lbl_exp.config(text="Mapa de calor: más oscuro = más denuncias de esa categoría en ese departamento. "
                                    "Haz clic en una celda para ver sus denuncias.")

            if not t.startswith("Plano"):
                fg.tight_layout()

            cv = FigureCanvasTkAgg(fg, caja)
            cv.draw()
            cv.get_tk_widget().pack(fill="both", expand=True)
            globo = ax.annotate("", xy=(0, 0), xytext=(14, 14), textcoords="offset points", fontsize=9, zorder=10,
                                bbox=dict(boxstyle="round", fc="#FFFDE7", ec="#999999"))
            globo.set_visible(False)
            resaltado = []

            def mover(ev):
                p = pick(ev.xdata, ev.ydata) if pick and ev.inaxes is ax and ev.xdata is not None else None
                if p:
                    globo.xy = p[2]
                    globo.set_text("%s\n%d denuncia(s)" % (p[0], len(p[1])))
                    globo.set_visible(True)
                    cv.draw_idle()
                elif globo.get_visible():
                    globo.set_visible(False)
                    cv.draw_idle()

            def clic(ev):
                p = pick(ev.xdata, ev.ydata) if pick and ev.inaxes is ax and ev.xdata is not None else None
                if not p:
                    return
                xl, yl = ax.get_xlim(), ax.get_ylim()
                for h in resaltado:
                    h.remove()
                resaltado[:] = ax.plot([p[2][0]], [p[2][1]], "o", ms=22, mfc="none", mec="#FB8C00", mew=3, zorder=6)
                ax.set_xlim(xl)
                ax.set_ylim(yl)
                cv.draw_idle()
                mostrar(p[0], p[1])

            cv.mpl_connect("motion_notify_event", mover)
            cv.mpl_connect("button_press_event", clic)

        dibujar()

    # --------------------------------------------------------
    # EXPORTACIÓN
    # --------------------------------------------------------

    # [INTERFAZ DEL ADMINISTRADOR / ANALISTA] Exportar información filtrada a Excel o CSV.
    def v_exportar(self):
        if self.usuario["rol"] not in ("Administrador", "Analista"):
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Exportar información",
            "Busca y filtra los registros; luego descarga el extracto en Excel (.xlsx) o CSV."
        )

        try:
            filas = self.obtener_denuncias()
        except Error as e:
            messagebox.showerror("MySQL", str(e))
            return

        def refrescar():
            tv.delete(*tv.get_children())
            for d in obtener():
                tv.insert("", "end", iid=str(d["id"]), values=(
                    d["correo"], d["categoria"], d["departamento"],
                    d["provincia"], d["estado"], d["creado_en"],
                    d["actualizado_en"]))

        obtener = barra_busqueda(self.contenido, filas, refrescar)
        tv = tabla(self.contenido,
                   ("Usuario", "Categoría", "Departamento", "Provincia", "Estado", "Creado en", "Actualizado en"),
                   (180, 180, 120, 130, 110, 150, 150))
        refrescar()

        acciones = tk.Frame(self.contenido, bg=FONDO)
        acciones.pack(fill="x", padx=20, pady=8)
        boton(acciones, "EXPORTAR A EXCEL (.xlsx)", lambda: exportar_excel(obtener()), "#2E7D32").pack(side="left", padx=4)
        boton(acciones, "EXPORTAR A CSV", lambda: self.exportar_csv(obtener()), AZUL).pack(side="left", padx=4)

    # Exporta las filas a un archivo CSV (separador «;», compatible con Excel).
    def exportar_csv(self, filas=None):
        if filas is None:
            filas = self.obtener_denuncias()


        ruta = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("Archivo CSV", "*.csv")],
            initialfile="ecoalerta_denuncias.csv"
        )

        if not ruta:
            return

        columnas = [
            "correo", "categoria", "departamento",
            "provincia", "comunidad", "descripcion",
            "estado", "observaciones", "creado_en", "actualizado_en"
        ]

        try:
            with open(
                ruta, "w", newline="", encoding="utf-8-sig"
            ) as archivo:
                escritor = csv.writer(archivo, delimiter=";")
                escritor.writerow(columnas)

                for fila in filas:
                    escritor.writerow([
                        fila.get(c) for c in columnas
                    ])

            messagebox.showinfo(
                "Exportación",
                "Archivo exportado correctamente."
            )

        except OSError as e:
            messagebox.showerror("Exportación", str(e))

    # --------------------------------------------------------
    # CONFIGURACIÓN MYSQL (SOLO ADMINISTRADOR GENERAL)
    # --------------------------------------------------------

    # [INTERFAZ DEL ADMINISTRADOR] Configuración de la conexión a MySQL.
    def v_mysql(self):
        if self.usuario["rol"] != "Administrador":
            return

        limpiar(self.contenido)
        titulo(
            self.contenido,
            "Conexión con MySQL",
            "Configuración exclusiva del administrador general."
        )

        f = tk.Frame(self.contenido, bg=BLANCO, padx=25, pady=20)
        f.pack(anchor="w", padx=22, pady=10)

        host = entrada(f, "Servidor")
        puerto = entrada(f, "Puerto")
        usuario = entrada(f, "Usuario MySQL")
        password = entrada(f, "Contraseña MySQL", True)
        base = entrada(f, "Base de datos")

        host.insert(0, DB_CONFIG["host"])
        puerto.insert(0, str(DB_CONFIG["port"]))
        usuario.insert(0, DB_CONFIG["user"])
        base.insert(0, DB_CONFIG["database"])

        estado = tk.Label(
            self.contenido,
            text="● Sin comprobar",
            bg=FONDO,
            fg=ROJO,
            font=("Segoe UI", 11, "bold")
        )
        estado.pack(anchor="w", padx=25, pady=10)

        # Prueba la conexión con los datos ingresados y, si funciona, la guarda en DB_CONFIG.
        def probar():
            try:
                temporal = {
                    "host": host.get().strip(),
                    "port": int(puerto.get()),
                    "user": usuario.get().strip(),
                    "password": password.get(),
                    "database": base.get().strip(),
                    "connection_timeout": 5
                }

                conexion = mysql.connector.connect(**temporal)
                conexion.close()

                DB_CONFIG.update(temporal)

                estado.config(
                    text="● Conexión real establecida",
                    fg=VERDE
                )

                messagebox.showinfo(
                    "MySQL",
                    "La conexión con la base de datos fue exitosa."
                )

            except (Error, ValueError) as e:
                estado.config(
                    text="● Error de conexión",
                    fg=ROJO
                )
                messagebox.showerror("MySQL", str(e))

        boton(
            f, "PROBAR Y GUARDAR CONEXIÓN", probar
        ).pack(anchor="w", pady=18)


# ============================================================
# CREAR HASH PARA ADMINISTRADOR GENERAL DESDE CONSOLA
# ============================================================

# PUNTO DE ENTRADA: con --crear-hash genera un hash bcrypt; sin argumentos inicia la aplicación.
if __name__ == "__main__":
    if "--crear-hash" in sys.argv:
        import getpass
        clave = getpass.getpass("Contraseña para el administrador: ")
        print("\nHash bcrypt para copiar en MySQL Workbench:\n")
        print(generar_hash(clave))
    else:
        app = EcoAlerta()
        app.mainloop()
