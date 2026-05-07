#!/usr/bin/env python3
"""
recon.py - Script de reconocimiento automatizado para pentesting
Autor: [Tu nombre]
Uso: python3 recon.py -t <objetivo> [opciones]

FASES:
  1. Escaneo de puertos con Nmap
  2. Enumeración de subdominios
  3. Detección de tecnologías web
"""

# ──────────────────────────────────────────────
# IMPORTACIONES
# Cada librería tiene un propósito específico:
# ──────────────────────────────────────────────

import argparse       # Para leer los argumentos que el usuario pasa por terminal (ej: -t google.com)
import subprocess     # Para ejecutar comandos del sistema (como nmap) desde Python
import socket         # Para resolver nombres de dominio a IPs y probar subdominios
import requests       # Para hacer peticiones HTTP y detectar tecnologías web
import sys            # Para salir del programa con códigos de error
import os             # Para verificar si nmap está instalado en el sistema
from datetime import datetime  # Para registrar la hora exacta de inicio del escaneo


# ──────────────────────────────────────────────
# COLORES EN TERMINAL
# Hacen la salida más legible y profesional.
# Son códigos ANSI que la terminal interpreta como colores.
# ──────────────────────────────────────────────

class Color:
    VERDE   = "\033[92m"   # Éxito / hallazgos positivos
    ROJO    = "\033[91m"   # Errores
    AMARILLO= "\033[93m"   # Advertencias / info neutral
    AZUL    = "\033[94m"   # Títulos de sección
    RESET   = "\033[0m"    # Restaura el color normal

def ok(msg):    print(f"{Color.VERDE}[+]{Color.RESET} {msg}")
def err(msg):   print(f"{Color.ROJO}[-]{Color.RESET} {msg}")
def info(msg):  print(f"{Color.AMARILLO}[*]{Color.RESET} {msg}")
def titulo(msg):print(f"\n{Color.AZUL}{'='*50}{Color.RESET}\n{Color.AZUL}  {msg}{Color.RESET}\n{Color.AZUL}{'='*50}{Color.RESET}")


# ──────────────────────────────────────────────
# FASE 0: VERIFICACIONES PREVIAS
# Antes de escanear, comprobamos que el entorno
# está listo para funcionar correctamente.
# ──────────────────────────────────────────────

def verificar_nmap():
    """
    Comprueba si nmap está instalado en el sistema.
    'which nmap' devuelve la ruta si existe, o vacío si no está instalado.
    """
    resultado = subprocess.run(["which", "nmap"], capture_output=True, text=True)
    # .strip() elimina espacios/saltos de línea; si está vacío, nmap no existe
    if not resultado.stdout.strip():
        err("nmap no está instalado. Instálalo con: sudo apt install nmap")
        sys.exit(1)  # Código 1 = error, detiene el programa
    ok("nmap encontrado en el sistema")


def resolver_ip(objetivo):
    """
    Convierte un dominio (ej: 'google.com') a su dirección IP.
    socket.gethostbyname() hace la resolución DNS.
    Si el dominio no existe, lanza una excepción que capturamos.
    """
    try:
        ip = socket.gethostbyname(objetivo)
        ok(f"Objetivo resuelto: {objetivo} → {ip}")
        return ip
    except socket.gaierror:
        # gaierror = "getaddrinfo error", ocurre cuando el DNS falla
        err(f"No se pudo resolver el dominio: {objetivo}")
        sys.exit(1)


# ──────────────────────────────────────────────
# FASE 1: ESCANEO DE PUERTOS CON NMAP
# Nmap detecta qué puertos están abiertos y qué
# servicios/versiones corren en el objetivo.
# ──────────────────────────────────────────────

def escaneo_puertos(objetivo, puertos="1-1000"):
    """
    Ejecuta nmap y captura su salida.

    Flags de nmap usados:
      -sV  → Detecta la versión del servicio en cada puerto abierto
      -T4  → Velocidad agresiva (T0=lento, T5=máximo). T4 es buen balance.
      -p   → Especifica el rango de puertos a escanear
      --open → Muestra solo puertos abiertos (filtra cerrados/filtrados)
    """
    titulo("FASE 1: ESCANEO DE PUERTOS")
    info(f"Escaneando puertos {puertos} en {objetivo} ...")

    # Construimos el comando como lista de strings (más seguro que un string único)
    comando = ["nmap", "-sV", "-T4", f"-p{puertos}", "--open", objetivo]

    try:
        # subprocess.run ejecuta el comando en el sistema operativo
        # capture_output=True → captura stdout y stderr en vez de imprimirlos
        # text=True → devuelve strings en vez de bytes
        resultado = subprocess.run(comando, capture_output=True, text=True, timeout=120)
        # timeout=120 → si nmap tarda más de 2 minutos, lo cancelamos

        if resultado.returncode == 0:
            # returncode 0 = el comando terminó sin errores
            print(resultado.stdout)
            return resultado.stdout
        else:
            err(f"Nmap terminó con error:\n{resultado.stderr}")
            return None

    except subprocess.TimeoutExpired:
        err("El escaneo tardó demasiado y fue cancelado (timeout 120s)")
        return None
    except FileNotFoundError:
        err("nmap no se encontró al ejecutar. ¿Está en el PATH?")
        return None


# ──────────────────────────────────────────────
# FASE 2: ENUMERACIÓN DE SUBDOMINIOS
# Probamos si subdominios comunes existen resolviendo
# su nombre DNS. Si resuelve → el subdominio existe.
# ──────────────────────────────────────────────

# Lista de subdominios comunes a probar.
# En proyectos reales se usan wordlists con miles de entradas
# (ej: SecLists de Daniel Miessler en GitHub).
SUBDOMINIOS_COMUNES = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging",
    "test", "vpn", "remote", "blog", "shop", "portal", "cdn",
    "m", "app", "beta", "secure", "dashboard", "login"
]

def enumerar_subdominios(dominio):
    """
    Para cada subdominio de la lista, construimos el FQDN
    (Fully Qualified Domain Name) y tratamos de resolverlo.
    
    Ejemplo: 'admin' + 'example.com' → 'admin.example.com'
    Si socket.gethostbyname lo resuelve, el subdominio existe.
    """
    titulo("FASE 2: ENUMERACIÓN DE SUBDOMINIOS")
    info(f"Probando {len(SUBDOMINIOS_COMUNES)} subdominios en {dominio} ...")

    encontrados = []  # Lista donde guardaremos los subdominios activos

    for sub in SUBDOMINIOS_COMUNES:
        fqdn = f"{sub}.{dominio}"  # Construimos el subdominio completo

        try:
            ip = socket.gethostbyname(fqdn)
            # Si llegamos aquí, el DNS respondió → subdominio activo
            ok(f"Encontrado: {fqdn} → {ip}")
            encontrados.append((fqdn, ip))  # Guardamos una tupla (dominio, ip)

        except socket.gaierror:
            # El subdominio no existe o no resuelve → lo ignoramos silenciosamente
            pass

    # Resumen al final
    if encontrados:
        info(f"Total subdominios encontrados: {len(encontrados)}")
    else:
        info("No se encontraron subdominios con la wordlist básica")

    return encontrados


# ──────────────────────────────────────────────
# FASE 3: DETECCIÓN DE TECNOLOGÍAS WEB
# Analizamos las cabeceras HTTP del servidor para
# identificar qué tecnologías usa el objetivo.
# Las cabeceras revelan mucho sin necesidad de exploits.
# ──────────────────────────────────────────────

def detectar_tecnologias(objetivo):
    """
    Hacemos una petición HTTP HEAD (solo cabeceras, sin descargar el body)
    y analizamos las cabeceras más reveladoras.

    Cabeceras interesantes:
      Server      → Revela el servidor web (Apache, nginx, IIS...)
      X-Powered-By→ Revela el lenguaje/framework (PHP, ASP.NET...)
      Set-Cookie  → Los nombres de cookies delatan tecnologías (PHPSESSID=PHP)
      X-Generator → A veces CMSs como WordPress lo incluyen
    """
    titulo("FASE 3: DETECCIÓN DE TECNOLOGÍAS WEB")

    # Probamos primero HTTPS, luego HTTP si falla
    for protocolo in ["https", "http"]:
        url = f"{protocolo}://{objetivo}"
        info(f"Intentando conexión a {url} ...")

        try:
            # verify=False → ignora errores de certificado SSL (útil en pentesting)
            # timeout=10 → no esperamos más de 10 segundos
            # allow_redirects=True → seguimos redirecciones (301, 302)
            respuesta = requests.get(
                url,
                timeout=10,
                verify=False,
                allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (compatible; ReconTool/1.0)"}
                # User-Agent personalizado: identifica nuestro script (importante en pentesting ético)
            )

            ok(f"Conexión exitosa → Código HTTP: {respuesta.status_code}")

            # Analizamos las cabeceras de la respuesta
            cabeceras = respuesta.headers
            print(f"\n{Color.AMARILLO}  Cabeceras relevantes:{Color.RESET}")

            # Cabeceras que nos interesan para identificar tecnologías
            cabeceras_objetivo = [
                "Server", "X-Powered-By", "X-Generator",
                "X-Frame-Options", "Content-Security-Policy",
                "Strict-Transport-Security", "Set-Cookie"
            ]

            tecnologias = {}
            for cabecera in cabeceras_objetivo:
                if cabecera in cabeceras:
                    valor = cabeceras[cabecera]
                    print(f"    {Color.VERDE}{cabecera}:{Color.RESET} {valor}")
                    tecnologias[cabecera] = valor

            # Análisis de cookies para inferir tecnologías
            if "Set-Cookie" in cabeceras:
                cookie = cabeceras["Set-Cookie"]
                if "PHPSESSID" in cookie:
                    ok("Tecnología detectada por cookie: PHP")
                elif "JSESSIONID" in cookie:
                    ok("Tecnología detectada por cookie: Java (JSP/Servlet)")
                elif "ASP.NET_SessionId" in cookie:
                    ok("Tecnología detectada por cookie: ASP.NET")

            # Verificamos cabeceras de seguridad ausentes (hallazgos útiles en reportes)
            print(f"\n{Color.AMARILLO}  Análisis de seguridad:{Color.RESET}")
            if "Strict-Transport-Security" not in cabeceras:
                info("HSTS no configurado (posible hallazgo de baja severidad)")
            if "X-Frame-Options" not in cabeceras:
                info("X-Frame-Options ausente (posible clickjacking)")
            if "Content-Security-Policy" not in cabeceras:
                info("CSP no configurado (posible vector XSS)")

            return tecnologias

        except requests.exceptions.SSLError:
            info(f"Error SSL en {url}, probando siguiente protocolo...")
        except requests.exceptions.ConnectionError:
            info(f"No se pudo conectar a {url}")
        except requests.exceptions.Timeout:
            info(f"Timeout al conectar con {url}")

    err("No se pudo establecer conexión HTTP/HTTPS con el objetivo")
    return {}


# ──────────────────────────────────────────────
# GENERADOR DE REPORTE
# Guardamos los resultados en un archivo .txt
# para documentar el escaneo (fundamental en pentesting real).
# ──────────────────────────────────────────────

def guardar_reporte(objetivo, ip, nmap_output, subdominios, tecnologias):
    """
    Escribe un reporte de texto con todos los hallazgos.
    En pentesting real, esto sería un PDF formal con CVSS scores.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_archivo = f"reporte_{objetivo}_{timestamp}.txt"

    with open(nombre_archivo, "w") as f:
        f.write(f"{'='*60}\n")
        f.write(f"  REPORTE DE RECONOCIMIENTO\n")
        f.write(f"  Objetivo : {objetivo}\n")
        f.write(f"  IP       : {ip}\n")
        f.write(f"  Fecha    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"{'='*60}\n\n")

        f.write("[ FASE 1 - ESCANEO DE PUERTOS ]\n")
        f.write(nmap_output if nmap_output else "Sin resultados\n")

        f.write("\n[ FASE 2 - SUBDOMINIOS ENCONTRADOS ]\n")
        if subdominios:
            for sub, ip_sub in subdominios:
                f.write(f"  {sub} → {ip_sub}\n")
        else:
            f.write("  Ninguno encontrado con wordlist básica\n")

        f.write("\n[ FASE 3 - TECNOLOGÍAS WEB ]\n")
        if tecnologias:
            for k, v in tecnologias.items():
                f.write(f"  {k}: {v}\n")
        else:
            f.write("  No se detectaron tecnologías\n")

    ok(f"Reporte guardado como: {nombre_archivo}")
    return nombre_archivo


# ──────────────────────────────────────────────
# PUNTO DE ENTRADA DEL PROGRAMA
# argparse maneja los argumentos de línea de comandos.
# Esto hace que el script sea usable como herramienta real.
# ──────────────────────────────────────────────

def main():
    # Configuramos el parser de argumentos
    parser = argparse.ArgumentParser(
        description="ReconTool - Script de reconocimiento para pentesting ético",
        epilog="Ejemplo: python3 recon.py -t example.com -p 1-65535"
    )

    # Argumentos disponibles:
    parser.add_argument("-t", "--target",   required=True,  help="Dominio o IP objetivo")
    parser.add_argument("-p", "--ports",    default="1-1000", help="Rango de puertos (default: 1-1000)")
    parser.add_argument("--no-nmap",        action="store_true", help="Omitir escaneo de puertos")
    parser.add_argument("--no-subdomain",   action="store_true", help="Omitir enumeración de subdominios")
    parser.add_argument("--no-web",         action="store_true", help="Omitir detección de tecnologías")
    parser.add_argument("--save",           action="store_true", help="Guardar reporte en archivo .txt")

    args = parser.parse_args()

    # Banner de inicio
    print(f"""
{Color.AZUL}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
  Script de Reconocimiento v1.0 | Solo uso ético
{Color.RESET}""")

    info(f"Objetivo: {args.target}")
    info(f"Inicio  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # ── Verificaciones previas ──
    if not args.no_nmap:
        verificar_nmap()

    ip = resolver_ip(args.target)

    # ── Ejecución de fases ──
    nmap_output  = None
    subdominios  = []
    tecnologias  = {}

    if not args.no_nmap:
        nmap_output = escaneo_puertos(args.target, args.ports)

    if not args.no_subdomain:
        subdominios = enumerar_subdominios(args.target)

    if not args.no_web:
        tecnologias = detectar_tecnologias(args.target)

    # ── Reporte final ──
    titulo("RESUMEN")
    ok(f"IP objetivo        : {ip}")
    ok(f"Subdominios activos: {len(subdominios)}")
    ok(f"Tecnologías web    : {len(tecnologias)}")

    if args.save:
        guardar_reporte(args.target, ip, nmap_output, subdominios, tecnologias)

    info("Escaneo completado. Recuerda: usa esta herramienta solo en sistemas con autorización.")


# Este bloque asegura que main() solo se ejecute cuando corres el script directamente,
# no cuando lo importas como módulo desde otro archivo.
if __name__ == "__main__":
    main()
