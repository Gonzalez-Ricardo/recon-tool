# 🔍 ReconTool

Script de reconocimiento automatizado para pentesting ético, desarrollado en Python 3.

> ⚠️ **Uso exclusivo en sistemas con autorización explícita.** El uso no autorizado puede ser ilegal.

---

## ¿Qué hace?

Automatiza las 3 primeras fases de un pentest estándar:

| Fase | Módulo | Descripción |
|------|--------|-------------|
| 1 | Escaneo de puertos | Usa Nmap para detectar servicios y versiones |
| 2 | Enumeración de subdominios | Resolución DNS con wordlist integrada |
| 3 | Detección de tecnologías | Análisis de cabeceras HTTP y cookies |

---

## Instalación

```bash
# Clonar el repositorio
git clone https://github.com/tu-usuario/recon-tool.git
cd recon-tool

# Instalar dependencias de Python
pip3 install -r requirements.txt

# Instalar nmap (si no lo tienes)
sudo apt install nmap       # Debian/Ubuntu/Kali
brew install nmap           # macOS
```

---

## Uso

```bash
# Escaneo completo
python3 recon.py -t example.com

# Solo puertos específicos
python3 recon.py -t example.com -p 80,443,8080

# Guardar reporte en archivo .txt
python3 recon.py -t example.com --save

# Omitir fases específicas
python3 recon.py -t example.com --no-nmap
python3 recon.py -t example.com --no-subdomain

# Ver ayuda completa
python3 recon.py --help
```

### Argumentos disponibles

| Argumento | Descripción | Default |
|-----------|-------------|---------|
| `-t, --target` | Dominio o IP objetivo | requerido |
| `-p, --ports` | Rango de puertos | `1-1000` |
| `--no-nmap` | Omitir escaneo de puertos | - |
| `--no-subdomain` | Omitir enumeración de subdominios | - |
| `--no-web` | Omitir detección de tecnologías | - |
| `--save` | Guardar reporte en `.txt` | - |

---

## Ejemplo de salida

```
==================================================
  FASE 1: ESCANEO DE PUERTOS
==================================================
[*] Escaneando puertos 1-1000 en scanme.nmap.org ...
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 6.6.1p1
80/tcp open  http    Apache httpd 2.4.7

==================================================
  FASE 2: ENUMERACIÓN DE SUBDOMINIOS
==================================================
[+] Encontrado: www.example.com → 93.184.216.34
[+] Encontrado: mail.example.com → 93.184.216.35

==================================================
  FASE 3: DETECCIÓN DE TECNOLOGÍAS WEB
==================================================
[+] Conexión exitosa → Código HTTP: 200
  Server: Apache/2.4.7
  X-Powered-By: PHP/7.4.3
[*] HSTS no configurado (posible hallazgo de baja severidad)
```

---

## Dependencias

```
requests==2.31.0
urllib3==2.0.7
```

Instalar con: `pip3 install -r requirements.txt`

Herramienta externa requerida: **nmap** (se verifica automáticamente al iniciar)

---

## Estructura del proyecto

```
recon-tool/
├── recon.py           # Script principal
├── requirements.txt   # Dependencias Python
├── README.md          # Este archivo
└── writeups/          # (Opcional) Reportes de práctica en VMs
```

---

## Laboratorio de pruebas

Para practicar de forma legal, puedes usar este script contra:

- `scanme.nmap.org` → Servidor oficial de Nmap habilitado para pruebas
- Máquinas de **TryHackMe** o **HackTheBox** (dentro de su VPN)
- Máquinas vulnerables de **VulnHub** en tu red local

---

## Mejoras futuras

- [ ] Integración con Shodan API
- [ ] Exportar reporte en formato HTML/PDF
- [ ] Wordlist de subdominios ampliada (SecLists)
- [ ] Detección de WAF (Web Application Firewall)
- [ ] Soporte para IPv6

---

## Autor

**[Tu nombre]**  
Estudiante de ciberseguridad | Enfocado en pentesting ético  
[LinkedIn](#) · [TryHackMe](#) · [HackTheBox](#)

---

## Disclaimer

Este script fue desarrollado con fines educativos. El autor no se hace responsable del uso indebido. Utilízalo únicamente en sistemas sobre los que tengas autorización explícita por escrito.
