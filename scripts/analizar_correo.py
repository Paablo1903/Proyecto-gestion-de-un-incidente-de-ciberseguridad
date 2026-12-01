#!/usr/bin/env python3
"""
analizar_correo.py - Analisis de un correo .eml sospechoso (solo lectura).

Uso:  python scripts/analizar_correo.py muestras/correo-phishing-simulado.eml

NO ejecuta adjuntos ni visita enlaces: solo lee cabeceras, busca indicios
de phishing y calcula el hash de los adjuntos para usarlo como IoC.
Solo usa la libreria estandar de Python.
"""
import email
import hashlib
import re
import sys
from email import policy
from email.utils import parseaddr

PALABRAS_URGENCIA = ["urgente", "hoy", "accion requerida", "acción requerida",
                     "retrasado", "bloqueada", "ultimo aviso", "último aviso"]
EXT_PELIGROSAS = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".iso",
                  ".zip", ".rar", ".7z", ".docm", ".xlsm")


def dominio(direccion):
    return parseaddr(direccion or "")[1].split("@")[-1].lower()


def resultado_auth(auth, protocolo):
    m = re.search(rf"\b{protocolo}=(\w+)", auth, re.IGNORECASE)
    return m.group(1).lower() if m else "no consta"


def main(ruta):
    with open(ruta, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    remitente = str(msg["From"] or "")
    return_path = str(msg["Return-Path"] or "")
    reply_to = str(msg["Reply-To"] or "")
    asunto = str(msg["Subject"] or "")
    auth = str(msg["Authentication-Results"] or "")

    # Cuerpo de texto y adjuntos (sin ejecutar nada)
    cuerpo, adjuntos = "", []
    for parte in msg.walk():
        nombre = parte.get_filename()
        if nombre:
            datos = parte.get_payload(decode=True) or b""
            adjuntos.append((nombre, len(datos), hashlib.sha256(datos).hexdigest()))
        elif parte.get_content_type() == "text/plain":
            cuerpo += parte.get_content()

    enlaces = re.findall(r"https?://[^\s\"<>]+", cuerpo)
    ips = []
    for r in msg.get_all("Received", []):
        ips += re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", str(r))

    spf = resultado_auth(auth, "spf")
    dkim = resultado_auth(auth, "dkim")
    dmarc = resultado_auth(auth, "dmarc")

    # Hallazgos y puntuacion
    hallazgos, puntos = [], 0

    def anotar(cond, texto, pts):
        nonlocal puntos
        if cond:
            hallazgos.append(f"[+{pts}] {texto}")
            puntos += pts

    anotar(dominio(remitente) != dominio(return_path),
           f"From ({dominio(remitente)}) y Return-Path ({dominio(return_path)}) no coinciden: suplantacion", 2)
    anotar(reply_to and dominio(reply_to) != dominio(remitente),
           f"Reply-To apunta a otro dominio ({dominio(reply_to)})", 2)
    anotar(spf != "pass", f"SPF = {spf}", 2)
    anotar(dkim != "pass", f"DKIM = {dkim}", 1)
    anotar(dmarc != "pass", f"DMARC = {dmarc}", 2)
    anotar(any(e.startswith("http://") for e in enlaces), "Enlace sin HTTPS", 1)
    anotar(any(dominio("x@" + re.sub(r"https?://([^/]+).*", r"\1", e)) != dominio(remitente)
               for e in enlaces), "Enlace a un dominio distinto del remitente", 1)
    anotar(any(n.lower().endswith(EXT_PELIGROSAS) for n, _, _ in adjuntos),
           "Adjunto con extension de riesgo (comprimido o ejecutable)", 2)
    texto = (asunto + " " + cuerpo).lower()
    anotar(any(p in texto for p in PALABRAS_URGENCIA), "Lenguaje de urgencia o amenaza", 1)

    veredicto = ("MUY PROBABLE PHISHING" if puntos >= 8
                 else "SOSPECHOSO" if puntos >= 4 else "SIN INDICIOS CLAROS")

    print(f"Archivo : {ruta}")
    print(f"Asunto  : {asunto}")
    print(f"From    : {remitente}")
    print(f"Return-P: {return_path}")
    print(f"Reply-To: {reply_to or '-'}")
    print(f"SPF/DKIM/DMARC: {spf} / {dkim} / {dmarc}")
    print("\nHALLAZGOS")
    for h in hallazgos or ["(ninguno)"]:
        print("  " + h)
    print(f"\nPUNTUACION: {puntos}  ->  {veredicto}")
    print("\nINDICADORES DE COMPROMISO (IoC)")
    for ip in dict.fromkeys(ips):
        print(f"  IP       {ip}")
    for e in enlaces:
        print(f"  URL      {e}")
    for d in dict.fromkeys([dominio(return_path), dominio(reply_to)]):
        if d:
            print(f"  Dominio  {d}")
    for nombre, tam, h in adjuntos:
        print(f"  Adjunto  {nombre} ({tam} bytes)  SHA-256: {h}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Uso: python analizar_correo.py archivo.eml")
    main(sys.argv[1])
