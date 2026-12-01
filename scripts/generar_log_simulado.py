#!/usr/bin/env python3
"""
generar_log_simulado.py - Crea muestras/firewall-simulado.csv, un log SIMULADO con:
  - trafico normal y disperso, y
  - un beacon cada ~60 s de 10.10.20.37 hacia 203.0.113.45:443 (el caso)
    que termina con un envio de 4,3 MB a las 10:02:11.
Las IP son rangos reservados para documentacion (RFC 5737).

Uso:  python scripts/generar_log_simulado.py [salida.csv]
"""
import csv
import os
import random
import sys
from datetime import datetime, timedelta

random.seed(2026)
inicio = datetime(2026, 11, 16, 9, 20, 3)
filas = []

for i in range(43):  # beacon cada ~60,2 s; la ultima conexion cae a las 10:02:11
    t = inicio + timedelta(seconds=round(i * 60.2 + (random.uniform(-1, 1) if i < 42 else 0)))
    envio = 4380112 if i == 42 else random.randint(805, 818)
    filas.append((t, "10.10.20.37", "203.0.113.45", 443, envio))

destinos = ["192.0.2.10", "192.0.2.25", "192.0.2.80", "198.51.100.5", "198.51.100.90"]
for _ in range(40):  # trafico normal, sin patron regular
    t = inicio + timedelta(seconds=random.randint(0, 2600))
    filas.append((t, random.choice(["10.10.20.12", "10.10.20.37", "10.10.20.50"]),
                  random.choice(destinos), random.choice([80, 443]),
                  random.randint(500, 30000)))

filas.sort()
salida = sys.argv[1] if len(sys.argv) > 1 else os.path.join("muestras", "firewall-simulado.csv")
os.makedirs(os.path.dirname(salida) or ".", exist_ok=True)
with open(salida, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["hora", "origen", "destino", "puerto", "bytes_enviados"])
    for t, o, d, p, b in filas:
        w.writerow([t.strftime("%Y-%m-%d %H:%M:%S"), o, d, p, b])
print(f"{salida} creado con {len(filas)} conexiones")
