#!/usr/bin/env python3
"""
detectar_beaconing.py - Busca beaconing (C2) y posible exfiltracion en un
log de firewall en CSV (hora, origen, destino, puerto, bytes_enviados).

Uso:  python scripts/detectar_beaconing.py muestras/firewall-simulado.csv

Criterio: >= 5 conexiones del mismo origen al mismo destino:puerto, con
intervalos casi constantes (coeficiente de variacion < 0.15) entre 5 y 900 s.
Exfiltracion: una conexion que envia mas de 20 veces la mediana y > 1 MB.
"""
import csv
import statistics
import sys
from collections import defaultdict
from datetime import datetime


def main(ruta):
    grupos = defaultdict(list)
    with open(ruta, newline="") as f:
        for fila in csv.DictReader(f):
            t = datetime.strptime(fila["hora"], "%Y-%m-%d %H:%M:%S")
            clave = (fila["origen"], fila["destino"], fila["puerto"])
            grupos[clave].append((t, int(fila["bytes_enviados"])))

    print(f"Conexiones analizadas: {sum(len(v) for v in grupos.values())}")
    print(f"Pares origen->destino: {len(grupos)}\n")
    sospechosos = 0

    for (origen, destino, puerto), cx in sorted(grupos.items()):
        if len(cx) < 5:
            continue
        cx.sort()
        tiempos = [t for t, _ in cx]
        intervalos = [(b - a).total_seconds() for a, b in zip(tiempos, tiempos[1:])]
        media = statistics.mean(intervalos)
        desv = statistics.pstdev(intervalos)
        cv = desv / media if media else 1
        if not (5 <= media <= 900 and cv < 0.15):
            continue
        sospechosos += 1
        tamanos = [b for _, b in cx]
        mediana = statistics.median(tamanos)
        print(f"[BEACONING] {origen} -> {destino}:{puerto}")
        print(f"   conexiones: {len(cx)}  | intervalo medio: {media:.1f} s  | variacion: {cv:.3f}")
        print(f"   primera: {tiempos[0]}  ultima: {tiempos[-1]}")
        print(f"   bytes enviados: mediana {mediana:.0f}, maximo {max(tamanos)}")
        for t, b in cx:
            if b > 20 * mediana and b > 1_000_000:
                print(f"   [POSIBLE EXFILTRACION] {t}: {b} bytes ({b / 1_048_576:.1f} MiB)")
        print()

    if not sospechosos:
        print("No se detecta ningun patron de beaconing.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Uso: python detectar_beaconing.py log.csv")
    main(sys.argv[1])
