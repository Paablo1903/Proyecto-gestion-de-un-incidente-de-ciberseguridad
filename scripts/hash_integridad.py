#!/usr/bin/env python3
"""
hash_integridad.py - Verifica la integridad de las evidencias (cadena de custodia).

Verificar:  python scripts/hash_integridad.py muestras/hashes-muestras.txt muestras
Generar:    python scripts/hash_integridad.py --generar archivo1 archivo2 ...

El fichero de hashes usa el formato de sha256sum:  <hash>  <nombre>
"""
import hashlib
import os
import sys


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--generar":
        for ruta in sys.argv[2:]:
            print(f"{sha256(ruta)}  {os.path.basename(ruta)}")
        return 0
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)

    carpeta = sys.argv[2] if len(sys.argv) == 3 else "."
    problemas = 0
    with open(sys.argv[1]) as f:
        for linea in f:
            if not linea.strip():
                continue
            esperado, nombre = linea.split(maxsplit=1)
            nombre = nombre.strip().lstrip("*")
            ruta = os.path.join(carpeta, nombre)
            if not os.path.exists(ruta):
                estado = "NO ENCONTRADO"
            elif sha256(ruta).lower() == esperado.lower():
                estado = "OK (integro)"
            else:
                estado = "MODIFICADO (el hash no coincide)"
            if not estado.startswith("OK"):
                problemas += 1
            print(f"{estado:35} {nombre}")
    print("\nResultado:", "todas las evidencias son integras" if not problemas
          else f"{problemas} evidencia(s) con problemas")
    return 1 if problemas else 0


if __name__ == "__main__":
    sys.exit(main())
