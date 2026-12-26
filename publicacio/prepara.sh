#!/bin/bash
# Copia a publicacio/web només els fitxers de la web (mai .git, .idea ni aquesta carpeta).
set -euo pipefail
cd "$(dirname "$0")"
origen=..
rm -rf web && mkdir web
cp "$origen"/*.html "$origen"/*.css "$origen"/*.jpg web/
for carpeta in imatges videos documents; do cp -R "$origen/$carpeta" web/; done
find web -name '.*' -type f -delete
massa=$(find web -type f -size +26214400c)
if [ -n "$massa" ]; then echo "Fitxers de més de 25 MiB, Cloudflare els rebutjarà:"; echo "$massa"; exit 1; fi
echo "A punt: $(find web -type f | wc -l | tr -d ' ') fitxers a publicacio/web"
