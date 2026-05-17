#!/usr/bin/env python3
"""
Servidor HTTP mínimo que expone el scraper como endpoint.
Devuelve el mensaje dividido en chunks de max 4000 chars para Telegram.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
import cybersec_scraper as scraper

TELEGRAM_LIMIT = 4000  # margen de seguridad bajo el límite real de 4096


def split_message(msg: str) -> list[str]:
    """
    Divide el mensaje por bloques de noticia (separados por la línea ━━━)
    respetando el límite de Telegram. Nunca corta una noticia por la mitad.
    """
    # Separar por el divisor visual manteniendo el separador al final del bloque
    separator = "━━━━━━━━━━━━━━━━━━━━━\n\n"
    blocks = msg.split(separator)

    chunks = []
    current = ""

    for i, block in enumerate(blocks):
        # Reañadir el separador excepto en el último bloque
        piece = block + (separator if i < len(blocks) - 1 else "")

        if len(current) + len(piece) <= TELEGRAM_LIMIT:
            current += piece
        else:
            if current:
                chunks.append(current.strip())
            current = piece

    if current.strip():
        chunks.append(current.strip())

    return chunks if chunks else [msg[:TELEGRAM_LIMIT]]


class Handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path != "/scrape":
            self.send_response(404)
            self.end_headers()
            return

        try:
            noticias  = []
            noticias += scraper.fetch_cisa_kev()
            noticias += scraper.fetch_nvd()
            noticias += scraper.fetch_rss()
            noticias  = scraper.sort_noticias(noticias)

            msg, fecha, total, criticas, altas = scraper.build_telegram_message(noticias)

            # Dividir en partes si supera el límite
            partes = split_message(msg)

            output = {
                "mensaje":       partes[0],          # primera parte (para el nodo principal)
                "mensajes":      partes,              # todas las partes
                "total_partes":  len(partes),
                "fecha":         fecha,
                "total_alertas": total,
                "criticas":      criticas,
                "altas":         altas,
                "noticias":      noticias,
            }

            body = json.dumps(output, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        except Exception as e:
            error = json.dumps({"error": str(e)}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(error)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"🛡️  CyberSec Scraper API escuchando en http://0.0.0.0:{port}/scrape")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()