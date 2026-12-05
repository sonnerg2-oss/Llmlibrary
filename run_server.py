"""Run the Program-Independent Library Sidecar Server (Localhost + LAN Phone Camera)."""

from __future__ import annotations

import argparse
import os
import ssl
import sys

# Ensure stdout uses UTF-8 on Windows under IIS
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from server.app import create_server, get_lan_ip


def main() -> None:
    parser = argparse.ArgumentParser(description="Library Sidecar Localhost Server")
    parser.add_argument("--config", default="config/library_config.json")
    parser.add_argument("--host", default=None, help="Bind host (default from config: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from config: 8090)")
    parser.add_argument("--ssl-cert", default=None, help="Optional SSL cert.pem for HTTPS live camera stream")
    parser.add_argument("--ssl-key", default=None, help="Optional SSL key.pem for HTTPS live camera stream")
    args = parser.parse_args()

    # IIS (AspNetCoreModuleV2 / HttpPlatformHandler) entegrasyonu: IIS dinamik port atar
    iis_port = os.environ.get("HTTP_PLATFORM_PORT") or os.environ.get("ASPNETCORE_PORT")
    if iis_port:
        args.port = int(iis_port)
        args.host = "127.0.0.1"  # IIS proxy yaptığı için yerel ağı dinlemeliyiz

    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = args.config if os.path.isabs(args.config) else os.path.join(base_dir, args.config)

    httpd = create_server(config_path=config_path, base_dir=base_dir, host=args.host, port=args.port)
    scheme = "http"

    if args.ssl_cert and args.ssl_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.ssl_cert, keyfile=args.ssl_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    bind_host, bind_port = httpd.server_address
    lan_ip = get_lan_ip()

    print("=" * 64)
    print("  KÜTÜPHANE SIDECAR — LOCALHOST + TELEFON KAMERA SERVİSİ HAZIR")
    print("=" * 64)
    print(f"  Dış Ağ (Sodonetwork)   : {scheme}://sodonetwork.com:{bind_port}/mobile")
    print(f"  Bilgisayar (Localhost) : {scheme}://127.0.0.1:{bind_port}/mobile")
    print(f"  Telefon (Aynı Wi-Fi)   : {scheme}://{lan_ip}:{bind_port}/mobile")
    print(f"  REST API Sağlık        : {scheme}://sodonetwork.com:{bind_port}/health")
    print(f"  JPG Kapak Klasörü      : {os.path.join(base_dir, 'data', 'covers')}")
    print("=" * 64)
    print("  Durdurmak için CTRL+C tuşlarına basın.")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu temiz şekilde kapatıldı.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
