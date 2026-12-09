"""
Serves the wallet page (web/) from this machine, for trying it before it is published. Any
static host does the same job.

    python3 scripts/serve.py [--port 8450]

It uses HTTPS with a certificate made here, because browsers only open the camera on a
secure page. It listens on this machine and on its Tailscale address.
"""
import argparse
import os
import ssl
import subprocess
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
                      ".wasm": "application/wasm", "": "application/octet-stream"}

    def __init__(self, *args):
        super().__init__(*args, directory=os.path.join(ROOT, "web"))

    def log_message(self, *args):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Browsers drop connections whenever they like, and at first over the certificate
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def certificate(folder, addresses):
    """A self-signed certificate for these addresses, made again only when they change."""
    cert, key, stamp = (os.path.join(folder, name) for name in ("cert.pem", "key.pem", "addresses.txt"))
    names = ",".join("IP:" + address for address in addresses) + ",DNS:localhost"
    if not os.path.exists(stamp) or open(stamp).read() != names:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "365", "-subj", "/CN=P2MR prototype", "-addext", "subjectAltName=" + names],
                       check=True, capture_output=True)
        with open(stamp, "w") as f:
            f.write(names)
    return cert, key


def serve(addresses, port, cert_folder):
    """Starts one server for each address, in the background."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate(cert_folder, addresses))
    for address in addresses:
        server = Server((address, port), Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8450)
    args = parser.parse_args()

    addresses = ["127.0.0.1"]
    tailscale = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True)
    if tailscale.returncode == 0:
        addresses.append(tailscale.stdout.split()[0])
    serve(addresses, args.port, os.path.join(ROOT, "var", "cert"))
    for address in addresses:
        print("https://%s:%d/" % (address, args.port), flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
