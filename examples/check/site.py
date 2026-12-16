"""A local storefront for the BotRange README. No external services or accounts."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Storefront(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            status = 200
            body = '<h1>Demo store</h1><a href="/login">Sign in</a>'
        elif self.path == "/login":
            status = 403
            body = "<h1>Sign-in closed for this demo</h1>"
        else:
            status = 404
            body = "<h1>Page not found</h1>"
        data = ('<!doctype html><link rel="icon" href="data:,">' + body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8731), Storefront) as server:
        print("Demo running at http://127.0.0.1:8731/  (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
