#!/usr/bin/env python3
"""Serveur statique du frontend dev : /reset → reset.html (sans extension)."""
import http.server, os, sys, urllib.parse

FRONT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), 'todo-app')

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=FRONT, **kw)

    def send_head(self):
        # /reset?token=x → reset.html
        path = urllib.parse.urlsplit(self.path).path
        candidate = path.lstrip('/') + '.html'
        if candidate and os.path.isfile(os.path.join('examples/todo-app', candidate)):
            self.path = path + '.html'
        return super().send_head()

if __name__ == '__main__':
    print(f"frontend sur http://localhost:4321 (dossier {FRONT})")
    http.server.HTTPServer(('0.0.0.0', 4321), Handler).serve_forever()
