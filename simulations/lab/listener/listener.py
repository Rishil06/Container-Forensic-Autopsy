"""Benign lab listener on 4444. It only logs what it receives and replies with one fixed line.
It never executes anything it receives - this demonstrates the *network pattern* of a reverse shell, nothing more."""
import socketserver


class H(socketserver.StreamRequestHandler):
    def handle(self):
        data = self.rfile.readline(200)
        print("LAB-LISTENER received:", data.decode(errors="replace").strip(), flush=True)
        self.wfile.write(b"LAB-LISTENER: hello, nothing will be executed\n")


with socketserver.ThreadingTCPServer(("0.0.0.0", 4444), H) as s:
    s.serve_forever()
