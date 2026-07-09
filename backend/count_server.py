from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

req_count = 0

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass # Suppress logging

    def do_GET(self):
        global req_count
        req_count += 1
        
        self.send_response(404)
        self.send_header('Content-Length', '5')
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        self.wfile.write(b"Hello")

def run(server_class=HTTPServer, handler_class=Handler, port=8888):
    server_address = ('', port)
    httpd = server_class(server_address, handler_class)
    print(f'Starting server on port {port}...')
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    return httpd

if __name__ == '__main__':
    import time
    httpd = run()
    try:
        while True:
            time.sleep(1)
            print(f"Requests so far: {req_count}")
    except KeyboardInterrupt:
        pass
