# sectool_core/server.py
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
from datetime import datetime
import threading
from .analyzer import RequestAnalyzer
from .storage import StorageManager
from .tui import print_notification

class SecToolHandler(BaseHTTPRequestHandler):
    """Simple HTTP handler without Flask dependencies"""

    def do_OPTIONS(self):
        """Handle CORS preflight"""
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'POST, GET, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def do_POST(self):
        """Handle POST requests from Burp"""
        if self.path == '/api/analyze':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)

            try:
                data = json.loads(post_data.decode('utf-8'))

                # Analyze
                analyzer = RequestAnalyzer()
                analysis = analyzer.analyze(data)

                # Store
                storage = StorageManager()
                session_id = storage.save_request(data, analysis)

                # FIX: Inject session_id so the UI knows what to tell you to type
                analysis['session_id'] = session_id

                # Print to terminal
                print_notification(data['request']['url'], analysis)

                # Send response
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()

                response = {
                    'status': 'success',
                    'session_id': session_id,
                    'analysis': analysis
                }
                self.wfile.write(json.dumps(response).encode())

            except Exception as e:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(json.dumps({'error': str(e)}).encode())

        elif self.path == '/api/payloads/xss':
            self.send_payloads('xss')
        elif self.path == '/api/payloads/sqli':
            self.send_payloads('sqli')
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        """Handle GET requests"""
        if self.path == '/api/sessions':
            storage = StorageManager()
            sessions = storage.get_sessions()

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(sessions).encode())

        elif self.path.startswith('/api/session/'):
            session_id = self.path.split('/')[-1]
            storage = StorageManager()
            session = storage.get_session(session_id)

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(session).encode())

        else:
            self.send_response(404)
            self.end_headers()

    def send_payloads(self, payload_type):
        """Send payload JSON"""
        import os
        payload_file = f'payloads/{payload_type}.json'

        if os.path.exists(payload_file):
            try:
                with open(payload_file, 'r') as f:
                    payloads = json.load(f)
            except json.JSONDecodeError:
                payloads = self.get_default_payloads(payload_type)
        else:
            payloads = self.get_default_payloads(payload_type)

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(payloads).encode())

    def get_default_payloads(self, payload_type):
        """Return default payloads if files don't exist"""
        if payload_type == 'xss':
            return [
                "<script>alert(1)</script>",
                "<img src=x onerror=alert(1)>",
                "<svg onload=alert(1)>",
                "javascript:alert(1)",
                "'\"><script>alert(1)</script>"
            ]
        else:
            return [
                "'",
                "' OR '1'='1",
                "' UNION SELECT NULL--",
                "' AND SLEEP(5)--",
                "'; DROP TABLE users--"
            ]

    def log_message(self, format, *args):
        """Suppress default logging"""
        pass

def start_server(port=8083):
    """Start the HTTP server"""
    server = HTTPServer(('127.0.0.1', port), SecToolHandler)
    print(f"🚀 SecTool API running on http://127.0.0.1:{port}")
    print(f"📡 Waiting for Burp extensions...\n")
    server.serve_forever()