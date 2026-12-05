"""HTTP regression checks for authentication and per-request server routing."""
import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from auth import _totp_code, new_totp_secret
from panel import BoundedHTTPServer, build_servers, make_handler


class MultiServerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.otp_secret = new_totp_secret()
        secret_path = Path(self.directory.name) / 'secrets.json'
        secret_path.write_text(json.dumps({
            'totp_secret': self.otp_secret,
        }))
        config = {'public': {'secrets_path': str(secret_path)}, 'servers': [
            {'id': 'vm1', 'name': 'VM 1', 'mode': 'local'},
            {'id': 'vm2', 'name': 'VM 2', 'mode': 'local'},
        ]}
        self.apps = build_servers(config, 0)
        for server_id, app in self.apps.items():
            app.get_routes['/api/services'] = lambda _, target=server_id: {'target': target}
            app.post_routes['/api/exec'] = lambda _, target=server_id: {'target': target}
        self.server = BoundedHTTPServer(('127.0.0.1', 0), make_handler(self.apps['vm1'], self.apps))
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, path, *, server=None, token=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        headers = {'Host': '127.0.0.1:0'}
        if server:
            headers['X-Panel-Server'] = server
        if token:
            headers['Authorization'] = f'Bearer {token}'
        try:
            connection.request('GET' if body is None else 'POST', path,
                               body=None if body is None else json.dumps(body), headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def login(self):
        status, payload = self.request('/api/login', body={
            'otp': _totp_code(self.otp_secret, int(time.time() // 30)),
        })
        self.assertEqual(status, 200)
        return payload['token']

    def test_private_inventory_and_routes_require_authentication(self):
        for server in ('vm1', 'vm2'):
            for path in ('/api/servers', '/api/services', '/api/live/stream'):
                self.assertEqual(self.request(path, server=server)[0], 401)

    def test_login_routes_to_each_server_and_logout_revokes_both(self):
        token = self.login()
        status, inventory = self.request('/api/servers', token=token)
        self.assertEqual(status, 200)
        self.assertEqual(inventory['servers'], [{'id': 'vm1', 'name': 'VM 1'}, {'id': 'vm2', 'name': 'VM 2'}])
        for server in ('vm2', 'vm1', 'vm2'):
            self.assertEqual(self.request('/api/services', server=server, token=token), (200, {'target': server}))
            self.assertEqual(self.request('/api/exec', server=server, token=token, body={}), (200, {'target': server}))
        self.request('/api/logout', token=token, body={})
        self.assertEqual(self.request('/api/services', server='vm2', token=token)[0], 401)

    def test_unknown_server_does_not_fall_back_to_default(self):
        self.assertEqual(self.request('/api/exec', server='invalid', token=self.login(), body={})[0], 400)

    def test_otp_cannot_be_reused(self):
        otp = _totp_code(self.otp_secret, int(time.time() // 30))
        self.assertEqual(self.request('/api/login', body={'otp': otp})[0], 200)
        self.assertEqual(self.request('/api/login', server='vm2', body={'otp': otp})[0], 401)

    def test_expired_otp_and_password_only_are_rejected(self):
        expired = _totp_code(self.otp_secret, int(time.time() // 30) - 5)
        self.assertEqual(self.request('/api/login', body={'otp': expired})[0], 401)
        self.assertEqual(self.request('/api/login', body={'password': 'old-password'})[0], 400)
        self.assertEqual(self.request('/api/login', body={'otp': '\u0661' * 6})[0], 401)

    def test_lockout_blocks_even_valid_otp(self):
        for _ in range(5):
            self.assertEqual(self.request('/api/login', body={'otp': 'invalid'})[0], 401)
        otp = _totp_code(self.otp_secret, int(time.time() // 30))
        self.assertEqual(self.request('/api/login', body={'otp': otp})[0], 429)

    def test_private_files_are_not_served(self):
        for path in ('/config.json', '/oracle_ssh_key', '/../auth.py', '/servers.private.json'):
            self.assertEqual(self.request(path)[0], 404)

    def raw_request(self, payload):
        with socket.create_connection(('127.0.0.1', self.server.server_port), timeout=3) as connection:
            connection.sendall(payload)
            return connection.recv(8192)

    def test_invalid_http_framing_is_rejected(self):
        for header in (b'Content-Length: bad', b'Content-Length: -1',
                       b'Content-Length: 2\r\nContent-Length: 2',
                       b'Transfer-Encoding: chunked\r\nContent-Length: 2'):
            response = self.raw_request(b'POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:0\r\n'
                                        + header + b'\r\n\r\n{}')
            self.assertIn(b'400 Bad Request', response)

    def test_slow_body_times_out(self):
        with patch('panel.REQUEST_TIMEOUT_SEC', 0.1):
            response = self.raw_request(b'POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:0\r\n'
                                        b'Content-Length: 20\r\n\r\n{')
        self.assertIn(b'408 Request Timeout', response)

    def test_unauthorized_command_rejected_before_body_read(self):
        response = self.raw_request(b'POST /api/exec HTTP/1.1\r\nHost: 127.0.0.1:0\r\n'
                                    b'Content-Length: 50000\r\n\r\n')
        self.assertIn(b'401 Unauthorized', response)

    def test_foreign_origin_cannot_submit_login(self):
        response = self.raw_request(b'POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:0\r\n'
                                    b'Origin: https://untrusted.example\r\nContent-Length: 2\r\n\r\n{}')
        self.assertIn(b'403 Forbidden', response)

    def test_security_headers(self):
        response = self.raw_request(b'GET / HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n')
        self.assertIn(b"script-src 'self'", response)
        self.assertIn(b"frame-ancestors 'none'", response)
        self.assertIn(b'X-Frame-Options: DENY', response)

    def test_connections_over_limit_are_closed(self):
        self.server._slots = threading.BoundedSemaphore(1)
        with socket.create_connection(('127.0.0.1', self.server.server_port), timeout=3) as held:
            held.sendall(b'GET / HTTP/1.1\r\n')
            deadline = time.monotonic() + 2
            while self.server._slots._value and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self.server._slots._value, 0)
            with socket.create_connection(('127.0.0.1', self.server.server_port), timeout=3) as excess:
                self.assertEqual(excess.recv(1), b'')


if __name__ == '__main__':
    unittest.main()
