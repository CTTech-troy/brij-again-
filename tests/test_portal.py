"""Run with python -m unittest discover -s tests -v."""
import importlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient


class PortalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.environment = patch.dict(os.environ, {
            'VERCEL': '0',
            'DATABASE_URL': 'sqlite:///' + (Path(cls.directory.name) / 'test.db').as_posix(),
            'BRIJ_SECRET_KEY': 'test-only-stable-session-secret',
            'BRIJ_ADMIN_PASSWORD': 'Test-admin-password-123!',
        })
        cls.environment.start()
        cls.portal = importlib.import_module('app.main')
        cls.client = TestClient(cls.portal.app)
        cls.client.__enter__()
        result = cls.client.post('/api/login', json={
            'email': 'admin@brij.ng', 'password': 'Test-admin-password-123!',
        })
        assert result.status_code == 200, result.text
        cls.headers = {'Authorization': 'Bearer ' + result.json()['token']}

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        cls.portal.engine.dispose()
        cls.environment.stop()
        cls.directory.cleanup()

    def test_entrypoint_and_public_routes(self):
        from api.index import app
        self.assertIs(app, self.portal.app)
        for path in ['/', '/static/style.css', '/static/app.js', '/docs', '/openapi.json', '/api/health']:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        self.assertNotIn('BrijChange123!', self.client.get('/').text)

    def test_authentication_and_dashboard(self):
        self.assertEqual(self.client.get('/api/me').status_code, 401)
        self.assertEqual(self.client.post('/api/login', json={
            'email': 'admin@brij.ng', 'password': 'BrijChange123!',
        }).status_code, 401)
        self.assertEqual(self.client.get('/api/me', headers=self.headers).json()['role'], 'MD')
        self.assertEqual(self.client.get('/api/dashboard', headers=self.headers).status_code, 200)

    def test_create_customer_and_read_persisted_data(self):
        result = self.client.post('/api/customers', headers=self.headers, json={
            'company': 'Deployment test customer', 'next_followup': None,
        })
        self.assertEqual(result.status_code, 200, result.text)
        # A new client uses new request/database sessions.
        with TestClient(self.portal.app) as client:
            customers = client.get('/api/customers', headers=self.headers).json()
            self.assertIn(result.json()['id'], [customer['id'] for customer in customers])

    def test_staff_permissions_and_workflows(self):
        result = self.client.post('/api/users', headers=self.headers, json={
            'name': 'Test Staff', 'email': 'staff@example.test',
            'password': 'Test-staff-password-123!', 'role': 'Staff',
        })
        self.assertEqual(result.status_code, 200, result.text)
        login = self.client.post('/api/login', json={
            'email': 'staff@example.test', 'password': 'Test-staff-password-123!',
        })
        headers = {'Authorization': 'Bearer ' + login.json()['token']}
        self.assertEqual(self.client.get('/api/users', headers=headers).status_code, 403)
        report = self.client.post('/api/reports', headers=headers, json={'summary': 'Deployment checks'})
        self.assertEqual(report.status_code, 200, report.text)
        review = self.client.patch(f"/api/reports/{report.json()['id']}/review", headers=self.headers,
                                   json={'status': 'Approved'})
        self.assertEqual(review.json()['status'], 'Approved')
        leave = self.client.post('/api/leave', headers=headers, json={
            'leave_type': 'Annual', 'start_date': '2027-01-04',
            'end_date': '2027-01-05', 'reason': 'Test request',
        })
        self.assertEqual(leave.status_code, 200, leave.text)


class ProductionConfigTests(unittest.TestCase):
    def check_invalid_config(self, values, message):
        environment = {key: value for key, value in os.environ.items()
                       if key not in {'BRIJ_SECRET_KEY', 'DATABASE_URL'}}
        environment.update({'VERCEL': '1', **values})
        result = subprocess.run([sys.executable, '-c', 'import app.main'], env=environment,
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)

    def test_missing_session_secret(self):
        self.check_invalid_config({}, 'Set BRIJ_SECRET_KEY')

    def test_missing_database(self):
        self.check_invalid_config({'BRIJ_SECRET_KEY': 'test-only-secret'}, 'Set DATABASE_URL')

    def test_ephemeral_sqlite_rejected(self):
        self.check_invalid_config({'BRIJ_SECRET_KEY': 'test-only-secret',
                                   'DATABASE_URL': 'sqlite:////tmp/test.db'}, 'SQLite is not persistent')


if __name__ == '__main__':
    unittest.main()
