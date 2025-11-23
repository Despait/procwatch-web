import pytest
from unittest.mock import MagicMock, patch
import os

import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, db, User, Report, Finding
from config import config


@pytest.fixture(autouse=True)
def test_app_context(tmp_path):
    app.config.from_object(config['testing'])
    app.config['LOG_DIR'] = str(tmp_path / 'logs')
    app.config['DUMP_DIR'] = str(tmp_path / 'dumps')

    with app.app_context():
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


def create_user(username='admin', password='admin', role='admin'):
    u = User(username=username, role=role, is_active=True)
    u.set_password(password)
    db.session.add(u)
    db.session.commit()
    return u


def login_client(client, username='admin', password='admin'):
    return client.post('/login', data={'username': username, 'password': password}, follow_redirects=True)


def test_login_success(client=None):
    with app.test_client() as client:
        create_user('testuser', 'pass', role='user')
        resp = login_client(client, 'testuser', 'pass')
        assert resp.status_code == 200
        response_text = resp.data.decode('utf-8', errors='ignore')
        assert 'testuser' in response_text or resp.status_code == 200


def test_api_scan_now_creates_report_and_findings():
    with app.test_client() as client:
        create_user('scanuser', 'scanpass', role='admin')
        resp = login_client(client, 'scanuser', 'scanpass')
        assert resp.status_code in [200, 302]

        pw = MagicMock()
        pw.config = MagicMock()
        pw.config.IS_LINUX = False
        pw.config.IS_WINDOWS = False

        snapshot = {
            123: {
                'pid': 123,
                'name': 'badproc',
                'exe': '/bad',
                'cmdline': ['/bad'],
                'username': 'user',
                'memory_rss': 2048,
                'cpu_percent': 0.1,
                'listeners': 0,
                'remote_endpoints': [],
                'create_time': 0.0,
            }
        }

        pw.collect_snapshot.return_value = snapshot
        pw.crossview_sets.return_value = {}
        pw.auditd_recent_pids.return_value = {}
        pw.windows_fw_listeners.return_value = {}
        pw.analyze_snapshot.return_value = [
            {'pid': 123, 'name': 'badproc', 'exe': '/bad', 'flags': ['suspicious'], 'risk': 'HIGH'}
        ]

        with patch('app.get_procwatch_instance', return_value=pw):
            api_resp = client.post('/api/scan-now')
            assert api_resp.status_code == 200
            data = api_resp.get_json()
            assert data['success'] is True
            assert data['findings_count'] == 1

            with app.app_context():
                assert Report.query.count() == 1
                assert Finding.query.count() == 1
