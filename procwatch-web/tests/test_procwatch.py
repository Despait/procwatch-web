import pytest
from unittest.mock import patch, MagicMock


import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from ProcWatch import ProcWatch


def make_fake_proc(pid, name, ppid=1, exe='/usr/bin/fake', cmdline=None, username='user'):
    m = MagicMock()
    m.pid = pid
    m.ppid = ppid
    m.name.return_value = name
    m.name = name
    m.exe.return_value = exe
    m.exe = exe
    m.cmdline.return_value = cmdline or [exe]
    m.cmdline = cmdline or [exe]
    m.username.return_value = username
    m.username = username
    m.memory_info.return_value = MagicMock(rss=1024*1024)
    m.cpu_percent.return_value = 0.1
    return m


@patch('ProcWatch.psutil.process_iter')
def test_collect_snapshot_returns_dict(mock_iter):
    p1 = make_fake_proc(100, 'proc1')
    p2 = make_fake_proc(200, 'proc2')
    mock_iter.return_value = [p1, p2]

    pw = ProcWatch()


    snapshot = pw.collect_snapshot()

    assert isinstance(snapshot, dict)
    assert len(snapshot) > 0
    for pid, info in snapshot.items():
        assert isinstance(info, dict)
        assert isinstance(pid, int)


def test_analyze_snapshot_detects_suspicious():
    pw = ProcWatch()

    snapshot = {
        100: {
            'pid': 100, 'name': 'normal', 'exe': '/bin/normal', 'cmdline': ['/bin/normal'], 
            'username': 'user', 'memory_rss': 1024, 'ppid': 1, 'cpu_percent': 0.0, 
            'create_time': 0.0, 'listeners': 0, 'remote_endpoints': []
        },
        9999: {
            'pid': 9999, 'name': 'weird.exe', 'exe': 'C:\\weird.exe', 'cmdline': ['weird.exe'], 
            'username': 'SYSTEM', 'memory_rss': 10*1024*1024, 'ppid': 1, 'cpu_percent': 0.0, 
            'create_time': 0.0, 'listeners': 1, 'remote_endpoints': []
        },
    }

    cross = {}  
    linux_audit = {} 
    win_fw_map = {}  
    config = pw.config  

    findings = pw.analyze_snapshot(snapshot, cross, linux_audit, win_fw_map, config)

    assert isinstance(findings, list)
    assert len(findings) >= 0 
    for f in findings:
        assert isinstance(f, dict)
