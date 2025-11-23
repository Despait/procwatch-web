#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ProcWatch Web Application — Flask-приложение для мониторинга процессов.

Поддерживает двухуровневую аутентификацию (обычный пользователь / продвинутый),
логирование всех действий, просмотр отчётов и создание дампов памяти.
"""




import os
import sys
import json
import hashlib
import time
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash

# Добавим путь к родительской папке для импорта ProcWatch
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from ProcWatch import ProcWatch, ProcWatchConfig
except ImportError:
    ProcWatch = None
    ProcWatchConfig = None

from config import config

# ============================================================================
# ИНИЦИАЛИЗАЦИЯ ПРИЛОЖЕНИЯ
# ============================================================================

app = Flask(__name__)
app.config.from_object(config['development'])

# Создаём необходимые директории
for directory in [app.config['LOG_DIR'], app.config['DUMP_DIR']]:
    Path(directory).mkdir(parents=True, exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# ============================================================================
# МОДЕЛИ БАЗЫ ДАННЫХ
# ============================================================================

class User(UserMixin, db.Model):
    """Модель пользователя."""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='user')  # 'user' или 'admin'
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    
    logs = db.relationship('ActionLog', backref='user', lazy=True, cascade='all, delete-orphan')
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def is_admin(self):
        return self.role == 'admin'
    
    def __repr__(self):
        return f'<User {self.username}>'

class Report(db.Model):
    """Модель отчёта о процессах."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    report_type = db.Column(db.String(50), default='snapshot')  # snapshot, monitor, volatility
    json_path = db.Column(db.String(255))
    snapshot_count = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_by = db.relationship('User', backref='reports')
    
    findings = db.relationship('Finding', backref='report', lazy=True, cascade='all, delete-orphan')
    
    def __repr__(self):
        return f'<Report {self.id}: {self.name}>'

class Finding(db.Model):
    """Модель находки (event) в отчёте."""
    id = db.Column(db.Integer, primary_key=True)
    report_id = db.Column(db.Integer, db.ForeignKey('report.id'), nullable=False)
    pid = db.Column(db.Integer)
    process_name = db.Column(db.String(255))
    exe_path = db.Column(db.String(255))
    flags = db.Column(db.Text)  # JSON array as string
    risk_level = db.Column(db.String(20), default='LOW')  # LOW, MEDIUM, HIGH
    details = db.Column(db.Text)  # JSON extra info
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def get_flags(self):
        try:
            return json.loads(self.flags) if self.flags else []
        except:
            return []
    
    def get_details(self):
        try:
            return json.loads(self.details) if self.details else {}
        except:
            return {}
    
    def __repr__(self):
        return f'<Finding {self.id}: PID {self.pid}>'

class ProcessSnapshot(db.Model):
    """Модель снимка процесса в момент времени."""
    id = db.Column(db.Integer, primary_key=True)
    pid = db.Column(db.Integer, nullable=False)
    ppid = db.Column(db.Integer)
    name = db.Column(db.String(255))
    exe_path = db.Column(db.String(255))
    cmdline = db.Column(db.Text)
    username = db.Column(db.String(255))
    memory_rss = db.Column(db.Integer)
    cpu_percent = db.Column(db.Float)
    listeners = db.Column(db.Integer, default=0)
    remote_endpoints = db.Column(db.Text)  # JSON array
    create_time = db.Column(db.Float)
    snapshot_time = db.Column(db.DateTime, default=datetime.utcnow)
    
    def get_endpoints(self):
        try:
            return json.loads(self.remote_endpoints) if self.remote_endpoints else []
        except:
            return []
    
    def __repr__(self):
        return f'<ProcessSnapshot {self.pid}: {self.name}>'

class ActionLog(db.Model):
    """Модель для логирования действий пользователя."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(255), nullable=False)  # 'view_reports', 'create_dump', 'run_scan' и т.д.
    description = db.Column(db.Text)
    status = db.Column(db.String(20), default='success')  # 'success', 'error'
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45))
    
    def __repr__(self):
        return f'<ActionLog {self.id}: {self.action}>'

class MemoryDump(db.Model):
    """Модель для отслеживания дампов памяти."""
    id = db.Column(db.Integer, primary_key=True)
    pid = db.Column(db.Integer, nullable=False)
    process_name = db.Column(db.String(255))
    file_path = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_by = db.relationship('User', backref='dumps')
    status = db.Column(db.String(20), default='pending')  # pending, completed, error
    error_message = db.Column(db.Text)
    
    def __repr__(self):
        return f'<MemoryDump {self.id}: PID {self.pid}>'

# ============================================================================
# ФУНКЦИИ ПОМОЩНИКИ
# ============================================================================

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def log_action(action, description='', status='success'):
    """Логирует действие пользователя."""
    if current_user.is_authenticated:
        log = ActionLog(
            user_id=current_user.id,
            action=action,
            description=description,
            status=status,
            ip_address=request.remote_addr
        )
        db.session.add(log)
        db.session.commit()

def admin_required(f):
    """Декоратор для проверки прав админа."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin():
            log_action('access_denied', f'Попытка доступа к {request.path}', 'error')
            flash('У вас нет прав доступа.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def get_procwatch_instance():
    """Получает или создаёт экземпляр ProcWatch."""
    if ProcWatch is None:
        return None
    try:
        return ProcWatch()
    except Exception as e:
        print(f"Error initializing ProcWatch: {e}")
        return None

# ============================================================================
# МАРШРУТЫ АУТЕНТИФИКАЦИИ
# ============================================================================

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password) and user.is_active:
            login_user(user, remember=request.form.get('remember') == 'on')
            user.last_login = datetime.utcnow()
            db.session.commit()
            log_action('login', f'Вход пользователя {username}')
            flash(f'Добро пожаловать, {username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            log_action('login_failed', f'Неудачная попытка входа: {username}', 'error')
            flash('Неверное имя пользователя или пароль.', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    username = current_user.username
    logout_user()
    log_action('logout', f'Выход пользователя {username}')
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('login'))

# ============================================================================
# МАРШРУТЫ ОСНОВНОГО ИНТЕРФЕЙСА
# ============================================================================

@app.route('/dashboard')
@login_required
def dashboard():
    """Главная страница с обзором."""
    stats = {
        'total_reports': Report.query.count(),
        'total_findings': Finding.query.count(),
        'total_users': User.query.count(),
        'total_dumps': MemoryDump.query.count(),
        'my_reports': Report.query.filter_by(created_by_id=current_user.id).count(),
    }
    
    recent_reports = Report.query.order_by(Report.created_at.desc()).limit(5).all()
    
    log_action('view_dashboard')
    
    return render_template('dashboard.html', stats=stats, recent_reports=recent_reports)

@app.route('/reports')
@login_required
def reports():
    """Список всех отчётов."""
    page = request.args.get('page', 1, type=int)
    filter_type = request.args.get('type', '')
    filter_user = request.args.get('user', '')
    
    query = Report.query
    
    if filter_type:
        query = query.filter_by(report_type=filter_type)
    
    if filter_user and current_user.is_admin():
        query = query.filter_by(created_by_id=filter_user)
    elif not current_user.is_admin():
        query = query.filter_by(created_by_id=current_user.id)
    
    reports_page = query.order_by(Report.created_at.desc()).paginate(page=page, per_page=app.config['ITEMS_PER_PAGE'])
    
    log_action('view_reports')
    
    return render_template('reports.html', reports=reports_page)

@app.route('/report/<int:report_id>')
@login_required
def report_detail(report_id):
    """Детали конкретного отчёта."""
    report = Report.query.get_or_404(report_id)
    
    # Проверка прав доступа
    if not current_user.is_admin() and report.created_by_id != current_user.id:
        flash('У вас нет доступа к этому отчёту.', 'danger')
        return redirect(url_for('reports'))
    
    findings = Finding.query.filter_by(report_id=report_id).all()
    
    log_action('view_report_detail', f'Просмотр отчёта #{report_id}')
    
    return render_template('report_detail.html', report=report, findings=findings)

@app.route('/processes')
@login_required
def processes():
    """Список текущих процессов."""
    page = request.args.get('page', 1, type=int)
    
    snapshots = ProcessSnapshot.query.order_by(ProcessSnapshot.snapshot_time.desc()).paginate(
        page=page, per_page=app.config['ITEMS_PER_PAGE']
    )
    
    log_action('view_processes')
    
    return render_template('processes.html', snapshots=snapshots)

# ============================================================================
# МАРШРУТЫ ДЕЙСТВИЙ (API-подобные)
# ============================================================================

@app.route('/api/scan-now', methods=['POST'])
@login_required
def api_scan_now():
    """Запускает сканирование процессов прямо сейчас."""
    try:
        pw = get_procwatch_instance()
        if not pw:
            return jsonify({'success': False, 'error': 'ProcWatch недоступен'}), 500
        
        # Собираем снимок
        snapshot = pw.collect_snapshot()
        cross = pw.crossview_sets()
        linux_audit = pw.auditd_recent_pids(30) if pw.config.IS_LINUX else {}
        win_fw_map = pw.windows_fw_listeners() if pw.config.IS_WINDOWS else {}
        
        # Анализируем
        findings = pw.analyze_snapshot(snapshot, cross, linux_audit, win_fw_map, pw.config)
        
        # Создаём отчёт в БД
        report = Report(
            name=f"Snapshot {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}",
            report_type='snapshot',
            snapshot_count=len(findings),
            created_by_id=current_user.id
        )
        db.session.add(report)
        db.session.flush()
        
        # Добавляем находки
        for f in findings:
            finding = Finding(
                report_id=report.id,
                pid=int(f.get('pid', 0)),
                process_name=f.get('name', ''),
                exe_path=f.get('exe', ''),
                flags=json.dumps(f.get('flags', []), ensure_ascii=False),
                risk_level=f.get('risk', 'LOW'),
                details=json.dumps({k: v for k, v in f.items() if k not in ('pid', 'name', 'exe', 'flags', 'risk')}, 
                                  ensure_ascii=False, default=str)
            )
            db.session.add(finding)
        
        # Добавляем снимки процессов
        for pid, info in snapshot.items():
            ps = ProcessSnapshot(
                pid=pid,
                ppid=info.get('ppid', 0),
                name=info.get('name', ''),
                exe_path=info.get('exe', ''),
                cmdline=' '.join(info.get('cmdline', [])),
                username=info.get('username', ''),
                memory_rss=info.get('memory_rss', 0),
                cpu_percent=info.get('cpu_percent', 0.0),
                listeners=info.get('listeners', 0),
                remote_endpoints=json.dumps(info.get('remote_endpoints', []), ensure_ascii=False),
                create_time=info.get('create_time', 0.0)
            )
            db.session.add(ps)
        
        db.session.commit()
        
        log_action('scan_processes', f'Выполнено сканирование, найдено {len(findings)} находок')
        
        return jsonify({
            'success': True,
            'report_id': report.id,
            'findings_count': len(findings),
            'message': f'Найдено {len(findings)} процессов'
        })
    
    except Exception as e:
        log_action('scan_processes', str(e), 'error')
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/create-dump/<int:pid>', methods=['POST'])
@login_required
@admin_required
def api_create_dump(pid):
    """Создаёт дамп памяти процесса (только для админов)."""
    try:
        pw = get_procwatch_instance()
        if not pw:
            return jsonify({'success': False, 'error': 'ProcWatch недоступен'}), 500
        
        dump_dir = Path(app.config['DUMP_DIR'])
        dump_path = pw.maybe_dump_memory(pid, dump_dir, pw.config)
        
        if not dump_path:
            log_action('create_dump', f'PID {pid}', 'error')
            return jsonify({'success': False, 'error': 'Не удалось создать дамп'}), 500
        
        # Записываем в БД
        file_size = os.path.getsize(dump_path) if os.path.exists(dump_path) else 0
        
        dump = MemoryDump(
            pid=pid,
            file_path=str(dump_path),
            file_size=file_size,
            created_by_id=current_user.id,
            status='completed'
        )
        db.session.add(dump)
        db.session.commit()
        
        log_action('create_dump', f'PID {pid}, размер {file_size} байт')
        
        return jsonify({
            'success': True,
            'dump_id': dump.id,
            'file_path': str(dump_path),
            'file_size': file_size,
            'message': f'Дамп создан: {dump_path}'
        })
    
    except Exception as e:
        log_action('create_dump', f'PID {pid}', 'error')
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/processes-list')
@login_required
def api_processes_list():
    """Возвращает JSON-список процессов (для AJAX обновления)."""
    try:
        pw = get_procwatch_instance()
        if not pw:
            return jsonify({'success': False, 'error': 'ProcWatch недоступен'}), 500
        
        snapshot = pw.collect_snapshot()
        
        processes = []
        for pid, info in list(snapshot.items())[:50]:  # Ограничиваем первыми 50
            processes.append({
                'pid': pid,
                'name': info.get('name', ''),
                'exe': info.get('exe', ''),
                'ppid': info.get('ppid', 0),
                'username': info.get('username', ''),
                'memory_rss': info.get('memory_rss', 0),
                'cpu_percent': round(info.get('cpu_percent', 0.0), 2),
                'listeners': info.get('listeners', 0)
            })
        
        return jsonify({
            'success': True,
            'timestamp': datetime.utcnow().isoformat(),
            'processes': processes
        })
    
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# МАРШРУТЫ АДМИНИСТРАТОРА
# ============================================================================

@app.route('/admin/users')
@login_required
@admin_required
def admin_users():
    """Управление пользователями (только для админов)."""
    page = request.args.get('page', 1, type=int)
    users = User.query.paginate(page=page, per_page=app.config['ITEMS_PER_PAGE'])
    
    log_action('admin_view_users')
    
    return render_template('admin/users.html', users=users)

@app.route('/admin/user/create', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_user_create():
    """Создание нового пользователя."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', 'user')
        
        if not username or not password:
            flash('Заполните все поля.', 'danger')
            return render_template('admin/user_form.html')
        
        if User.query.filter_by(username=username).first():
            flash('Пользователь с таким именем уже существует.', 'danger')
            return render_template('admin/user_form.html')
        
        user = User(username=username, role=role, is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        
        log_action('admin_create_user', f'Создан пользователь {username}')
        
        flash(f'Пользователь {username} создан.', 'success')
        return redirect(url_for('admin_users'))
    
    return render_template('admin/user_form.html')

@app.route('/admin/user/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_user_edit(user_id):
    """Редактирование пользователя."""
    user = User.query.get_or_404(user_id)
    
    if request.method == 'POST':
        role = request.form.get('role', 'user')
        is_active = request.form.get('is_active') == 'on'
        password = request.form.get('password', '').strip()
        
        user.role = role
        user.is_active = is_active
        if password:
            user.set_password(password)
        
        db.session.commit()
        
        log_action('admin_edit_user', f'Отредактирован пользователь {user.username}')
        
        flash(f'Пользователь {user.username} обновлён.', 'success')
        return redirect(url_for('admin_users'))
    
    return render_template('admin/user_edit.html', user=user)

@app.route('/admin/user/<int:user_id>/delete', methods=['POST'])
@login_required
@admin_required
def admin_user_delete(user_id):
    """Удаление пользователя."""
    user = User.query.get_or_404(user_id)
    
    if user.id == current_user.id:
        flash('Вы не можете удалить свой аккаунт.', 'danger')
        return redirect(url_for('admin_users'))
    
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    log_action('admin_delete_user', f'Удалён пользователь {username}')
    
    flash(f'Пользователь {username} удалён.', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/logs')
@login_required
@admin_required
def admin_logs():
    """Просмотр логов действий."""
    page = request.args.get('page', 1, type=int)
    filter_user = request.args.get('user', '')
    filter_action = request.args.get('action', '')
    
    query = ActionLog.query
    
    if filter_user:
        query = query.filter_by(user_id=filter_user)
    
    if filter_action:
        query = query.filter_by(action=filter_action)
    
    logs = query.order_by(ActionLog.timestamp.desc()).paginate(page=page, per_page=app.config['ITEMS_PER_PAGE'])
    users = User.query.all()
    
    log_action('admin_view_logs')
    
    return render_template('admin/logs.html', logs=logs, users=users)

@app.route('/admin/settings')
@login_required
@admin_required
def admin_settings():
    """Страница настроек приложения."""
    log_action('admin_view_settings')
    return render_template('admin/settings.html')

# ============================================================================
# ОБРАБОТЧИКИ ОШИБОК
# ============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message='Страница не найдена'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', code=500, message='Ошибка сервера'), 500

# ============================================================================
# КОНТЕКСТНЫЕ ПРОЦЕССОРЫ
# ============================================================================

@app.context_processor
def inject_config():
    return {
        'app_name': 'ProcWatch Web',
        'app_version': '1.0.0'
    }

# ============================================================================
# ИНИЦИАЛИЗАЦИЯ БД И СОЗДАНИЕ ПОЛЬЗОВАТЕЛЯ ПО УМОЛЧАНИЮ
# ============================================================================

def init_db():
    """Инициализирует БД и создаёт пользователей по умолчанию."""
    with app.app_context():
        db.create_all()
        
        # Проверяем, существует ли админ
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(username='admin', role='admin', is_active=True)
            admin.set_password('admin')
            db.session.add(admin)
            
            # Создаём демо-пользователя
            demo = User(username='user', role='user', is_active=True)
            demo.set_password('user')
            db.session.add(demo)
            
            db.session.commit()
            print("✓ Созданы пользователи по умолчанию:")
            print("  - admin / admin (роль: admin)")
            print("  - user / user (роль: user)")

# ============================================================================
# ТОЧКА ВХОДА
# ============================================================================

if __name__ == '__main__':
    init_db()
    print("🚀 Запуск ProcWatch Web приложения...")
    print("📍 Откройте http://localhost:5000 в браузере")
    app.run(debug=True, host='127.0.0.1', port=5000)
