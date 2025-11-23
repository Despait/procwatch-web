import os
from datetime import timedelta

class Config:
    """Базовая конфигурация приложения."""
    # Flask
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///procwatch.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Flask-Login
    PERMANENT_SESSION_LIFETIME = timedelta(days=7)
    SESSION_REFRESH_EACH_REQUEST = True
    
    # Приложение
    PROCWATCH_DB_PATH = os.path.join(os.path.dirname(__file__), 'instance', 'procwatch.db')
    LOG_DIR = os.path.join(os.path.dirname(__file__), 'instance', 'logs')
    DUMP_DIR = os.path.join(os.path.dirname(__file__), 'instance', 'dumps')
    
    # Пагинация
    ITEMS_PER_PAGE = 20

class DevelopmentConfig(Config):
    """Конфигурация для разработки."""
    DEBUG = True
    TESTING = False

class ProductionConfig(Config):
    """Конфигурация для production."""
    DEBUG = False
    TESTING = False

class TestingConfig(Config):
    """Конфигурация для тестирования."""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
