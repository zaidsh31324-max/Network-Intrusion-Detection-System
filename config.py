"""
Centralized Configuration Module for Simple NIDS
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env if present
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

class Config:
    """Base application settings."""
    SECRET_KEY = os.getenv("SECRET_KEY", "academic-nids-secret-key-2026")
    DEBUG = os.getenv("DEBUG", "True").lower() in ("true", "1", "t")
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", 5000))

    # Directories
    TRAINED_MODELS_DIR = os.path.join(BASE_DIR, "backend", "trained_models")
    DATABASE_PATH = os.path.join(BASE_DIR, "backend", "database", "nids.db")
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "backend", "uploads")
    RAW_DATA_PATH = os.path.join(BASE_DIR, "data", "raw", "network_traffic.csv")

    # Upload configuration
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_UPLOAD_SIZE_MB", 16)) * 1024 * 1024  # 16 MB max
    ALLOWED_EXTENSIONS = {"csv"}

    # Frontend paths
    TEMPLATE_FOLDER = os.path.join(BASE_DIR, "frontend", "templates")
    STATIC_FOLDER = os.path.join(BASE_DIR, "frontend", "static")


config = Config()
