"""
Main Flask Application Server
Initializes Flask, enables CORS, registers routes, and manages database schema.
"""
import os
import sys
from pathlib import Path

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from flask import Flask, jsonify, render_template
from flask_cors import CORS

from backend.config import config
from backend.database.database import init_db
from backend.routes.api_routes import api_bp
from backend.routes.view_routes import view_bp


def create_app() -> Flask:
    """Application factory for the Simple NIDS Web App."""
    app = Flask(
        __name__,
        template_folder=config.TEMPLATE_FOLDER,
        static_folder=config.STATIC_FOLDER
    )

    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

    # Enable Cross-Origin Resource Sharing
    CORS(app, resources={r"/api/*": {"origins": "*"}})

    # Register Blueprints
    app.register_blueprint(view_bp)
    app.register_blueprint(api_bp)

    # Initialize Database Tables
    with app.app_context():
        init_db()

    # Generic Error Handlers
    @app.errorhandler(404)
    def not_found_error(e):
        return jsonify({"success": False, "message": "Resource not found"}), 404

    @app.errorhandler(413)
    def file_too_large(e):
        return jsonify({"success": False, "message": "File exceeds maximum upload size (16MB)"}), 413

    @app.errorhandler(500)
    def internal_error(e):
        return jsonify({"success": False, "message": "Internal server error"}), 500

    return app


app = create_app()

if __name__ == "__main__":
    print("\n" + "="*60)
    print(f" [*] Starting Simple NIDS Server on http://{config.HOST}:{config.PORT}")
    print("="*60 + "\n")
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
