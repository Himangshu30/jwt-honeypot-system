"""
JWT Authentication Module for Honeypot Threat Intelligence System

This module provides JWT-based authentication with role-based access control.

Author: [REDACTED]
"""

from .jwt_auth import jwt_auth, require_auth, require_admin, require_analyst
from .routes import auth_bp

__all__ = [
    'jwt_auth',
    'require_auth', 
    'require_admin',
    'require_analyst',
    'auth_bp'
]