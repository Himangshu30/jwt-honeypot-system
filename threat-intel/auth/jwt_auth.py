#!/usr/bin/env python3
"""
JWT Authentication System for Honeypot Threat Intelligence
Handles user authentication, token generation, and validation

Author: [REDACTED]
"""

import os
import jwt
import hashlib
import secrets
import logging
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Dict, Optional, Tuple
from flask import request, jsonify, current_app

logger = logging.getLogger(__name__)

class JWTAuth:
    """JWT Authentication handler"""
    
    def __init__(self, secret_key: str = None, token_expiry_hours: int = 24):
        """Initialize JWT authentication"""
        self.secret_key = secret_key or os.getenv('JWT_SECRET_KEY', self._generate_secret_key())
        self.token_expiry_hours = token_expiry_hours
        self.algorithm = 'HS256'
        
        # In-memory user store (in production, use a proper database)
        # NOTE: Replace these with your own credentials
        self.users = {
            'admin': {
                'password_hash': self._hash_password('CHANGE_THIS_PASSWORD'),
                'role': 'admin',
                'created_at': datetime.now(timezone.utc).isoformat(),
                'active': True
            },
            'analyst': {
                'password_hash': self._hash_password('CHANGE_THIS_PASSWORD'),
                'role': 'analyst',
                'created_at': datetime.now(timezone.utc).isoformat(),
                'active': True
            }
        }
        
        logger.info("JWT Authentication system initialized")
    
    @staticmethod
    def _generate_secret_key() -> str:
        """Generate a secure random secret key"""
        return secrets.token_hex(32)
    
    @staticmethod
    def _hash_password(password: str) -> str:
        """Hash password using SHA-256 with salt"""
        salt = secrets.token_hex(16)
        password_hash = hashlib.sha256((password + salt).encode()).hexdigest()
        return f"{salt}:{password_hash}"
    
    def _verify_password(self, password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        try:
            salt, hash_value = password_hash.split(':')
            return hashlib.sha256((password + salt).encode()).hexdigest() == hash_value
        except ValueError:
            return False
    
    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """Authenticate user credentials"""
        user = self.users.get(username)
        if not user or not user['active']:
            return None
        
        if self._verify_password(password, user['password_hash']):
            return {
                'username': username,
                'role': user['role'],
                'created_at': user['created_at']
            }
        return None
    
    def generate_token(self, user_data: Dict) -> str:
        """Generate JWT token for authenticated user"""
        payload = {
            'username': user_data['username'],
            'role': user_data['role'],
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(hours=self.token_expiry_hours)
        }
        
        token = jwt.encode(payload, self.secret_key, algorithm=self.algorithm)
        logger.info(f"Generated JWT token for user: {user_data['username']}")
        return token
    
    def verify_token(self, token: str) -> Tuple[bool, Optional[Dict]]:
        """Verify JWT token and return user data"""
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[self.algorithm])
            
            # Check if user still exists and is active
            username = payload['username']
            user = self.users.get(username)
            if not user or not user['active']:
                return False, None
            
            return True, payload
        
        except jwt.ExpiredSignatureError:
            logger.warning("JWT token expired")
            return False, None
        except jwt.InvalidTokenError as e:
            logger.warning(f"Invalid JWT token: {e}")
            return False, None
    
    def create_user(self, username: str, password: str, role: str = 'analyst') -> bool:
        """Create a new user"""
        if username in self.users:
            return False
        
        self.users[username] = {
            'password_hash': self._hash_password(password),
            'role': role,
            'created_at': datetime.now(timezone.utc).isoformat(),
            'active': True
        }
        
        logger.info(f"Created new user: {username} with role: {role}")
        return True
    
    def update_user_password(self, username: str, new_password: str) -> bool:
        """Update user password"""
        if username not in self.users:
            return False
        
        self.users[username]['password_hash'] = self._hash_password(new_password)
        logger.info(f"Updated password for user: {username}")
        return True
    
    def deactivate_user(self, username: str) -> bool:
        """Deactivate a user"""
        if username not in self.users:
            return False
        
        self.users[username]['active'] = False
        logger.info(f"Deactivated user: {username}")
        return True
    
    def list_users(self) -> Dict:
        """List all users (without password hashes)"""
        users_list = {}
        for username, user_data in self.users.items():
            users_list[username] = {
                'role': user_data['role'],
                'created_at': user_data['created_at'],
                'active': user_data['active']
            }
        return users_list
    
    def require_auth(self, required_role: str = None):
        """Decorator to require JWT authentication for endpoints"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                # Get token from header
                auth_header = request.headers.get('Authorization')
                if not auth_header or not auth_header.startswith('Bearer '):
                    return jsonify({
                        'error': 'Missing or invalid Authorization header',
                        'message': 'Please provide a valid JWT token'
                    }), 401
                
                token = auth_header.split(' ')[1]
                is_valid, user_data = self.verify_token(token)
                
                if not is_valid:
                    return jsonify({
                        'error': 'Invalid or expired token',
                        'message': 'Please login again'
                    }), 401
                
                # Check role if required
                if required_role and user_data['role'] != required_role and user_data['role'] != 'admin':
                    return jsonify({
                        'error': 'Insufficient permissions',
                        'message': f'Required role: {required_role}'
                    }), 403
                
                # Add user data to request context
                request.current_user = user_data
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator
    
    def get_user_info(self, username: str) -> Optional[Dict]:
        """Get user information"""
        user = self.users.get(username)
        if not user:
            return None
        
        return {
            'username': username,
            'role': user['role'],
            'created_at': user['created_at'],
            'active': user['active']
        }

# Global JWT auth instance
jwt_auth = JWTAuth()

def require_auth(required_role: str = None):
    """Global auth decorator"""
    return jwt_auth.require_auth(required_role)

def require_admin():
    """Admin-only decorator"""
    return jwt_auth.require_auth('admin')

def require_analyst():
    """Analyst or admin decorator"""
    return jwt_auth.require_auth('analyst')