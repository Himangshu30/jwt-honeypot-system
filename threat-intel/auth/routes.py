#!/usr/bin/env python3
"""
Authentication Routes for Honeypot Threat Intelligence System
Handles login, logout, user management endpoints

Author: [REDACTED]
"""

import logging
from flask import Blueprint, request, jsonify
from .jwt_auth import jwt_auth, require_admin

logger = logging.getLogger(__name__)

# Create authentication blueprint
auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')

@auth_bp.route('/login', methods=['POST'])
def login():
    """Authenticate user and return JWT token"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                'error': 'Invalid request',
                'message': 'JSON payload required'
            }), 400
        
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({
                'error': 'Missing credentials',
                'message': 'Username and password are required'
            }), 400
        
        # Authenticate user
        user_data = jwt_auth.authenticate_user(username, password)
        if not user_data:
            return jsonify({
                'error': 'Authentication failed',
                'message': 'Invalid username or password'
            }), 401
        
        # Generate JWT token
        token = jwt_auth.generate_token(user_data)
        
        return jsonify({
            'message': 'Login successful',
            'token': token,
            'user': {
                'username': user_data['username'],
                'role': user_data['role']
            },
            'expires_in': jwt_auth.token_expiry_hours * 3600  # seconds
        }), 200
    
    except Exception as e:
        logger.error(f"Login error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/verify', methods=['POST'])
def verify_token():
    """Verify JWT token validity"""
    try:
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'error': 'Missing token',
                'message': 'Authorization header required'
            }), 401
        
        token = auth_header.split(' ')[1]
        is_valid, user_data = jwt_auth.verify_token(token)
        
        if not is_valid:
            return jsonify({
                'error': 'Invalid token',
                'message': 'Token is expired or invalid'
            }), 401
        
        return jsonify({
            'message': 'Token is valid',
            'user': {
                'username': user_data['username'],
                'role': user_data['role'],
                'iat': user_data['iat'],
                'exp': user_data['exp']
            }
        }), 200
    
    except Exception as e:
        logger.error(f"Token verification error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/refresh', methods=['POST'])
def refresh_token():
    """Refresh JWT token"""
    try:
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'error': 'Missing token',
                'message': 'Authorization header required'
            }), 401
        
        token = auth_header.split(' ')[1]
        is_valid, user_data = jwt_auth.verify_token(token)
        
        if not is_valid:
            return jsonify({
                'error': 'Invalid token',
                'message': 'Token is expired or invalid'
            }), 401
        
        # Generate new token
        new_token = jwt_auth.generate_token({
            'username': user_data['username'],
            'role': user_data['role'],
            'created_at': user_data.get('created_at')
        })
        
        return jsonify({
            'message': 'Token refreshed successfully',
            'token': new_token,
            'expires_in': jwt_auth.token_expiry_hours * 3600
        }), 200
    
    except Exception as e:
        logger.error(f"Token refresh error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/users', methods=['GET'])
@require_admin()
def list_users():
    """List all users (admin only)"""
    try:
        users = jwt_auth.list_users()
        return jsonify({
            'message': 'Users retrieved successfully',
            'users': users,
            'count': len(users)
        }), 200
    
    except Exception as e:
        logger.error(f"List users error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/users', methods=['POST'])
@require_admin()
def create_user():
    """Create a new user (admin only)"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                'error': 'Invalid request',
                'message': 'JSON payload required'
            }), 400
        
        username = data.get('username')
        password = data.get('password')
        role = data.get('role', 'analyst')
        
        if not username or not password:
            return jsonify({
                'error': 'Missing data',
                'message': 'Username and password are required'
            }), 400
        
        if role not in ['admin', 'analyst']:
            return jsonify({
                'error': 'Invalid role',
                'message': 'Role must be either "admin" or "analyst"'
            }), 400
        
        success = jwt_auth.create_user(username, password, role)
        if not success:
            return jsonify({
                'error': 'User creation failed',
                'message': 'Username already exists'
            }), 409
        
        return jsonify({
            'message': 'User created successfully',
            'user': {
                'username': username,
                'role': role
            }
        }), 201
    
    except Exception as e:
        logger.error(f"Create user error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/users/<username>/password', methods=['PUT'])
@require_admin()
def update_user_password(username):
    """Update user password (admin only)"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                'error': 'Invalid request',
                'message': 'JSON payload required'
            }), 400
        
        new_password = data.get('new_password')
        if not new_password:
            return jsonify({
                'error': 'Missing data',
                'message': 'New password is required'
            }), 400
        
        success = jwt_auth.update_user_password(username, new_password)
        if not success:
            return jsonify({
                'error': 'Password update failed',
                'message': 'User not found'
            }), 404
        
        return jsonify({
            'message': 'Password updated successfully'
        }), 200
    
    except Exception as e:
        logger.error(f"Update password error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/users/<username>/deactivate', methods=['PUT'])
@require_admin()
def deactivate_user(username):
    """Deactivate a user (admin only)"""
    try:
        # Prevent admin from deactivating themselves
        if hasattr(request, 'current_user') and request.current_user['username'] == username:
            return jsonify({
                'error': 'Cannot deactivate self',
                'message': 'You cannot deactivate your own account'
            }), 400
        
        success = jwt_auth.deactivate_user(username)
        if not success:
            return jsonify({
                'error': 'Deactivation failed',
                'message': 'User not found'
            }), 404
        
        return jsonify({
            'message': 'User deactivated successfully'
        }), 200
    
    except Exception as e:
        logger.error(f"Deactivate user error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/profile', methods=['GET'])
def get_profile():
    """Get current user profile"""
    try:
        # This endpoint uses the JWT middleware to get current user
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'error': 'Missing token',
                'message': 'Authorization header required'
            }), 401
        
        token = auth_header.split(' ')[1]
        is_valid, user_data = jwt_auth.verify_token(token)
        
        if not is_valid:
            return jsonify({
                'error': 'Invalid token',
                'message': 'Token is expired or invalid'
            }), 401
        
        user_info = jwt_auth.get_user_info(user_data['username'])
        if not user_info:
            return jsonify({
                'error': 'User not found',
                'message': 'User account may have been deleted'
            }), 404
        
        return jsonify({
            'message': 'Profile retrieved successfully',
            'profile': user_info
        }), 200
    
    except Exception as e:
        logger.error(f"Get profile error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/change-password', methods=['PUT'])
def change_password():
    """Change current user's password"""
    try:
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'error': 'Missing token',
                'message': 'Authorization header required'
            }), 401
        
        token = auth_header.split(' ')[1]
        is_valid, user_data = jwt_auth.verify_token(token)
        
        if not is_valid:
            return jsonify({
                'error': 'Invalid token',
                'message': 'Token is expired or invalid'
            }), 401
        
        data = request.get_json()
        if not data:
            return jsonify({
                'error': 'Invalid request',
                'message': 'JSON payload required'
            }), 400
        
        current_password = data.get('current_password')
        new_password = data.get('new_password')
        
        if not current_password or not new_password:
            return jsonify({
                'error': 'Missing data',
                'message': 'Current and new passwords are required'
            }), 400
        
        # Verify current password
        if not jwt_auth.authenticate_user(user_data['username'], current_password):
            return jsonify({
                'error': 'Invalid current password',
                'message': 'Current password is incorrect'
            }), 401
        
        # Update password
        success = jwt_auth.update_user_password(user_data['username'], new_password)
        if not success:
            return jsonify({
                'error': 'Password change failed',
                'message': 'Unable to update password'
            }), 500
        
        return jsonify({
            'message': 'Password changed successfully'
        }), 200
    
    except Exception as e:
        logger.error(f"Change password error: {e}")
        return jsonify({
            'error': 'Internal server error',
            'message': 'Please try again later'
        }), 500

@auth_bp.route('/health', methods=['GET'])
def auth_health():
    """Authentication service health check"""
    return jsonify({
        'service': 'Authentication Service',
        'status': 'healthy',
        'features': {
            'jwt_auth': True,
            'user_management': True,
            'role_based_access': True
        }
    }), 200