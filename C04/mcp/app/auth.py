"""
Authentication and User Management

Handles user registration, login, and session management.
"""

import json
import os
from pathlib import Path
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from typing import Dict, Optional, Any

# User data file path
BASE_DIR = Path(__file__).parent
USERS_FILE = BASE_DIR / "users.json"


def load_users() -> list:
    """Load users from JSON file."""
    if USERS_FILE.exists():
        try:
            with open(USERS_FILE, 'r') as f:
                return json.load(f)
        except Exception:
            return []
    return []


def save_users(users: list) -> bool:
    """Save users to JSON file."""
    try:
        with open(USERS_FILE, 'w') as f:
            json.dump(users, f, indent=2)
        return True
    except Exception as e:
        print(f"Error saving users: {e}")
        return False


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """Get user by username."""
    users = load_users()
    for user in users:
        if user.get('username') == username:
            return user
    return None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    """Get user by user ID."""
    users = load_users()
    for user in users:
        if user.get('user_id') == user_id:
            return user
    return None


def create_user(username: str, password: str, email: str = None) -> Dict[str, Any]:
    """
    Create a new user.
    
    Args:
        username: Username (must be unique)
        password: Plain text password (will be hashed)
        email: Optional email address
    
    Returns:
        User dict with user_id, or error dict
    """
    # Validate username
    if not username or len(username) < 3:
        return {"error": "Username must be at least 3 characters"}
    
    if not password or len(password) < 6:
        return {"error": "Password must be at least 6 characters"}
    
    # Check if username already exists
    if get_user_by_username(username):
        return {"error": "Username already exists"}
    
    # Create user
    users = load_users()
    user_id = f"USER{len(users) + 1:03d}"
    
    user = {
        "user_id": user_id,
        "username": username,
        "password_hash": generate_password_hash(password),
        "email": email or "",
        "created_at": datetime.now().isoformat(),
        "last_login": None,
        "role": "user"  # Default role, can be extended for authorization testing
    }
    
    users.append(user)
    if save_users(users):
        # Return user without password hash
        user_copy = user.copy()
        del user_copy['password_hash']
        return user_copy
    else:
        return {"error": "Failed to save user"}


def verify_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """
    Verify user credentials.
    
    Args:
        username: Username
        password: Plain text password
    
    Returns:
        User dict (without password hash) if valid, None otherwise
    """
    user = get_user_by_username(username)
    if not user:
        return None
    
    if check_password_hash(user['password_hash'], password):
        # Update last login
        users = load_users()
        for u in users:
            if u.get('username') == username:
                u['last_login'] = datetime.now().isoformat()
                break
        save_users(users)
        
        # Return user without password hash
        user_copy = user.copy()
        del user_copy['password_hash']
        return user_copy
    
    return None


def list_users() -> list:
    """List all users (without password hashes)."""
    users = load_users()
    return [{k: v for k, v in user.items() if k != 'password_hash'} for user in users]
