"""
Authentication Manager - User authentication and session management
"""

from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import secrets
import sqlite3
from typing import Dict, Any, Optional


class AuthManager:
    """Authentication and user management"""
    
    def __init__(self, database):
        self.db = database
    
    def initialize_auth_tables(self):
        """Initialize authentication tables"""
        with self.db.lock:
            # Users table
            self.db.cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    full_name TEXT,
                    role TEXT DEFAULT 'viewer',
                    is_active BOOLEAN DEFAULT 1,
                    email_verified BOOLEAN DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_login TEXT
                )
            ''')
            
            # Sessions table
            self.db.cursor.execute('''
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    session_token TEXT UNIQUE NOT NULL,
                    ip_address TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Email verification tokens
            self.db.cursor.execute('''
                CREATE TABLE IF NOT EXISTS verification_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used BOOLEAN DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Password reset tokens
            self.db.cursor.execute('''
                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used BOOLEAN DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Activity log
            self.db.cursor.execute('''
                CREATE TABLE IF NOT EXISTS activity_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    action TEXT NOT NULL,
                    details TEXT,
                    ip_address TEXT,
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            self.db.conn.commit()
            
            # Create default admin user if not exists
            self._create_default_admin()
            
            print("Authentication tables initialized")
    
    def _create_default_admin(self):
        """Create default admin user"""
        try:
            self.db.cursor.execute('SELECT COUNT(*) as count FROM users WHERE role = ?', ('admin',))
            admin_count = self.db.cursor.fetchone()['count']
            
            if admin_count == 0:
                password_hash = generate_password_hash('admin123', method='pbkdf2:sha256')
                self.db.cursor.execute('''
                    INSERT INTO users (username, email, password_hash, full_name, role, email_verified, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    'admin',
                    'admin@ids.local',
                    password_hash,
                    'System Administrator',
                    'admin',
                    True,
                    datetime.now().isoformat()
                ))
                self.db.conn.commit()
                print("Default admin user created (username: admin, password: admin123)")
        except Exception as e:
            print(f"Error creating default admin: {e}")
    
    def register_user(self, username: str, email: str, password: str, full_name: str = '') -> Dict[str, Any]:
        """Register a new user"""
        with self.db.lock:
            try:
                # Check if username or email exists
                self.db.cursor.execute('''
                    SELECT COUNT(*) as count FROM users 
                    WHERE username = ? OR email = ?
                ''', (username, email))
                
                if self.db.cursor.fetchone()['count'] > 0:
                    return {'success': False, 'error': 'Username or email already exists'}
                
                # Hash password
                password_hash = generate_password_hash(password, method='pbkdf2:sha256')
                
                # Insert user
                self.db.cursor.execute('''
                    INSERT INTO users (username, email, password_hash, full_name, created_at)
                    VALUES (?, ?, ?, ?, ?)
                ''', (
                    username,
                    email,
                    password_hash,
                    full_name,
                    datetime.now().isoformat()
                ))
                
                user_id = self.db.cursor.lastrowid
                self.db.conn.commit()
                
                # Log activity
                self.log_activity(user_id, 'register', f'User {username} registered')
                
                return {'success': True, 'user_id': user_id}
                
            except Exception as e:
                return {'success': False, 'error': str(e)}
    
    def login_user(self, username: str, password: str, ip_address: str) -> Dict[str, Any]:
        """Login user and create session"""
        with self.db.lock:
            try:
                # Get user
                self.db.cursor.execute('''
                    SELECT * FROM users 
                    WHERE username = ? AND is_active = 1
                ''', (username,))
                
                user = self.db.cursor.fetchone()
                
                if not user:
                    return {'success': False, 'error': 'Invalid credentials'}
                
                # Verify password
                if not check_password_hash(user['password_hash'], password):
                    return {'success': False, 'error': 'Invalid credentials'}
                
                # Check if email is verified
                if not user['email_verified']:
                    return {'success': False, 'error': 'Please verify your email first'}
                
                # Create session
                session_token = secrets.token_urlsafe(32)
                expires_at = (datetime.now() + timedelta(days=7)).isoformat()
                
                self.db.cursor.execute('''
                    INSERT INTO sessions (user_id, session_token, ip_address, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                ''', (
                    user['id'],
                    session_token,
                    ip_address,
                    datetime.now().isoformat(),
                    expires_at
                ))
                
                # Update last login
                self.db.cursor.execute('''
                    UPDATE users SET last_login = ? WHERE id = ?
                ''', (datetime.now().isoformat(), user['id']))
                
                self.db.conn.commit()
                
                # Log activity
                self.log_activity(user['id'], 'login', f'Login from {ip_address}', ip_address)
                
                return {
                    'success': True,
                    'session_token': session_token,
                    'user': {
                        'id': user['id'],
                        'username': user['username'],
                        'email': user['email'],
                        'full_name': user['full_name'],
                        'role': user['role']
                    }
                }
                
            except Exception as e:
                return {'success': False, 'error': str(e)}
    
    def verify_session(self, session_token: str) -> Dict[str, Any]:
        """Verify session token"""
        with self.db.lock:
            try:
                self.db.cursor.execute('''
                    SELECT s.*, u.id as user_id, u.username, u.email, u.full_name, u.role
                    FROM sessions s
                    JOIN users u ON s.user_id = u.id
                    WHERE s.session_token = ? AND s.expires_at > ? AND u.is_active = 1
                ''', (session_token, datetime.now().isoformat()))
                
                session = self.db.cursor.fetchone()
                
                if not session:
                    return {'valid': False}
                
                return {
                    'valid': True,
                    'user': {
                        'id': session['user_id'],
                        'username': session['username'],
                        'email': session['email'],
                        'full_name': session['full_name'],
                        'role': session['role']
                    }
                }
                
            except Exception as e:
                print(f"Session verification error: {e}")
                return {'valid': False}
    
    def logout_user(self, session_token: str) -> bool:
        """Logout user by invalidating session"""
        with self.db.lock:
            try:
                self.db.cursor.execute('''
                    DELETE FROM sessions WHERE session_token = ?
                ''', (session_token,))
                
                self.db.conn.commit()
                return True
            except Exception as e:
                print(f"Logout error: {e}")
                return False
    
    def store_verification_token(self, user_id: int, token: str):
        """Store email verification token"""
        with self.db.lock:
            expires_at = (datetime.now() + timedelta(hours=24)).isoformat()
            
            self.db.cursor.execute('''
                INSERT INTO verification_tokens (user_id, token, created_at, expires_at)
                VALUES (?, ?, ?, ?)
            ''', (user_id, token, datetime.now().isoformat(), expires_at))
            
            self.db.conn.commit()
    
    def verify_email_token(self, token: str) -> Dict[str, Any]:
        """Verify email using token"""
        with self.db.lock:
            try:
                self.db.cursor.execute('''
                    SELECT * FROM verification_tokens
                    WHERE token = ? AND used = 0 AND expires_at > ?
                ''', (token, datetime.now().isoformat()))
                
                token_data = self.db.cursor.fetchone()
                
                if not token_data:
                    return {'success': False, 'error': 'Invalid or expired token'}
                
                # Mark email as verified
                self.db.cursor.execute('''
                    UPDATE users SET email_verified = 1 WHERE id = ?
                ''', (token_data['user_id'],))
                
                # Mark token as used
                self.db.cursor.execute('''
                    UPDATE verification_tokens SET used = 1 WHERE id = ?
                ''', (token_data['id'],))
                
                self.db.conn.commit()
                
                return {'success': True}
                
            except Exception as e:
                return {'success': False, 'error': str(e)}
    
    def create_password_reset_token(self, email: str) -> Dict[str, Any]:
        """Create password reset token"""
        with self.db.lock:
            try:
                # Get user
                self.db.cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
                user = self.db.cursor.fetchone()
                
                if not user:
                    return {'success': False}
                
                # Create token
                token = secrets.token_urlsafe(32)
                expires_at = (datetime.now() + timedelta(hours=1)).isoformat()
                
                self.db.cursor.execute('''
                    INSERT INTO password_reset_tokens (user_id, token, created_at, expires_at)
                    VALUES (?, ?, ?, ?)
                ''', (user['id'], token, datetime.now().isoformat(), expires_at))
                
                self.db.conn.commit()
                
                return {'success': True, 'token': token}
                
            except Exception as e:
                return {'success': False, 'error': str(e)}
    
    def reset_password(self, token: str, new_password: str) -> Dict[str, Any]:
        """Reset password using token"""
        with self.db.lock:
            try:
                self.db.cursor.execute('''
                    SELECT * FROM password_reset_tokens
                    WHERE token = ? AND used = 0 AND expires_at > ?
                ''', (token, datetime.now().isoformat()))
                
                token_data = self.db.cursor.fetchone()
                
                if not token_data:
                    return {'success': False, 'error': 'Invalid or expired token'}
                
                # Update password
                password_hash = generate_password_hash(new_password, method='pbkdf2:sha256')
                
                self.db.cursor.execute('''
                    UPDATE users SET password_hash = ? WHERE id = ?
                ''', (password_hash, token_data['user_id']))
                
                # Mark token as used
                self.db.cursor.execute('''
                    UPDATE password_reset_tokens SET used = 1 WHERE id = ?
                ''', (token_data['id'],))
                
                self.db.conn.commit()
                
                return {'success': True}
                
            except Exception as e:
                return {'success': False, 'error': str(e)}
    
    def log_activity(self, user_id: int, action: str, details: str = '', ip_address: str = ''):
        """Log user activity"""
        try:
            with self.db.lock:
                self.db.cursor.execute('''
                    INSERT INTO activity_log (user_id, action, details, ip_address, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                ''', (user_id, action, details, ip_address, datetime.now().isoformat()))
                
                self.db.conn.commit()
        except Exception as e:
            print(f"Activity logging error: {e}")
    
    def get_all_users(self) -> list:
        """Get all users (admin only)"""
        with self.db.lock:
            self.db.cursor.execute('''
                SELECT id, username, email, full_name, role, is_active, email_verified, created_at, last_login
                FROM users
                ORDER BY created_at DESC
            ''')
            return [dict(row) for row in self.db.cursor.fetchall()]
    
    def get_activity_log(self, limit: int = 100) -> list:
        """Get activity log"""
        with self.db.lock:
            self.db.cursor.execute('''
                SELECT al.*, u.username
                FROM activity_log al
                LEFT JOIN users u ON al.user_id = u.id
                ORDER BY al.timestamp DESC
                LIMIT ?
            ''', (limit,))
            return [dict(row) for row in self.db.cursor.fetchall()]
