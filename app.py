"""
AI-Based Intrusion Detection System - Main Application
Complete with Authentication, Email Verification, and Real-time Monitoring
"""

from flask import Flask, jsonify, request, render_template, redirect, url_for, session
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_mailman import Mail, EmailMessage
from werkzeug.security import generate_password_hash, check_password_hash
import threading
import time
from datetime import datetime, timedelta
import json
import secrets
from functools import wraps
import os

# Import custom modules
from packet_capture import PacketCapturerSimulator
from threat_detector import ThreatDetector
from database import Database
from alert_system import AlertSystem
from auth import AuthManager
from firewall import FirewallManager

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
CORS(app)

# Email configuration (using Flask-Mailman - more reliable than Flask-Mail)
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME', 'your-email@gmail.com')  # Set your Gmail address or use environment variable
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD', '')      # Use App Password from environment variable
app.config['MAIL_DEFAULT_SENDER'] = app.config['MAIL_USERNAME']

mail = Mail(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize components
db = Database()
threat_detector = ThreatDetector(db)
alert_system = AlertSystem(mail)
auth_manager = AuthManager(db)
firewall_manager = FirewallManager()
packet_capturer = None
monitoring_active = False

# Thread lock for safe state management
monitoring_lock = threading.Lock()

# ============================================
# DECORATORS
# ============================================

def login_required(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_token = request.cookies.get('session_token')
        if not session_token:
            return jsonify({'error': 'Authentication required'}), 401
        
        result = auth_manager.verify_session(session_token)
        if not result['valid']:
            return jsonify({'error': 'Invalid or expired session'}), 401
        
        request.user = result['user']
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.user.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function

# ============================================
# PACKET CAPTURE CALLBACK
# ============================================

def packet_callback(packet_data):
    """Callback function for captured packets"""
    global monitoring_active
    
    if not monitoring_active:
        return
    
    try:
        # Analyze packet for threats using ML model
        threat_result = threat_detector.analyze_packet(packet_data)
        
        # Store packet in database
        packet_id = db.store_packet(packet_data)
        
        # If threat detected, store it and send alert
        if threat_result['is_threat']:
            threat_id = db.store_threat(threat_result, packet_id)
            
            # Send real-time alert via WebSocket
            socketio.emit('threat_detected', {
                'threat': threat_result,
                'packet': packet_data,
                'timestamp': datetime.now().isoformat()
            })
            
            # Block IP if critical threat
            if threat_result['severity'] == 'critical':
                firewall_manager.block_ip(packet_data['src_ip'])
                alert_system.send_alert(threat_result, packet_data)
        
        # Send packet data to frontend via WebSocket
        socketio.emit('packet_captured', {
            'packet': packet_data,
            'is_threat': threat_result['is_threat'],
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        print(f"Error processing packet: {e}")

# ============================================
# HTML PAGE ROUTES
# ============================================

@app.route('/')
def index():
    """Serve login page"""
    return render_template('login.html')

@app.route('/register')
def register_page():
    """Serve registration page"""
    return render_template('register.html')

@app.route('/dashboard')
def dashboard_page():
    """Serve dashboard page"""
    return render_template('dashboard.html')

@app.route('/profile')
def profile_page():
    """Serve profile page"""
    return render_template('profile.html')

@app.route('/admin')
def admin_page():
    """Serve admin panel page"""
    return render_template('admin.html')

@app.route('/forgot-password')
def forgot_password_page():
    """Serve forgot password page"""
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>')
def reset_password_page(token):
    """Serve reset password page"""
    return render_template('reset_password.html', token=token)

@app.route('/verify-email/<token>')
def verify_email(token):
    """Verify email address"""
    result = auth_manager.verify_email_token(token)
    if result['success']:
        return render_template('email_verified.html')
    else:
        return render_template('verification_failed.html', error=result.get('error'))

# ============================================
# AUTHENTICATION API ROUTES
# ============================================

@app.route('/api/register', methods=['POST'])
def register():
    """Register new user"""
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        full_name = data.get('full_name')
        
        if not all([username, email, password]):
            return jsonify({'error': 'Missing required fields'}), 400
        
        result = auth_manager.register_user(username, email, password, full_name)
        
        if result['success']:
            # Send verification email
            try:
                verification_token = secrets.token_urlsafe(32)
                auth_manager.store_verification_token(result['user_id'], verification_token)
                
                msg = EmailMessage(
                    'Verify Your Email - IDS System',
                    f'''
                    <html>
                        <body style="font-family: Arial, sans-serif;">
                            <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
                                <h2 style="color: #ff8c00;">Welcome to IDS System!</h2>
                                <p>Hi {full_name},</p>
                                <p>Thank you for registering. Please verify your email address by clicking the button below:</p>
                                <a href="http://localhost:5000/verify-email/{verification_token}" 
                                   style="display: inline-block; padding: 12px 24px; background: #ff8c00; color: white; text-decoration: none; border-radius: 5px; margin: 20px 0;">
                                    Verify Email
                                </a>
                                <p>Or copy and paste this link in your browser:</p>
                                <p>http://localhost:5000/verify-email/{verification_token}</p>
                                <p>This link will expire in 24 hours.</p>
                            </div>
                        </body>
                    </html>
                    ''',
                    to=[email]
                )
                msg.content_subtype = "html"
                mail.send(msg)
            except Exception as e:
                print(f"Could not send verification email: {e}")
            
            return jsonify({
                'message': 'Registration successful! Please check your email to verify your account.',
                'user_id': result['user_id']
            }), 201
        else:
            return jsonify({'error': result['error']}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Login user"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not all([username, password]):
            return jsonify({'error': 'Missing credentials'}), 400
        
        ip_address = request.remote_addr
        result = auth_manager.login_user(username, password, ip_address)
        
        if result['success']:
            response = jsonify({
                'message': 'Login successful',
                'user': result['user']
            })
            response.set_cookie('session_token', result['session_token'], 
                              httponly=True, secure=False, samesite='Lax',
                              max_age=7*24*60*60)
            return response, 200
        else:
            return jsonify({'error': result['error']}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    """Logout user"""
    try:
        session_token = request.cookies.get('session_token')
        if session_token:
            auth_manager.logout_user(session_token)
        
        response = jsonify({'message': 'Logout successful'})
        response.set_cookie('session_token', '', expires=0)
        return response, 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/verify-session', methods=['GET'])
def verify_session():
    """Verify current session"""
    try:
        session_token = request.cookies.get('session_token')
        if not session_token:
            return jsonify({'valid': False}), 401
        
        result = auth_manager.verify_session(session_token)
        
        if result['valid']:
            return jsonify({'valid': True, 'user': result['user']}), 200
        else:
            return jsonify({'valid': False}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# IDS MONITORING API ROUTES
# ============================================

@app.route('/api/start-monitoring', methods=['POST'])
@login_required
def start_monitoring():
    """Start packet capture and monitoring"""
    global monitoring_active, packet_capturer
    
    with monitoring_lock:
        if monitoring_active:
            return jsonify({'error': 'Monitoring already active'}), 400
        
        try:
            data = request.get_json() or {}
            interface = data.get('interface', 'eth0')
            
            auth_manager.log_activity(request.user['id'], 'start_monitoring', 
                                    f'Started monitoring on {interface}')
            
            packet_capturer = PacketCapturerSimulator(interface, packet_callback)
            packet_capturer.start()
            monitoring_active = True
            
            return jsonify({
                'success': True,
                'message': 'Monitoring started',
                'interface': interface
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/stop-monitoring', methods=['POST'])
@login_required
def stop_monitoring():
    """Stop packet capture and monitoring"""
    global monitoring_active, packet_capturer
    
    with monitoring_lock:
        if not monitoring_active:
            return jsonify({'error': 'Monitoring not active'}), 400
        
        try:
            auth_manager.log_activity(request.user['id'], 'stop_monitoring', 'Stopped monitoring')
            
            if packet_capturer:
                packet_capturer.stop()
            monitoring_active = False
            
            return jsonify({
                'success': True,
                'message': 'Monitoring stopped'
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/stats', methods=['GET'])
@login_required
def get_stats():
    """Get system statistics"""
    try:
        stats = db.get_statistics()
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats', methods=['GET'])
@login_required
def get_threats():
    """Get list of detected threats"""
    try:
        limit = request.args.get('limit', 50, type=int)
        threats = db.get_threats(limit)
        return jsonify({'threats': threats})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/block-ip', methods=['POST'])
@login_required
def block_ip():
    """Block an IP address"""
    try:
        data = request.get_json()
        ip_address = data.get('ip')
        
        if not ip_address:
            return jsonify({'error': 'IP address required'}), 400
        
        auth_manager.log_activity(request.user['id'], 'block_ip', f'Blocked IP: {ip_address}')
        
        firewall_manager.block_ip(ip_address)
        db.store_blocked_ip(ip_address)
        
        return jsonify({
            'success': True,
            'message': f'IP {ip_address} blocked successfully'
        })
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# WEBSOCKET EVENTS
# ============================================

@socketio.on('connect')
def handle_connect():
    """Handle WebSocket connection"""
    print('Client connected')
    emit('connection_status', {'status': 'connected'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle WebSocket disconnection"""
    print('Client disconnected')

# ============================================
# MAIN
# ============================================

if __name__ == '__main__':
    print("Initializing system...")
    db.initialize()
    auth_manager.initialize_auth_tables()
    
    print("Loading ML models...")
    threat_detector.load_model()
    
    print("\n" + "="*60)
    print("🛡️  AI-Based IDS Server Starting...")
    print("="*60)
    print(f"📡 API Endpoint: http://localhost:5000")
    print(f"🌐 Login: http://localhost:5000")
    print(f"📝 Registration: http://localhost:5000/register")
    print(f"📊 Dashboard: http://localhost:5000/dashboard")
    print("="*60 + "\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
