"""
Alert System Module - Email and SMS notifications for threats
Uses Flask-Mailman for emails and Twilio for SMS
"""

from flask_mailman import EmailMessage
from datetime import datetime
from typing import Dict, Any, List
import os

try:
    from twilio.rest import Client
    TWILIO_AVAILABLE = True
except ImportError:
    TWILIO_AVAILABLE = False
    print("Warning: Twilio not available. SMS alerts disabled.")


class AlertSystem:
    """Alert system for sending threat notifications"""
    
    def __init__(self, mail_instance=None):
        self.mail = mail_instance
        
        # Email configuration
        self.admin_emails = os.getenv('ADMIN_EMAILS', 'admin@example.com').split(',')
        
        # Twilio configuration (optional)
        self.twilio_enabled = TWILIO_AVAILABLE and os.getenv('TWILIO_ACCOUNT_SID') and os.getenv('TWILIO_AUTH_TOKEN')
        if self.twilio_enabled:
            self.twilio_client = Client(
                os.getenv('TWILIO_ACCOUNT_SID'),
                os.getenv('TWILIO_AUTH_TOKEN')
            )
            self.twilio_from = os.getenv('TWILIO_PHONE_NUMBER')
            self.admin_phones = os.getenv('ADMIN_PHONES', '').split(',')
        else:
            print("Twilio not configured. SMS alerts disabled.")
        
        # Alert throttling (prevent spam)
        self.last_alert_time = {}
        self.min_alert_interval = 60  # seconds
        
        # Severity thresholds for alerts
        self.email_severity_threshold = ['medium', 'high', 'critical']
        self.sms_severity_threshold = ['critical']
    
    def send_alert(self, threat_result: Dict[str, Any], packet_data: Dict[str, Any]):
        """Send alert notifications based on threat severity"""
        severity = threat_result.get('severity', 'low')
        threat_type = threat_result.get('threat_type', 'Unknown')
        
        # Check if we should throttle this alert
        if self._should_throttle(threat_type):
            return
        
        # Send email alert
        if severity in self.email_severity_threshold:
            self._send_email_alert(threat_result, packet_data)
        
        # Send SMS alert for critical threats
        if severity in self.sms_severity_threshold and self.twilio_enabled:
            self._send_sms_alert(threat_result, packet_data)
    
    def _should_throttle(self, threat_type: str) -> bool:
        """Check if we should throttle this alert type"""
        current_time = datetime.now().timestamp()
        
        if threat_type in self.last_alert_time:
            time_since_last = current_time - self.last_alert_time[threat_type]
            if time_since_last < self.min_alert_interval:
                return True
        
        self.last_alert_time[threat_type] = current_time
        return False
    
    def _send_email_alert(self, threat_result: Dict[str, Any], packet_data: Dict[str, Any]):
        """Send email alert"""
        if not self.mail:
            print("Email not configured. Skipping email alert.")
            return
        
        try:
            severity = threat_result.get('severity', 'low')
            threat_type = threat_result.get('threat_type', 'Unknown')
            confidence = threat_result.get('confidence', 0)
            details = threat_result.get('details', [])
            
            src_ip = packet_data.get('src_ip', 'Unknown')
            dst_ip = packet_data.get('dst_ip', 'Unknown')
            src_port = packet_data.get('src_port', 0)
            dst_port = packet_data.get('dst_port', 0)
            
            # Severity colors and icons
            severity_config = {
                'critical': {'color': '#dc2626', 'icon': '🚨', 'bg': '#fee2e2'},
                'high': {'color': '#f97316', 'icon': '⚠️', 'bg': '#ffedd5'},
                'medium': {'color': '#eab308', 'icon': '⚡', 'bg': '#fef9c3'},
                'low': {'color': '#3b82f6', 'icon': 'ℹ️', 'bg': '#dbeafe'}
            }
            
            config = severity_config.get(severity, severity_config['low'])
            
            # Create email
            msg = EmailMessage(
                f"{config['icon']} IDS Alert: {threat_type} [{severity.upper()}]",
                f'''
                <html>
                <head>
                    <style>
                        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                        .header {{ 
                            background: {config['color']}; 
                            color: white; 
                            padding: 20px; 
                            border-radius: 8px 8px 0 0; 
                        }}
                        .content {{ 
                            background: #f9fafb; 
                            padding: 20px; 
                            border-radius: 0 0 8px 8px;
                            border: 1px solid #e5e7eb;
                        }}
                        .alert-box {{ 
                            background: {config['bg']}; 
                            border-left: 4px solid {config['color']}; 
                            padding: 15px; 
                            margin: 15px 0;
                            border-radius: 4px;
                        }}
                        .info-grid {{ 
                            display: grid; 
                            grid-template-columns: 120px 1fr; 
                            gap: 10px;
                            margin: 15px 0;
                        }}
                        .label {{ font-weight: bold; color: #6b7280; }}
                        .value {{ color: #111827; }}
                        .footer {{ 
                            text-align: center; 
                            color: #6b7280; 
                            font-size: 12px; 
                            margin-top: 20px;
                            padding-top: 15px;
                            border-top: 1px solid #e5e7eb;
                        }}
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h2 style="margin: 0;">{config['icon']} Security Alert</h2>
                            <p style="margin: 5px 0 0 0; opacity: 0.9;">Intrusion Detection System</p>
                        </div>
                        
                        <div class="content">
                            <div class="alert-box">
                                <h3 style="margin: 0 0 10px 0; color: {config['color']};">
                                    {threat_type}
                                </h3>
                                <p style="margin: 0;">Severity: <strong>{severity.upper()}</strong></p>
                                <p style="margin: 5px 0 0 0;">Confidence: <strong>{confidence:.1%}</strong></p>
                            </div>
                            
                            <h4>Threat Details</h4>
                            <ul>
                                {''.join(f'<li>{detail.get("description", "")}</li>' for detail in details)}
                            </ul>
                            
                            <h4>Network Information</h4>
                            <div class="info-grid">
                                <span class="label">Source IP:</span>
                                <span class="value">{src_ip}</span>
                                
                                <span class="label">Source Port:</span>
                                <span class="value">{src_port}</span>
                                
                                <span class="label">Destination IP:</span>
                                <span class="value">{dst_ip}</span>
                                
                                <span class="label">Destination Port:</span>
                                <span class="value">{dst_port}</span>
                                
                                <span class="label">Protocol:</span>
                                <span class="value">{packet_data.get('protocol_name', 'Unknown')}</span>
                                
                                <span class="label">Timestamp:</span>
                                <span class="value">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
                            </div>
                            
                            <div style="margin-top: 20px; padding: 15px; background: white; border-radius: 4px;">
                                <h4 style="margin-top: 0;">Recommended Actions</h4>
                                <ul style="margin: 0;">
                                    <li>Review the threat details in the dashboard</li>
                                    <li>Consider blocking the source IP if threat is confirmed</li>
                                    <li>Monitor for similar patterns from other sources</li>
                                    <li>Update firewall rules if necessary</li>
                                </ul>
                            </div>
                        </div>
                        
                        <div class="footer">
                            <p>This is an automated alert from your Intrusion Detection System</p>
                            <p>Do not reply to this email. Check your IDS dashboard for more details.</p>
                        </div>
                    </div>
                </body>
                </html>
                ''',
                to=self.admin_emails
            )
            msg.content_subtype = "html"
            
            self.mail.send(msg)
            print(f"Email alert sent for {threat_type}")
            
        except Exception as e:
            print(f"Error sending email alert: {e}")
    
    def _send_sms_alert(self, threat_result: Dict[str, Any], packet_data: Dict[str, Any]):
        """Send SMS alert for critical threats"""
        if not self.twilio_enabled:
            return
        
        try:
            threat_type = threat_result.get('threat_type', 'Unknown')
            src_ip = packet_data.get('src_ip', 'Unknown')
            
            message = f"🚨 CRITICAL IDS ALERT\n\n" \
                     f"Threat: {threat_type}\n" \
                     f"Source: {src_ip}\n" \
                     f"Time: {datetime.now().strftime('%H:%M:%S')}\n\n" \
                     f"Check dashboard immediately."
            
            for phone in self.admin_phones:
                if phone.strip():
                    self.twilio_client.messages.create(
                        body=message,
                        from_=self.twilio_from,
                        to=phone.strip()
                    )
            
            print(f"SMS alert sent for {threat_type}")
            
        except Exception as e:
            print(f"Error sending SMS alert: {e}")
    
    def send_summary_report(self, stats: Dict[str, Any], threats: List[Dict]):
        """Send daily summary report"""
        if not self.mail:
            print("Email not configured. Skipping summary report.")
            return
        
        try:
            # Build the threat items separately to avoid nested f-strings
            threat_items = ''.join(
                f'''
                <div class="threat-item">
                    <strong>{threat.get("threat_type", "Unknown")}</strong> - 
                    {threat.get("severity", "").upper()} - 
                    From {threat.get("src_ip", "Unknown")}<br>
                    <small>{threat.get("timestamp", "")}</small>
                </div>
                '''
                for threat in threats[:5]
            )

            # Create summary email
            msg = EmailMessage(
                "📊 IDS Daily Summary Report",
                f'''
                <html>
                <head>
                    <style>
                        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                        .container {{ max-width: 700px; margin: 0 auto; padding: 20px; }}
                        .header {{ background: linear-gradient(135deg, #ff8c00, #ffa500); color: white; padding: 30px; border-radius: 8px 8px 0 0; }}
                        .stats-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin: 20px 0; }}
                        .stat-box {{ background: #f9fafb; padding: 20px; border-radius: 8px; border: 1px solid #e5e7eb; text-align: center; }}
                        .stat-value {{ font-size: 32px; font-weight: bold; color: #ff8c00; margin: 10px 0; }}
                        .stat-label {{ color: #6b7280; font-size: 14px; }}
                        .threat-item {{ background: white; padding: 15px; margin: 10px 0; border-left: 4px solid #ef4444; border-radius: 4px; }}
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h2 style="margin: 0;">Daily Security Summary</h2>
                            <p style="margin: 5px 0 0 0; opacity: 0.9;">{datetime.now().strftime('%B %d, %Y')}</p>
                        </div>
                        
                        <div style="padding: 30px; background: white;">
                            <h3>System Statistics</h3>
                            <div class="stats-grid">
                                <div class="stat-box">
                                    <div class="stat-label">Total Packets</div>
                                    <div class="stat-value">{stats.get('total_packets', 0)}</div>
                                </div>
                                <div class="stat-box">
                                    <div class="stat-label">Threats Detected</div>
                                    <div class="stat-value">{stats.get('total_threats', 0)}</div>
                                </div>
                                <div class="stat-box">
                                    <div class="stat-label">Blocked IPs</div>
                                    <div class="stat-value">{stats.get('blocked_ips', 0)}</div>
                                </div>
                                <div class="stat-box">
                                    <div class="stat-label">Safe Packets</div>
                                    <div class="stat-value">{stats.get('safe_packets', 0)}</div>
                                </div>
                            </div>
                            
                            <h3>Recent Critical Threats</h3>
                            {threat_items}
                            
                            <p style="margin-top: 30px; color: #6b7280; font-size: 14px;">
                                This is an automated report from your Intrusion Detection System.
                            </p>
                        </div>
                    </div>
                </body>
                </html>
                ''',
                to=self.admin_emails
            )
            msg.content_subtype = "html"
            
            self.mail.send(msg)
            print("Summary report sent")
            
        except Exception as e:
            print(f"Error sending summary report: {e}")
