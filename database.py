"""
Database Module - SQLite database for storing packets, threats, and system data
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import threading


class Database:
    """SQLite database manager for IDS"""
    
    def __init__(self, db_path='ids_database.db'):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._create_connection()
    
    def _create_connection(self):
        """Create database connection"""
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
    
    def initialize(self):
        """Initialize database tables"""
        with self.lock:
            # Packets table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol_name TEXT,
                    length INTEGER,
                    ttl INTEGER,
                    is_threat BOOLEAN DEFAULT 0,
                    raw_data TEXT
                )
            ''')
            
            # Threats table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    packet_id INTEGER,
                    timestamp TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL,
                    details TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    blocked BOOLEAN DEFAULT 0,
                    FOREIGN KEY (packet_id) REFERENCES packets(id)
                )
            ''')
            
            # Blocked IPs table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    blocked_at TEXT NOT NULL,
                    reason TEXT,
                    auto_blocked BOOLEAN DEFAULT 1
                )
            ''')
            
            # System statistics table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    total_packets INTEGER DEFAULT 0,
                    total_threats INTEGER DEFAULT 0,
                    blocked_ips INTEGER DEFAULT 0,
                    safe_packets INTEGER DEFAULT 0
                )
            ''')
            
            # Create indices for better performance
            self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)')
            self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_threats_timestamp ON threats(timestamp)')
            self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity)')
            self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip)')
            self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(dst_ip)')
            
            self.conn.commit()
            print("Database initialized successfully")
    
    def store_packet(self, packet_data: Dict[str, Any]) -> int:
        """Store captured packet in database"""
        with self.lock:
            try:
                self.cursor.execute('''
                    INSERT INTO packets (timestamp, src_ip, dst_ip, src_port, dst_port,
                                       protocol_name, length, ttl, raw_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    packet_data.get('timestamp', datetime.now().isoformat()),
                    packet_data.get('src_ip', ''),
                    packet_data.get('dst_ip', ''),
                    packet_data.get('src_port', 0),
                    packet_data.get('dst_port', 0),
                    packet_data.get('protocol_name', 'UNKNOWN'),
                    packet_data.get('length', 0),
                    packet_data.get('ttl', 0),
                    json.dumps(packet_data)
                ))
                
                self.conn.commit()
                return self.cursor.lastrowid
            except Exception as e:
                print(f"Error storing packet: {e}")
                return -1
    
    def store_threat(self, threat_result: Dict[str, Any], packet_id: int) -> int:
        """Store detected threat in database"""
        with self.lock:
            try:
                # Get source IP from packet
                self.cursor.execute('SELECT src_ip, dst_ip FROM packets WHERE id = ?', (packet_id,))
                packet = self.cursor.fetchone()
                
                src_ip = packet['src_ip'] if packet else ''
                dst_ip = packet['dst_ip'] if packet else ''
                
                self.cursor.execute('''
                    INSERT INTO threats (packet_id, timestamp, threat_type, severity,
                                       confidence, details, src_ip, dst_ip)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    packet_id,
                    threat_result.get('timestamp', datetime.now().isoformat()),
                    threat_result.get('threat_type', 'Unknown'),
                    threat_result.get('severity', 'low'),
                    threat_result.get('confidence', 0.0),
                    json.dumps(threat_result.get('details', [])),
                    src_ip,
                    dst_ip
                ))
                
                # Update packet as threat
                self.cursor.execute('UPDATE packets SET is_threat = 1 WHERE id = ?', (packet_id,))
                
                self.conn.commit()
                return self.cursor.lastrowid
            except Exception as e:
                print(f"Error storing threat: {e}")
                return -1
    
    def store_blocked_ip(self, ip_address: str, reason: str = "Threat detected", auto_blocked: bool = True) -> bool:
        """Store blocked IP address"""
        with self.lock:
            try:
                self.cursor.execute('''
                    INSERT OR IGNORE INTO blocked_ips (ip_address, blocked_at, reason, auto_blocked)
                    VALUES (?, ?, ?, ?)
                ''', (
                    ip_address,
                    datetime.now().isoformat(),
                    reason,
                    auto_blocked
                ))
                
                self.conn.commit()
                return True
            except Exception as e:
                print(f"Error storing blocked IP: {e}")
                return False
    
    def get_packets(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """Retrieve packets from database"""
        with self.lock:
            try:
                self.cursor.execute('''
                    SELECT * FROM packets
                    ORDER BY timestamp DESC
                    LIMIT ? OFFSET ?
                ''', (limit, offset))
                
                rows = self.cursor.fetchall()
                return [dict(row) for row in rows]
            except Exception as e:
                print(f"Error retrieving packets: {e}")
                return []
    
    def get_threats(self, limit: int = 50, severity: Optional[str] = None) -> List[Dict]:
        """Retrieve threats from database"""
        with self.lock:
            try:
                if severity:
                    self.cursor.execute('''
                        SELECT * FROM threats
                        WHERE severity = ?
                        ORDER BY timestamp DESC
                        LIMIT ?
                    ''', (severity, limit))
                else:
                    self.cursor.execute('''
                        SELECT * FROM threats
                        ORDER BY timestamp DESC
                        LIMIT ?
                    ''', (limit,))
                
                rows = self.cursor.fetchall()
                threats = []
                
                for row in rows:
                    threat = dict(row)
                    # Parse JSON details
                    try:
                        threat['details'] = json.loads(threat['details'])
                    except:
                        threat['details'] = []
                    threats.append(threat)
                
                return threats
            except Exception as e:
                print(f"Error retrieving threats: {e}")
                return []
    
    def get_blocked_ips(self) -> List[Dict]:
        """Retrieve blocked IP addresses"""
        with self.lock:
            try:
                self.cursor.execute('''
                    SELECT * FROM blocked_ips
                    ORDER BY blocked_at DESC
                ''')
                
                rows = self.cursor.fetchall()
                return [dict(row) for row in rows]
            except Exception as e:
                print(f"Error retrieving blocked IPs: {e}")
                return []
    
    def is_ip_blocked(self, ip_address: str) -> bool:
        """Check if IP is blocked"""
        with self.lock:
            try:
                self.cursor.execute('''
                    SELECT COUNT(*) as count FROM blocked_ips
                    WHERE ip_address = ?
                ''', (ip_address,))
                
                result = self.cursor.fetchone()
                return result['count'] > 0
            except Exception as e:
                print(f"Error checking blocked IP: {e}")
                return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get system statistics"""
        with self.lock:
            try:
                # Total packets
                self.cursor.execute('SELECT COUNT(*) as count FROM packets')
                total_packets = self.cursor.fetchone()['count']
                
                # Total threats
                self.cursor.execute('SELECT COUNT(*) as count FROM threats')
                total_threats = self.cursor.fetchone()['count']
                
                # Blocked IPs
                self.cursor.execute('SELECT COUNT(*) as count FROM blocked_ips')
                blocked_ips = self.cursor.fetchone()['count']
                
                # Safe packets
                safe_packets = total_packets - total_threats
                
                # Threats by severity
                self.cursor.execute('''
                    SELECT severity, COUNT(*) as count
                    FROM threats
                    GROUP BY severity
                ''')
                threats_by_severity = {row['severity']: row['count'] for row in self.cursor.fetchall()}
                
                # Recent activity (last 24 hours)
                yesterday = (datetime.now() - timedelta(days=1)).isoformat()
                self.cursor.execute('''
                    SELECT COUNT(*) as count FROM packets
                    WHERE timestamp > ?
                ''', (yesterday,))
                recent_packets = self.cursor.fetchone()['count']
                
                self.cursor.execute('''
                    SELECT COUNT(*) as count FROM threats
                    WHERE timestamp > ?
                ''', (yesterday,))
                recent_threats = self.cursor.fetchone()['count']
                
                return {
                    'total_packets': total_packets,
                    'total_threats': total_threats,
                    'blocked_ips': blocked_ips,
                    'safe_packets': safe_packets,
                    'threats_by_severity': threats_by_severity,
                    'recent_packets_24h': recent_packets,
                    'recent_threats_24h': recent_threats,
                    'threat_percentage': (total_threats / total_packets * 100) if total_packets > 0 else 0
                }
            except Exception as e:
                print(f"Error getting statistics: {e}")
                return {
                    'total_packets': 0,
                    'total_threats': 0,
                    'blocked_ips': 0,
                    'safe_packets': 0
                }
    
    def get_threat_timeline(self, hours: int = 24) -> List[Dict]:
        """Get threat timeline for specified hours"""
        with self.lock:
            try:
                cutoff_time = (datetime.now() - timedelta(hours=hours)).isoformat()
                
                self.cursor.execute('''
                    SELECT 
                        strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                        COUNT(*) as count,
                        severity
                    FROM threats
                    WHERE timestamp > ?
                    GROUP BY hour, severity
                    ORDER BY hour ASC
                ''', (cutoff_time,))
                
                rows = self.cursor.fetchall()
                return [dict(row) for row in rows]
            except Exception as e:
                print(f"Error getting threat timeline: {e}")
                return []
    
    def get_top_threat_sources(self, limit: int = 10) -> List[Dict]:
        """Get top source IPs generating threats"""
        with self.lock:
            try:
                self.cursor.execute('''
                    SELECT 
                        src_ip,
                        COUNT(*) as threat_count,
                        MAX(severity) as max_severity
                    FROM threats
                    WHERE src_ip IS NOT NULL AND src_ip != ''
                    GROUP BY src_ip
                    ORDER BY threat_count DESC
                    LIMIT ?
                ''', (limit,))
                
                rows = self.cursor.fetchall()
                return [dict(row) for row in rows]
            except Exception as e:
                print(f"Error getting top threat sources: {e}")
                return []
    
    def cleanup_old_data(self, days: int = 30):
        """Clean up old data to maintain database size"""
        with self.lock:
            try:
                cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
                
                # Delete old packets (keep threats)
                self.cursor.execute('''
                    DELETE FROM packets
                    WHERE timestamp < ? AND is_threat = 0
                ''', (cutoff_date,))
                
                deleted_packets = self.cursor.rowcount
                
                self.conn.commit()
                print(f"Cleaned up {deleted_packets} old packets")
                
                # Vacuum database to reclaim space
                self.cursor.execute('VACUUM')
                
                return deleted_packets
            except Exception as e:
                print(f"Error during cleanup: {e}")
                return 0
    
    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()
            print("Database connection closed")
