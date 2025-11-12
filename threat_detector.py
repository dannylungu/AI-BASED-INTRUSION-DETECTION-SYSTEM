"""
Threat Detection Module - ML-based network threat analysis
Uses Random Forest and Neural Network for classification
"""

import numpy as np
import pickle
import os
from datetime import datetime
from typing import Dict, Any, List
import json

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("Warning: scikit-learn not available. Using rule-based detection.")


class ThreatDetector:
    """ML-based threat detection system"""
    
    def __init__(self, database):
        self.db = database
        self.model = None
        self.scaler = None
        self.model_loaded = False
        
        # Rule-based detection rules
        self.suspicious_ports = [23, 135, 139, 445, 1433, 1434, 3389, 4444, 5900, 6667]
        self.common_attack_patterns = {
            'sql_injection': ["'", "OR", "SELECT", "UNION", "DROP", "INSERT"],
            'xss': ["<script>", "javascript:", "onerror", "onload", "alert("],
            'directory_traversal': ["../", "..\\", "%2e%2e"],
            'command_injection': [";", "&&", "|", "`", "$"]
        }
        
        # Track connection patterns for anomaly detection
        self.connection_tracker = {}
        self.port_scan_threshold = 5  # ports per second
        self.ddos_threshold = 50  # packets per second
    
    def load_model(self):
        """Load or train ML model"""
        model_path = 'models/threat_model.pkl'
        scaler_path = 'models/scaler.pkl'
        
        if os.path.exists(model_path) and os.path.exists(scaler_path):
            try:
                with open(model_path, 'rb') as f:
                    self.model = pickle.load(f)
                with open(scaler_path, 'rb') as f:
                    self.scaler = pickle.load(f)
                self.model_loaded = True
                print("ML model loaded successfully")
                return
            except Exception as e:
                print(f"Error loading model: {e}")
        
        # Train new model if sklearn available
        if SKLEARN_AVAILABLE:
            self._train_model()
        else:
            print("Using rule-based detection only")
    
    def _train_model(self):
        """Train a new threat detection model"""
        print("Training new ML model...")
        
        # Generate synthetic training data
        X_train, y_train = self._generate_training_data()
        
        # Initialize and train model
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42
        )
        
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_train)
        
        self.model.fit(X_scaled, y_train)
        self.model_loaded = True
        
        # Save model
        os.makedirs('models', exist_ok=True)
        with open('models/threat_model.pkl', 'wb') as f:
            pickle.dump(self.model, f)
        with open('models/scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        
        print("ML model trained and saved")
    
    def _generate_training_data(self, n_samples=10000):
        """Generate synthetic training data"""
        X = []
        y = []
        
        for _ in range(n_samples):
            # 70% normal traffic, 30% threats
            is_threat = np.random.random() > 0.7
            
            if is_threat:
                features = self._generate_threat_features()
                label = 1
            else:
                features = self._generate_normal_features()
                label = 0
            
            X.append(features)
            y.append(label)
        
        return np.array(X), np.array(y)
    
    def _generate_normal_features(self):
        """Generate features for normal traffic"""
        return [
            np.random.randint(1024, 65535),  # src_port
            np.random.choice([80, 443, 53, 22, 25]),  # dst_port (common)
            np.random.randint(64, 1500),  # packet_length
            np.random.randint(50, 128),  # ttl
            np.random.randint(0, 2),  # protocol (0=TCP, 1=UDP)
            0,  # suspicious_port_flag
            0,  # port_scan_flag
            np.random.randint(1, 10)  # connection_rate
        ]
    
    def _generate_threat_features(self):
        """Generate features for threat traffic"""
        return [
            np.random.randint(1024, 65535),  # src_port
            np.random.choice(self.suspicious_ports + [80, 443]),  # dst_port
            np.random.randint(1400, 1500),  # packet_length (large)
            np.random.randint(30, 64),  # ttl (low)
            np.random.randint(0, 2),  # protocol
            1,  # suspicious_port_flag
            np.random.randint(0, 2),  # port_scan_flag
            np.random.randint(20, 100)  # connection_rate (high)
        ]
    
    def analyze_packet(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze packet and detect threats"""
        # Rule-based detection (always runs)
        rule_result = self._rule_based_detection(packet_data)
        
        # ML-based detection (if available)
        if self.model_loaded and SKLEARN_AVAILABLE:
            ml_result = self._ml_detection(packet_data)
            
            # Combine results (use highest confidence)
            if ml_result['is_threat'] or rule_result['is_threat']:
                return self._merge_results(rule_result, ml_result)
        
        return rule_result
    
    def _rule_based_detection(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        """Rule-based threat detection"""
        threats = []
        is_threat = False
        severity = 'low'
        confidence = 0.5
        
        # Check for port scanning
        if self._detect_port_scan(packet):
            threats.append({
                'type': 'Port Scan',
                'description': 'Multiple connection attempts to different ports detected',
                'confidence': 0.85
            })
            is_threat = True
            severity = 'high'
            confidence = 0.85
        
        # Check for suspicious ports
        if packet.get('dst_port', 0) in self.suspicious_ports:
            threats.append({
                'type': 'Suspicious Port',
                'description': f"Connection to suspicious port {packet['dst_port']}",
                'confidence': 0.75
            })
            is_threat = True
            severity = 'medium'
            confidence = max(confidence, 0.75)
        
        # Check for DDoS patterns
        if self._detect_ddos(packet):
            threats.append({
                'type': 'DDoS Attack',
                'description': 'High volume of traffic from single source',
                'confidence': 0.9
            })
            is_threat = True
            severity = 'critical'
            confidence = 0.9
        
        # Check for payload-based attacks
        payload_threats = self._detect_payload_attacks(packet)
        if payload_threats:
            threats.extend(payload_threats)
            is_threat = True
            severity = 'critical'
            confidence = 0.95
        
        # Check for abnormal packet characteristics
        if packet.get('length', 0) > 1400 and packet.get('ttl', 128) < 50:
            threats.append({
                'type': 'Anomalous Packet',
                'description': 'Packet has unusual characteristics',
                'confidence': 0.6
            })
            is_threat = True
            severity = max(severity, 'medium')
            confidence = max(confidence, 0.6)
        
        return {
            'is_threat': is_threat,
            'threat_type': threats[0]['type'] if threats else 'Safe',
            'severity': severity,
            'confidence': confidence,
            'details': threats if threats else [{'type': 'Safe', 'description': 'Normal traffic', 'confidence': 0.95}],
            'timestamp': datetime.now().isoformat()
        }
    
    def _ml_detection(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        """ML-based threat detection"""
        try:
            features = self._extract_features(packet)
            features_scaled = self.scaler.transform([features])
            
            prediction = self.model.predict(features_scaled)[0]
            probability = self.model.predict_proba(features_scaled)[0]
            
            is_threat = prediction == 1
            confidence = probability[1] if is_threat else probability[0]
            
            # Determine severity based on confidence
            if confidence > 0.9:
                severity = 'critical'
            elif confidence > 0.7:
                severity = 'high'
            elif confidence > 0.5:
                severity = 'medium'
            else:
                severity = 'low'
            
            return {
                'is_threat': is_threat,
                'threat_type': 'ML Detected Threat' if is_threat else 'Safe',
                'severity': severity,
                'confidence': float(confidence),
                'details': [{
                    'type': 'ML Classification',
                    'description': f"ML model confidence: {confidence:.2%}",
                    'confidence': float(confidence)
                }],
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            print(f"ML detection error: {e}")
            return {'is_threat': False, 'confidence': 0}
    
    def _extract_features(self, packet: Dict[str, Any]) -> List[float]:
        """Extract features for ML model"""
        return [
            packet.get('src_port', 0),
            packet.get('dst_port', 0),
            packet.get('length', 0),
            packet.get('ttl', 64),
            1 if packet.get('protocol_name') == 'TCP' else 0,
            1 if packet.get('dst_port', 0) in self.suspicious_ports else 0,
            0,  # port_scan_flag (would need temporal analysis)
            1  # connection_rate (simplified)
        ]
    
    def _detect_port_scan(self, packet: Dict[str, Any]) -> bool:
        """Detect port scanning activity"""
        src_ip = packet.get('src_ip')
        dst_port = packet.get('dst_port', 0)
        
        if not src_ip:
            return False
        
        # Track ports accessed by this IP
        if src_ip not in self.connection_tracker:
            self.connection_tracker[src_ip] = {
                'ports': set(),
                'first_seen': datetime.now(),
                'packet_count': 0
            }
        
        tracker = self.connection_tracker[src_ip]
        tracker['ports'].add(dst_port)
        tracker['packet_count'] += 1
        
        # Check if scanning multiple ports
        time_diff = (datetime.now() - tracker['first_seen']).total_seconds()
        if time_diff > 0:
            ports_per_second = len(tracker['ports']) / time_diff
            return ports_per_second > self.port_scan_threshold
        
        return False
    
    def _detect_ddos(self, packet: Dict[str, Any]) -> bool:
        """Detect DDoS attack patterns"""
        src_ip = packet.get('src_ip')
        
        if not src_ip or src_ip not in self.connection_tracker:
            return False
        
        tracker = self.connection_tracker[src_ip]
        time_diff = (datetime.now() - tracker['first_seen']).total_seconds()
        
        if time_diff > 0:
            packets_per_second = tracker['packet_count'] / time_diff
            return packets_per_second > self.ddos_threshold
        
        return False
    
    def _detect_payload_attacks(self, packet: Dict[str, Any]) -> List[Dict]:
        """Detect attacks based on payload content"""
        threats = []
        payload = packet.get('payload', '')
        
        if not payload:
            return threats
        
        # Check for SQL injection
        if any(pattern in str(payload).upper() for pattern in self.common_attack_patterns['sql_injection']):
            threats.append({
                'type': 'SQL Injection',
                'description': 'SQL injection pattern detected in payload',
                'confidence': 0.9
            })
        
        # Check for XSS
        if any(pattern in str(payload).lower() for pattern in self.common_attack_patterns['xss']):
            threats.append({
                'type': 'Cross-Site Scripting (XSS)',
                'description': 'XSS attack pattern detected',
                'confidence': 0.9
            })
        
        return threats
    
    def _merge_results(self, rule_result: Dict, ml_result: Dict) -> Dict:
        """Merge rule-based and ML results"""
        # Use higher confidence result
        if ml_result.get('confidence', 0) > rule_result.get('confidence', 0):
            primary = ml_result
            secondary = rule_result
        else:
            primary = rule_result
            secondary = ml_result
        
        # Combine details
        all_details = primary.get('details', []) + secondary.get('details', [])
        
        return {
            'is_threat': primary['is_threat'] or secondary['is_threat'],
            'threat_type': primary['threat_type'],
            'severity': max(primary.get('severity', 'low'), secondary.get('severity', 'low')),
            'confidence': max(primary.get('confidence', 0), secondary.get('confidence', 0)),
            'details': all_details,
            'timestamp': datetime.now().isoformat()
        }
    
    def get_model_metrics(self) -> Dict[str, Any]:
        """Get ML model performance metrics"""
        if not self.model_loaded:
            return {
                'model_loaded': False,
                'accuracy': 0,
                'message': 'Model not loaded'
            }
        
        # Generate test data and evaluate
        X_test, y_test = self._generate_training_data(1000)
        X_test_scaled = self.scaler.transform(X_test)
        
        accuracy = self.model.score(X_test_scaled, y_test)
        predictions = self.model.predict(X_test_scaled)
        
        # Calculate metrics
        true_positives = np.sum((predictions == 1) & (y_test == 1))
        false_positives = np.sum((predictions == 1) & (y_test == 0))
        true_negatives = np.sum((predictions == 0) & (y_test == 0))
        false_negatives = np.sum((predictions == 0) & (y_test == 1))
        
        precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0
        recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0
        f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        
        return {
            'model_loaded': True,
            'accuracy': float(accuracy),
            'precision': float(precision),
            'recall': float(recall),
            'f1_score': float(f1_score),
            'true_positives': int(true_positives),
            'false_positives': int(false_positives),
            'true_negatives': int(true_negatives),
            'false_negatives': int(false_negatives)
        }
