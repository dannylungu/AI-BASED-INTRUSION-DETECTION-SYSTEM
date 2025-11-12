"""
Packet Capture Module - Real-time network traffic monitoring
Supports both real Scapy capture and simulation mode
"""

import threading
import time
import random
from datetime import datetime
from typing import Callable, Dict, Any
import socket

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: Scapy not available. Using simulation mode.")


class PacketCapturer:
    """Real packet capture using Scapy"""
    
    def __init__(self, interface: str, callback: Callable):
        if not SCAPY_AVAILABLE:
            raise ImportError("Scapy is required for real packet capture")
        
        self.interface = interface
        self.callback = callback
        self.running = False
        self.thread = None
    
    def start(self):
        """Start capturing packets"""
        self.running = True
        self.thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.thread.start()
        print(f"Started packet capture on {self.interface}")
    
    def stop(self):
        """Stop capturing packets"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        print("Stopped packet capture")
    
    def _capture_loop(self):
        """Main capture loop"""
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            print(f"Capture error: {e}")
    
    def _process_packet(self, packet):
        """Process captured packet"""
        try:
            if IP in packet:
                packet_data = self._extract_packet_info(packet)
                self.callback(packet_data)
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _extract_packet_info(self, packet) -> Dict[str, Any]:
        """Extract relevant information from packet"""
        info = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': packet[IP].src,
            'dst_ip': packet[IP].dst,
            'protocol': packet[IP].proto,
            'length': len(packet),
            'ttl': packet[IP].ttl
        }
        
        # Extract port information
        if TCP in packet:
            info['src_port'] = packet[TCP].sport
            info['dst_port'] = packet[TCP].dport
            info['protocol_name'] = 'TCP'
            info['flags'] = packet[TCP].flags
        elif UDP in packet:
            info['src_port'] = packet[UDP].sport
            info['dst_port'] = packet[UDP].dport
            info['protocol_name'] = 'UDP'
        elif ICMP in packet:
            info['src_port'] = 0
            info['dst_port'] = 0
            info['protocol_name'] = 'ICMP'
        else:
            info['src_port'] = 0
            info['dst_port'] = 0
            info['protocol_name'] = 'OTHER'
        
        return info


class PacketCapturerSimulator:
    """Simulated packet capture for testing and demonstration"""
    
    def __init__(self, interface: str, callback: Callable):
        self.interface = interface
        self.callback = callback
        self.running = False
        self.thread = None
        
        # Simulation parameters
        self.packet_rate = 0.5  # Packets per second
        
        # Common ports and protocols
        self.common_ports = {
            'safe': [80, 443, 53, 22, 21, 25, 110, 143, 3306, 5432],
            'suspicious': [1433, 3389, 23, 445, 139, 135, 1434, 4444, 5900, 6667]
        }
        
        # IP pools
        self.safe_ips = [
            '192.168.1.100', '192.168.1.101', '192.168.1.102',
            '10.0.0.50', '10.0.0.51', '172.16.0.10'
        ]
        
        self.suspicious_ips = [
            '185.220.101.1', '45.142.212.100', '91.219.237.244',
            '104.244.72.115', '23.129.64.215'
        ]
        
        self.protocols = ['TCP', 'UDP', 'ICMP']
    
    def start(self):
        """Start simulated packet capture"""
        self.running = True
        self.thread = threading.Thread(target=self._simulate_traffic, daemon=True)
        self.thread.start()
        print(f"Started packet simulation on {self.interface}")
    
    def stop(self):
        """Stop simulated packet capture"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        print("Stopped packet simulation")
    
    def _simulate_traffic(self):
        """Generate simulated network traffic"""
        while self.running:
            try:
                # Generate normal traffic most of the time
                if random.random() > 0.15:  # 85% normal traffic
                    packet = self._generate_normal_packet()
                else:  # 15% suspicious/attack traffic
                    packet = self._generate_suspicious_packet()
                
                self.callback(packet)
                time.sleep(self.packet_rate)
                
            except Exception as e:
                print(f"Simulation error: {e}")
    
    def _generate_normal_packet(self) -> Dict[str, Any]:
        """Generate a normal, safe packet"""
        protocol = random.choice(['TCP', 'UDP', 'ICMP'])
        
        packet = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.safe_ips),
            'dst_ip': random.choice(self.safe_ips + ['8.8.8.8', '1.1.1.1', '208.67.222.222']),
            'protocol_name': protocol,
            'length': random.randint(64, 1500),
            'ttl': random.randint(50, 128)
        }
        
        if protocol in ['TCP', 'UDP']:
            packet['src_port'] = random.randint(1024, 65535)
            packet['dst_port'] = random.choice(self.common_ports['safe'])
        else:
            packet['src_port'] = 0
            packet['dst_port'] = 0
        
        return packet
    
    def _generate_suspicious_packet(self) -> Dict[str, Any]:
        """Generate a suspicious/malicious packet"""
        attack_types = ['port_scan', 'ddos', 'suspicious_port', 'sql_injection', 'xss']
        attack_type = random.choice(attack_types)
        
        if attack_type == 'port_scan':
            return self._generate_port_scan()
        elif attack_type == 'ddos':
            return self._generate_ddos()
        elif attack_type == 'suspicious_port':
            return self._generate_suspicious_port()
        elif attack_type == 'sql_injection':
            return self._generate_sql_injection()
        else:
            return self._generate_xss()
    
    def _generate_port_scan(self) -> Dict[str, Any]:
        """Simulate port scanning activity"""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.suspicious_ips),
            'dst_ip': random.choice(self.safe_ips),
            'protocol_name': 'TCP',
            'src_port': random.randint(1024, 65535),
            'dst_port': random.randint(1, 1024),  # Scanning low ports
            'length': 60,
            'ttl': random.randint(40, 64),
            'flags': 'S'  # SYN flag (scan)
        }
    
    def _generate_ddos(self) -> Dict[str, Any]:
        """Simulate DDoS attack traffic"""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.suspicious_ips),
            'dst_ip': random.choice(self.safe_ips),
            'protocol_name': random.choice(['TCP', 'UDP']),
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443]),
            'length': random.randint(1400, 1500),  # Large packets
            'ttl': random.randint(30, 50)
        }
    
    def _generate_suspicious_port(self) -> Dict[str, Any]:
        """Simulate traffic to suspicious ports"""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.safe_ips),
            'dst_ip': random.choice(self.suspicious_ips),
            'protocol_name': 'TCP',
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice(self.common_ports['suspicious']),
            'length': random.randint(100, 800),
            'ttl': random.randint(50, 128)
        }
    
    def _generate_sql_injection(self) -> Dict[str, Any]:
        """Simulate SQL injection attempt"""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.suspicious_ips),
            'dst_ip': random.choice(self.safe_ips),
            'protocol_name': 'TCP',
            'src_port': random.randint(1024, 65535),
            'dst_port': 80,  # HTTP
            'length': random.randint(200, 500),
            'ttl': random.randint(50, 128),
            'payload': "' OR '1'='1"  # SQL injection pattern
        }
    
    def _generate_xss(self) -> Dict[str, Any]:
        """Simulate XSS attack attempt"""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.suspicious_ips),
            'dst_ip': random.choice(self.safe_ips),
            'protocol_name': 'TCP',
            'src_port': random.randint(1024, 65535),
            'dst_port': 443,  # HTTPS
            'length': random.randint(150, 400),
            'ttl': random.randint(50, 128),
            'payload': "<script>alert('XSS')</script>"  # XSS pattern
        }


# Auto-select appropriate capturer
def create_packet_capturer(interface: str, callback: Callable):
    """Factory function to create appropriate packet capturer"""
    if SCAPY_AVAILABLE:
        try:
            return PacketCapturer(interface, callback)
        except Exception as e:
            print(f"Failed to initialize real capture: {e}")
            print("Falling back to simulation mode")
    
    return PacketCapturerSimulator(interface, callback)
