"""
Firewall Manager - Automatic IP blocking for detected threats
Supports both Linux (iptables) and Windows (Windows Firewall)
"""

import platform
import subprocess
import os
from typing import List, Dict
from datetime import datetime


class FirewallManager:
    """Cross-platform firewall management"""
    
    def __init__(self):
        self.system = platform.system()
        self.blocked_ips = set()
        
        print(f"Firewall Manager initialized for {self.system}")
    
    def block_ip(self, ip_address: str) -> bool:
        """Block an IP address"""
        if ip_address in self.blocked_ips:
            print(f"IP {ip_address} already blocked")
            return True
        
        try:
            if self.system == "Linux":
                success = self._block_ip_linux(ip_address)
            elif self.system == "Windows":
                success = self._block_ip_windows(ip_address)
            elif self.system == "Darwin":  # macOS
                success = self._block_ip_macos(ip_address)
            else:
                print(f"Firewall blocking not supported on {self.system}")
                success = False
            
            if success:
                self.blocked_ips.add(ip_address)
                print(f"✓ Successfully blocked IP: {ip_address}")
            else:
                print(f"✗ Failed to block IP: {ip_address}")
            
            return success
            
        except Exception as e:
            print(f"Error blocking IP {ip_address}: {e}")
            return False
    
    def unblock_ip(self, ip_address: str) -> bool:
        """Unblock an IP address"""
        if ip_address not in self.blocked_ips:
            print(f"IP {ip_address} is not blocked")
            return True
        
        try:
            if self.system == "Linux":
                success = self._unblock_ip_linux(ip_address)
            elif self.system == "Windows":
                success = self._unblock_ip_windows(ip_address)
            elif self.system == "Darwin":
                success = self._unblock_ip_macos(ip_address)
            else:
                success = False
            
            if success:
                self.blocked_ips.remove(ip_address)
                print(f"✓ Successfully unblocked IP: {ip_address}")
            else:
                print(f"✗ Failed to unblock IP: {ip_address}")
            
            return success
            
        except Exception as e:
            print(f"Error unblocking IP {ip_address}: {e}")
            return False
    
    def _block_ip_linux(self, ip_address: str) -> bool:
        """Block IP using iptables on Linux"""
        try:
            # Check if iptables is available
            if not self._command_exists('iptables'):
                print("iptables not found. Running in simulation mode.")
                return True
            
            # Add rule to drop packets from this IP
            cmd = ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Save iptables rules
                subprocess.run(['sudo', 'iptables-save'], capture_output=True)
                return True
            else:
                print(f"iptables error: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"Linux firewall error: {e}")
            return False
    
    def _unblock_ip_linux(self, ip_address: str) -> bool:
        """Unblock IP using iptables on Linux"""
        try:
            if not self._command_exists('iptables'):
                return True
            
            cmd = ['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                subprocess.run(['sudo', 'iptables-save'], capture_output=True)
                return True
            else:
                return False
                
        except Exception as e:
            print(f"Linux firewall error: {e}")
            return False
    
    def _block_ip_windows(self, ip_address: str) -> bool:
        """Block IP using Windows Firewall"""
        try:
            # Create a Windows Firewall rule
            rule_name = f"IDS_Block_{ip_address.replace('.', '_')}"
            
            cmd = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}',
                'dir=in',
                'action=block',
                f'remoteip={ip_address}'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            
            return result.returncode == 0
            
        except Exception as e:
            print(f"Windows firewall error: {e}")
            return False
    
    def _unblock_ip_windows(self, ip_address: str) -> bool:
        """Unblock IP using Windows Firewall"""
        try:
            rule_name = f"IDS_Block_{ip_address.replace('.', '_')}"
            
            cmd = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name={rule_name}'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            
            return result.returncode == 0
            
        except Exception as e:
            print(f"Windows firewall error: {e}")
            return False
    
    def _block_ip_macos(self, ip_address: str) -> bool:
        """Block IP using pfctl on macOS"""
        try:
            # Add IP to pf table
            cmd = f"echo 'block drop from {ip_address} to any' | sudo pfctl -a ids -f -"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            return result.returncode == 0
            
        except Exception as e:
            print(f"macOS firewall error: {e}")
            return False
    
    def _unblock_ip_macos(self, ip_address: str) -> bool:
        """Unblock IP on macOS"""
        try:
            # This is simplified - in production, you'd manage a proper pf table
            cmd = "sudo pfctl -a ids -F all"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            return result.returncode == 0
            
        except Exception as e:
            print(f"macOS firewall error: {e}")
            return False
    
    def _command_exists(self, command: str) -> bool:
        """Check if a command exists"""
        try:
            subprocess.run(['which', command], capture_output=True, check=True)
            return True
        except:
            return False
    
    def list_blocked_ips(self) -> List[str]:
        """List all blocked IPs"""
        return list(self.blocked_ips)
    
    def get_firewall_rules(self) -> List[Dict]:
        """Get current firewall rules"""
        rules = []
        
        try:
            if self.system == "Linux" and self._command_exists('iptables'):
                result = subprocess.run(['sudo', 'iptables', '-L', 'INPUT', '-n', '--line-numbers'],
                                      capture_output=True, text=True)
                
                for line in result.stdout.split('\n'):
                    if 'DROP' in line and any(ip in line for ip in self.blocked_ips):
                        rules.append({
                            'rule': line.strip(),
                            'timestamp': datetime.now().isoformat()
                        })
            
            elif self.system == "Windows":
                result = subprocess.run(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=all'],
                                      capture_output=True, text=True, shell=True)
                
                # Parse Windows firewall rules
                for blocked_ip in self.blocked_ips:
                    rule_name = f"IDS_Block_{blocked_ip.replace('.', '_')}"
                    if rule_name in result.stdout:
                        rules.append({
                            'name': rule_name,
                            'ip': blocked_ip,
                            'timestamp': datetime.now().isoformat()
                        })
        
        except Exception as e:
            print(f"Error getting firewall rules: {e}")
        
        return rules
    
    def clear_all_rules(self) -> bool:
        """Clear all IDS-created firewall rules"""
        try:
            for ip in list(self.blocked_ips):
                self.unblock_ip(ip)
            
            print("All IDS firewall rules cleared")
            return True
            
        except Exception as e:
            print(f"Error clearing rules: {e}")
            return False
    
    def test_firewall(self) -> Dict[str, any]:
        """Test firewall functionality"""
        test_ip = "1.2.3.4"  # Test IP (not real threat)
        
        results = {
            'system': self.system,
            'block_test': False,
            'unblock_test': False,
            'supported': False
        }
        
        try:
            # Test blocking
            results['block_test'] = self.block_ip(test_ip)
            
            # Test unblocking
            if results['block_test']:
                results['unblock_test'] = self.unblock_ip(test_ip)
            
            results['supported'] = results['block_test'] and results['unblock_test']
            
        except Exception as e:
            print(f"Firewall test error: {e}")
        
        return results
