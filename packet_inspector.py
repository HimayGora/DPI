#!/usr/bin/env python3

import socket
import struct
import sys
import argparse
import json
import re
from datetime import datetime
import threading
import time
import asyncio
import select

class PacketInspector:
    def __init__(self, interface=None, log_file=None, proxy_mode=False, proxy_port=8080):
        self.interface = interface
        self.log_file = log_file
        self.proxy_mode = proxy_mode
        self.proxy_port = proxy_port
        self.running = False
        self.packet_count = 0
        self.alerts = []
        self.lock = threading.Lock()
        self.bytes_transferred = 0
        self.connections_handled = 0
        self.start_time = None
        
        self.threat_patterns = {
            'sql_injection': [
                rb'union\s+select',
                rb'drop\s+table',
                rb'insert\s+into',
                rb'delete\s+from',
                rb'\'.*or.*1=1'
            ],
            'xss': [
                rb'<script',
                rb'javascript:',
                rb'onload=',
                rb'onerror=',
                rb'eval\('
            ],
            'suspicious_ports': [4444, 1234, 31337, 12345, 6666],
            'malware_domains': [
                b'malware.com',
                b'badactor.net',
                b'suspicious.org'
            ]
        }
    
    def parse_ethernet_header(self, data):
        eth_header = struct.unpack('!6s6sH', data[:14])
        eth_protocol = socket.ntohs(eth_header[2])
        return eth_protocol, data[14:]
    
    def parse_ip_header(self, data):
        ip_header = struct.unpack('!BBHHHBBH4s4s', data[:20])
        version_ihl = ip_header[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        header_length = ihl * 4
        
        ttl = ip_header[5]
        protocol = ip_header[6]
        src_addr = socket.inet_ntoa(ip_header[8])
        dest_addr = socket.inet_ntoa(ip_header[9])
        
        return {
            'version': version,
            'header_length': header_length,
            'ttl': ttl,
            'protocol': protocol,
            'src_ip': src_addr,
            'dest_ip': dest_addr
        }, data[header_length:]
    
    def parse_tcp_header(self, data):
        tcp_header = struct.unpack('!HHLLBBHHH', data[:20])
        src_port = tcp_header[0]
        dest_port = tcp_header[1]
        seq_num = tcp_header[2]
        ack_num = tcp_header[3]
        
        doff_reserved = tcp_header[4]
        data_offset = (doff_reserved >> 4) * 4
        
        flags = tcp_header[5]
        fin = flags & 0x01
        syn = (flags & 0x02) >> 1
        rst = (flags & 0x04) >> 2
        psh = (flags & 0x08) >> 3
        ack = (flags & 0x10) >> 4
        urg = (flags & 0x20) >> 5
        
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'seq_num': seq_num,
            'ack_num': ack_num,
            'flags': {
                'fin': fin, 'syn': syn, 'rst': rst,
                'psh': psh, 'ack': ack, 'urg': urg
            }
        }, data[data_offset:]
    
    def parse_udp_header(self, data):
        udp_header = struct.unpack('!HHHH', data[:8])
        src_port = udp_header[0]
        dest_port = udp_header[1]
        length = udp_header[2]
        
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'length': length
        }, data[8:]
    
    def inspect_payload(self, payload, protocol_info):
        threats_found = []
        
        if not payload:
            return threats_found
        
        payload_lower = payload.lower()
        
        for threat_type, patterns in self.threat_patterns.items():
            if threat_type in ['sql_injection', 'xss']:
                for pattern in patterns:
                    if re.search(pattern, payload_lower, re.IGNORECASE):
                        threats_found.append({
                            'type': threat_type,
                            'pattern': pattern.decode('utf-8', errors='ignore'),
                            'severity': 'HIGH'
                        })
            elif threat_type == 'malware_domains':
                for domain in patterns:
                    if domain in payload_lower:
                        threats_found.append({
                            'type': 'malware_domain',
                            'domain': domain.decode('utf-8'),
                            'severity': 'CRITICAL'
                        })
        
        if 'src_port' in protocol_info or 'dest_port' in protocol_info:
            suspicious_ports = self.threat_patterns['suspicious_ports']
            src_port = protocol_info.get('src_port', 0)
            dest_port = protocol_info.get('dest_port', 0)
            
            if src_port in suspicious_ports or dest_port in suspicious_ports:
                threats_found.append({
                    'type': 'suspicious_port',
                    'port': src_port if src_port in suspicious_ports else dest_port,
                    'severity': 'MEDIUM'
                })
        
        return threats_found
    
    def log_packet(self, packet_info):
        timestamp = datetime.now().isoformat()
        log_entry = {
            'timestamp': timestamp,
            'packet_id': self.packet_count,
            **packet_info
        }
        
        if self.log_file:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
        
        return log_entry
    
    def generate_alert(self, packet_info, threats):
        alert = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': packet_info.get('src_ip'),
            'dest_ip': packet_info.get('dest_ip'),
            'src_port': packet_info.get('src_port'),
            'dest_port': packet_info.get('dest_port'),
            'protocol': packet_info.get('protocol'),
            'threats': threats
        }
        
        with self.lock:
            self.alerts.append(alert)
        
        severity_colors = {
            'LOW': '\033[92m',
            'MEDIUM': '\033[93m', 
            'HIGH': '\033[91m',
            'CRITICAL': '\033[95m'
        }
        
        for threat in threats:
            severity = threat.get('severity', 'MEDIUM')
            color = severity_colors.get(severity, '\033[0m')
            
            print(f"{color}[ALERT] {severity}: {threat['type']}")
            print(f"  Source: {packet_info.get('src_ip')}:{packet_info.get('src_port')}")
            print(f"  Destination: {packet_info.get('dest_ip')}:{packet_info.get('dest_port')}")
            print(f"  Details: {threat}")
            print("\033[0m")
    
    def process_packet(self, data):
        try:
            self.packet_count += 1
            packet_info = {'packet_id': self.packet_count}
            
            eth_protocol, ip_data = self.parse_ethernet_header(data)
            
            if eth_protocol == 8:  # IP Protocol
                ip_info, transport_data = self.parse_ip_header(ip_data)
                packet_info.update(ip_info)
                
                protocol_info = {}
                payload = b''
                
                if ip_info['protocol'] == 6:  # TCP
                    protocol_info, payload = self.parse_tcp_header(transport_data)
                    packet_info.update(protocol_info)
                    packet_info['protocol_name'] = 'TCP'
                    
                elif ip_info['protocol'] == 17:  # UDP
                    protocol_info, payload = self.parse_udp_header(transport_data)
                    packet_info.update(protocol_info)
                    packet_info['protocol_name'] = 'UDP'
                
                elif ip_info['protocol'] == 1:  # ICMP
                    packet_info['protocol_name'] = 'ICMP'
                    payload = transport_data
                
                if payload:
                    packet_info['payload_size'] = len(payload)
                    threats = self.inspect_payload(payload, protocol_info)
                    
                    if threats:
                        packet_info['threats'] = threats
                        self.generate_alert(packet_info, threats)
                
                self.log_packet(packet_info)
                
                if self.packet_count % 100 == 0:
                    print(f"Processed {self.packet_count} packets...")
        
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def handle_client_connection(self, client_socket, client_addr):
        """Handle individual client connection in proxy mode"""
        try:
            self.connections_handled += 1
            
            # Receive the initial request
            request = client_socket.recv(4096)
            if not request:
                return
            
            self.bytes_transferred += len(request)
            
            # Parse HTTP request to get destination
            request_lines = request.decode('utf-8', errors='ignore').split('\r\n')
            first_line = request_lines[0] if request_lines else ''
            
            if first_line.startswith('CONNECT'):
                # HTTPS proxy request
                host_port = first_line.split(' ')[1]
                host, port = host_port.split(':') if ':' in host_port else (host_port, 443)
            elif first_line.startswith(('GET', 'POST', 'PUT', 'DELETE')):
                # HTTP proxy request
                url_parts = first_line.split(' ')[1] if len(first_line.split(' ')) > 1 else ''
                if url_parts.startswith('http://'):
                    url_parts = url_parts[7:]
                host = url_parts.split('/')[0] if '/' in url_parts else url_parts
                port = 80
            else:
                client_socket.close()
                return
            
            # Log the connection attempt
            connection_info = {
                'timestamp': datetime.now().isoformat(),
                'client_ip': client_addr[0],
                'client_port': client_addr[1],
                'dest_host': host,
                'dest_port': int(port),
                'method': first_line.split(' ')[0] if ' ' in first_line else 'UNKNOWN',
                'request_size': len(request)
            }
            
            self.log_connection(connection_info)
            
            # For now, just read and forward (no dropping yet)
            try:
                # Connect to the destination server
                server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server_socket.settimeout(10)
                server_socket.connect((host, int(port)))
                
                if first_line.startswith('CONNECT'):
                    # Send connection established response
                    client_socket.send(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                else:
                    # Forward the HTTP request
                    server_socket.send(request)
                
                # Start bidirectional forwarding
                self.forward_data(client_socket, server_socket)
                
            except Exception as e:
                print(f"Error connecting to {host}:{port} - {e}")
                client_socket.send(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                
        except Exception as e:
            print(f"Error handling client {client_addr}: {e}")
        finally:
            client_socket.close()
    
    def forward_data(self, client_socket, server_socket):
        """Forward data between client and server"""
        try:
            while self.running:
                ready_sockets, _, _ = select.select([client_socket, server_socket], [], [], 1.0)
                
                if not ready_sockets:
                    continue
                
                for sock in ready_sockets:
                    try:
                        data = sock.recv(4096)
                        if not data:
                            return
                        
                        self.bytes_transferred += len(data)
                        
                        if sock == client_socket:
                            # Data from client to server
                            server_socket.send(data)
                        else:
                            # Data from server to client
                            client_socket.send(data)
                            
                    except socket.error:
                        return
                        
        except Exception as e:
            print(f"Error in data forwarding: {e}")
        finally:
            try:
                server_socket.close()
            except:
                pass
    
    def log_connection(self, connection_info):
        """Log connection information"""
        if self.log_file:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(connection_info) + '\n')
    
    def start_proxy(self):
        """Start proxy server mode"""
        try:
            proxy_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            proxy_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            proxy_socket.bind(('127.0.0.1', self.proxy_port))
            proxy_socket.listen(50)
            
            print(f"Starting Proxy Mode on port {self.proxy_port}")
            print(f"Log file: {self.log_file if self.log_file else 'None'}")
            print("Configure your browser to use 127.0.0.1:{} as HTTP/HTTPS proxy".format(self.proxy_port))
            print("Press Ctrl+C to stop\n")
            
            self.running = True
            self.start_time = time.time()
            
            while self.running:
                try:
                    client_socket, client_addr = proxy_socket.accept()
                    client_thread = threading.Thread(
                        target=self.handle_client_connection,
                        args=(client_socket, client_addr)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                    
                except socket.error as e:
                    if self.running:
                        print(f"Socket error: {e}")
                        
        except Exception as e:
            print(f"Error starting proxy: {e}")
        finally:
            if 'proxy_socket' in locals():
                proxy_socket.close()

    def start_capture(self):
        """Start packet capture or proxy mode"""
        if self.proxy_mode:
            self.start_proxy()
        else:
            # Original raw socket capture code
            try:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                
                print(f"Starting Deep Packet Inspection...")
                print(f"Log file: {self.log_file if self.log_file else 'None'}")
                print("Press Ctrl+C to stop\n")
                
                self.running = True
                
                while self.running:
                    packet, addr = sock.recvfrom(65565)
                    self.process_packet(packet)
                    
            except PermissionError:
                print("Error: Root privileges required for packet capture")
                print("Run with: sudo python3 packet_inspector.py")
                sys.exit(1)
            except KeyboardInterrupt:
                print("\nStopping packet capture...")
                self.running = False
            except Exception as e:
                print(f"Error: {e}")
            finally:
                if 'sock' in locals():
                    sock.close()
    
    def show_statistics(self):
        if self.proxy_mode:
            print(f"\n=== Proxy Statistics ===")
            print(f"Total connections handled: {self.connections_handled}")
            print(f"Total bytes transferred: {self.bytes_transferred:,}")
            if self.start_time:
                runtime = time.time() - self.start_time
                print(f"Runtime: {runtime:.2f} seconds")
                if runtime > 0:
                    print(f"Average throughput: {(self.bytes_transferred / runtime / 1024 / 1024):.2f} MB/s")
                    print(f"Connections per second: {(self.connections_handled / runtime):.2f}")
        else:
            print(f"\n=== Packet Inspection Statistics ===")
            print(f"Total packets processed: {self.packet_count}")
            print(f"Total alerts generated: {len(self.alerts)}")
            
            if self.alerts:
                threat_types = {}
                for alert in self.alerts:
                    for threat in alert['threats']:
                        threat_type = threat['type']
                        threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
                
                print(f"\nThreat Summary:")
                for threat_type, count in threat_types.items():
                    print(f"  {threat_type}: {count}")

def main():
    parser = argparse.ArgumentParser(description="Deep Packet Inspector for Network Security Monitoring")
    parser.add_argument("-i", "--interface", help="Network interface to monitor")
    parser.add_argument("-l", "--log", help="Log file path for packet data")
    parser.add_argument("-f", "--filter", help="Packet filter expression")
    parser.add_argument("-p", "--proxy", action="store_true", help="Run in proxy mode")
    parser.add_argument("--port", type=int, default=8080, help="Proxy port (default: 8080)")
    
    args = parser.parse_args()
    
    inspector = PacketInspector(
        interface=args.interface, 
        log_file=args.log, 
        proxy_mode=args.proxy,
        proxy_port=args.port
    )
    
    try:
        inspector.start_capture()
    except KeyboardInterrupt:
        print("\nShutting down...")
        inspector.running = False
    finally:
        inspector.show_statistics()

if __name__ == "__main__":
    main()