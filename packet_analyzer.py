#!/usr/bin/env python3

import json
import statistics
import argparse
import sys
from datetime import datetime
from collections import defaultdict

class PacketLogAnalyzer:
    def __init__(self, log_file):
        self.log_file = log_file
        self.packets = []
        self.packet_sizes = []
        self.corrupted_packets = []
        self.outliers = []
        
    def load_packets(self):
        """Load packets from JSON log file"""
        try:
            with open(self.log_file, 'r') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                        
                    try:
                        packet = json.loads(line)
                        packet['line_number'] = line_num
                        self.packets.append(packet)
                        
                        # Extract packet size (use payload_size if available, otherwise length)
                        size = packet.get('payload_size', packet.get('length', 0))
                        if size > 0:
                            self.packet_sizes.append(size)
                            
                    except json.JSONDecodeError as e:
                        self.corrupted_packets.append({
                            'line_number': line_num,
                            'error': f"JSON decode error: {e}",
                            'raw_data': line[:100] + "..." if len(line) > 100 else line
                        })
                        
        except FileNotFoundError:
            print(f"Error: Log file '{self.log_file}' not found")
            sys.exit(1)
        except Exception as e:
            print(f"Error reading log file: {e}")
            sys.exit(1)
    
    def validate_packets(self):
        """Identify corrupted or malformed packets"""
        required_fields = ['packet_id', 'src_ip', 'dest_ip', 'protocol']
        
        for packet in self.packets:
            issues = []
            
            # Check for missing required fields
            for field in required_fields:
                if field not in packet:
                    issues.append(f"Missing field: {field}")
            
            # Validate IP addresses
            if 'src_ip' in packet and not self._is_valid_ip(packet['src_ip']):
                issues.append(f"Invalid source IP: {packet['src_ip']}")
                
            if 'dest_ip' in packet and not self._is_valid_ip(packet['dest_ip']):
                issues.append(f"Invalid destination IP: {packet['dest_ip']}")
            
            # Validate ports
            for port_field in ['src_port', 'dest_port']:
                if port_field in packet:
                    port = packet[port_field]
                    if not isinstance(port, int) or port < 0 or port > 65535:
                        issues.append(f"Invalid {port_field}: {port}")
            
            # Validate packet size consistency
            if 'length' in packet and 'payload_size' in packet:
                expected_total = packet['payload_size'] + packet.get('header_length', 20)
                if abs(packet['length'] - expected_total) > 50:  # Allow reasonable tolerance
                    issues.append(f"Size mismatch: length={packet['length']}, expected~{expected_total}")
            
            # Check for suspicious values
            if 'ttl' in packet:
                ttl = packet['ttl']
                if ttl <= 0 or ttl > 255:
                    issues.append(f"Suspicious TTL: {ttl}")
            
            if issues:
                self.corrupted_packets.append({
                    'packet_id': packet.get('packet_id', 'unknown'),
                    'line_number': packet.get('line_number', 'unknown'),
                    'issues': issues,
                    'packet_data': packet
                })
    
    def _is_valid_ip(self, ip_str):
        """Basic IP validation"""
        try:
            parts = ip_str.split('.')
            if len(parts) != 4:
                return False
            for part in parts:
                if not 0 <= int(part) <= 255:
                    return False
            return True
        except (ValueError, AttributeError):
            return False
    
    def _get_outlier_context(self, packet, size, lower_bound, upper_bound):
        """Provide context for why a packet might be an outlier"""
        dest_ip = packet.get('dest_ip', '')
        src_ip = packet.get('src_ip', '')
        protocol = packet.get('protocol_name', packet.get('protocol', ''))
        dest_port = packet.get('dest_port', 0)
        
        # Check for multicast traffic
        if dest_ip.startswith('224.') or dest_ip.startswith('239.'):
            return "Multicast traffic - size variation normal"
        
        # Check for broadcast traffic
        if dest_ip.endswith('.255') or dest_ip == '255.255.255.255':
            return "Broadcast traffic - may contain varied payload sizes"
        
        # Check for common ad/tracking traffic patterns
        if protocol.upper() in ['HTTP', 'HTTPS'] and size > upper_bound:
            if dest_port in [80, 443, 8080, 8443]:
                # Check for common tracking/ad server IP ranges
                if (dest_ip.startswith('142.250.') or  # Google
                    dest_ip.startswith('172.217.') or  # Google
                    dest_ip.startswith('216.58.') or   # Google
                    dest_ip.startswith('31.13.') or    # Facebook
                    dest_ip.startswith('157.240.') or  # Facebook
                    dest_ip.startswith('69.171.')):    # Facebook
                    return "Large web request - likely ad/tracking content blocked by uBlock"
                else:
                    return "Large HTTP/S request - possibly blocked ad/tracking or media content"
        
        # Check protocol-specific contexts
        if protocol.upper() in ['DNS', 'DHCP']:
            return f"{protocol} traffic - query/response size varies"
        elif protocol.upper() in ['HTTP', 'HTTPS']:
            return f"{protocol} traffic - content size varies significantly"
        elif protocol.upper() == 'ICMP':
            return "ICMP traffic - ping/error message size variation"
        
        # Size-based context
        if size < lower_bound:
            if size < 64:
                return "Very small packet - control/keepalive message"
            else:
                return "Below normal size range - possible fragment or minimal payload"
        else:  # size > upper_bound
            if size > 1500:
                return "Jumbo frame or fragmented packet - check MTU settings"
            else:
                return "Above normal size range - large payload or headers"
    
    def calculate_statistics(self):
        """Calculate average packet size and identify outliers"""
        if not self.packet_sizes:
            return
        
        # Calculate basic statistics
        self.avg_packet_size = statistics.mean(self.packet_sizes)
        self.median_packet_size = statistics.median(self.packet_sizes)
        self.std_dev = statistics.stdev(self.packet_sizes) if len(self.packet_sizes) > 1 else 0
        
        # Identify outliers using IQR method
        sorted_sizes = sorted(self.packet_sizes)
        n = len(sorted_sizes)
        
        if n >= 4:
            q1_idx = (n + 1) // 4 - 1
            q3_idx = 3 * (n + 1) // 4 - 1
            q1 = sorted_sizes[max(0, q1_idx)]
            q3 = sorted_sizes[min(n - 1, q3_idx)]
            iqr = q3 - q1
            
            lower_bound = q1 - 1.5 * iqr
            upper_bound = q3 + 1.5 * iqr
            
            # Find packets that are outliers
            for packet in self.packets:
                size = packet.get('payload_size', packet.get('length', 0))
                if size > 0 and (size < lower_bound or size > upper_bound):
                    # Add context for why this might be an outlier
                    context = self._get_outlier_context(packet, size, lower_bound, upper_bound)
                    
                    self.outliers.append({
                        'packet_id': packet.get('packet_id'),
                        'line_number': packet.get('line_number'),
                        'size': size,
                        'src_ip': packet.get('src_ip'),
                        'dest_ip': packet.get('dest_ip'),
                        'protocol': packet.get('protocol_name'),
                        'deviation': 'LOW' if size < lower_bound else 'HIGH',
                        'context': context
                    })
    
    def generate_report(self, output_file=None):
        """Generate analysis report"""
        report_lines = []
        report_lines.append("=" * 60)
        report_lines.append("PACKET LOG ANALYSIS REPORT")
        report_lines.append("=" * 60)
        report_lines.append(f"Log file: {self.log_file}")
        report_lines.append(f"Analysis time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append("")
        
        # Packet Statistics
        report_lines.append("PACKET STATISTICS:")
        report_lines.append("-" * 30)
        report_lines.append(f"Total packets analyzed: {len(self.packets)}")
        report_lines.append(f"Valid packets: {len(self.packets) - len(self.corrupted_packets)}")
        report_lines.append(f"Corrupted/Bad packets: {len(self.corrupted_packets)}")
        report_lines.append("")
        
        # Size Statistics
        if self.packet_sizes:
            report_lines.append("PACKET SIZE ANALYSIS:")
            report_lines.append("-" * 30)
            report_lines.append(f"Average packet size: {self.avg_packet_size:.2f} bytes")
            report_lines.append(f"Median packet size: {self.median_packet_size} bytes")
            report_lines.append(f"Standard deviation: {self.std_dev:.2f}")
            report_lines.append(f"Min size: {min(self.packet_sizes)} bytes")
            report_lines.append(f"Max size: {max(self.packet_sizes)} bytes")
            report_lines.append("")
        
        # Outliers
        report_lines.append(f"OUTLIER PACKETS ({len(self.outliers)} found):")
        report_lines.append("-" * 40)
        if self.outliers:
            # Show all outliers if writing to file, otherwise show top 5
            display_limit = len(self.outliers) if output_file else 5
            for outlier in self.outliers[:display_limit]:
                report_lines.append(f"  Packet ID {outlier['packet_id']} (Line {outlier['line_number']})")
                report_lines.append(f"    Size: {outlier['size']} bytes ({outlier['deviation']} deviation)")
                report_lines.append(f"    {outlier['src_ip']} -> {outlier['dest_ip']} ({outlier['protocol']})")
                report_lines.append(f"    Context: {outlier['context']}")
                report_lines.append("")
            
            if not output_file and len(self.outliers) > 5:
                report_lines.append(f"  ... and {len(self.outliers) - 5} more outliers")
                report_lines.append(f"  (Use -o option to see all outliers in output file)")
        else:
            report_lines.append("  No outliers detected")
        report_lines.append("")
        
        # Corrupted Packets
        report_lines.append(f"CORRUPTED/BAD PACKETS ({len(self.corrupted_packets)} found):")
        report_lines.append("-" * 45)
        if self.corrupted_packets:
            # Show all corrupted packets if writing to file, otherwise show top 5
            display_limit = len(self.corrupted_packets) if output_file else 5
            for bad_packet in self.corrupted_packets[:display_limit]:
                report_lines.append(f"  Line {bad_packet['line_number']}")
                if 'error' in bad_packet:
                    report_lines.append(f"    Error: {bad_packet['error']}")
                if 'issues' in bad_packet:
                    for issue in bad_packet['issues']:
                        report_lines.append(f"    Issue: {issue}")
                report_lines.append("")
            
            if not output_file and len(self.corrupted_packets) > 5:
                report_lines.append(f"  ... and {len(self.corrupted_packets) - 5} more corrupted packets")
                report_lines.append(f"  (Use -o option to see all corrupted packets in output file)")
        else:
            report_lines.append("  No corrupted packets detected")
        
        report_lines.append("=" * 60)
        
        # Output to file or console
        report_text = "\n".join(report_lines)
        if output_file:
            try:
                with open(output_file, 'w') as f:
                    f.write(report_text)
                print(f"Report written to: {output_file}")
            except Exception as e:
                print(f"Error writing to file {output_file}: {e}")
                print("Falling back to console output:")
                print(report_text)
        else:
            print(report_text)
    
    def analyze(self, output_file=None):
        """Run complete analysis"""
        print(f"Loading packets from {self.log_file}...")
        self.load_packets()
        
        print("Validating packet integrity...")
        self.validate_packets()
        
        print("Calculating statistics...")
        self.calculate_statistics()
        
        print("Generating report...\n")
        self.generate_report(output_file)
        
        return {
            'total_packets': len(self.packets),
            'avg_packet_size': getattr(self, 'avg_packet_size', 0),
            'outliers': len(self.outliers),
            'corrupted_packets': len(self.corrupted_packets)
        }

def main():
    parser = argparse.ArgumentParser(description="Analyze packet log files for statistics and anomalies")
    parser.add_argument("logfile", help="Path to the packet log file")
    parser.add_argument("-o", "--output", help="Output file for the analysis report")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    analyzer = PacketLogAnalyzer(args.logfile)
    
    try:
        results = analyzer.analyze(args.output)
        
        if args.verbose:
            print(f"\nSummary: {results['total_packets']} packets, "
                  f"avg size {results['avg_packet_size']:.1f} bytes, "
                  f"{results['outliers']} outliers, "
                  f"{results['corrupted_packets']} corrupted")
                  
    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()