#!/usr/bin/env python3
"""
Web Server Log Analyzer - Multi-Format Support
Analyzes various web server log formats and generates comprehensive reports.

Supported formats:
- Combined Log Format (Apache/Nginx default)
- Common Log Format
- Nginx Error Log
- JSON format logs
- Custom delimited formats

Usage:
    python log_analyzer.py <log_file_path> [--format FORMAT]
"""

import re
import json
import sys
import argparse
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


# Log format patterns
LOG_FORMATS = {
    'combined': r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>.*?)\] "(?P<method>\S+) (?P<endpoint>\S+) .*?" (?P<status>\d+) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<user_agent>.*?)"',
    'common': r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>.*?)\] "(?P<method>\S+) (?P<endpoint>\S+) .*?" (?P<status>\d+) (?P<size>\d+)',
    'nginx_error': r'(?P<timestamp>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] .*?, client: (?P<ip>\S+), server: (?P<server>.*?), request: "(?P<method>\S+) (?P<endpoint>\S+).*?"',
    'apache_error': r'\[(?P<timestamp>.*?)\] \[(?P<level>\w+)\] \[client (?P<ip>\S+)\] (?P<message>.*)',
    'iis': r'(?P<timestamp>\S+ \S+) (?P<server_ip>\S+) (?P<method>\S+) (?P<endpoint>\S+) (?P<query>\S+) (?P<port>\d+) (?P<username>\S+) (?P<ip>\S+) (?P<user_agent>.*?) (?P<referrer>\S+) (?P<status>\d+) (?P<substatus>\d+) (?P<win32_status>\d+) (?P<time_taken>\d+)',
}


def detect_log_format(sample_lines):
    """
    Auto-detect log format from sample lines.
    
    Args:
        sample_lines: List of sample log lines
        
    Returns:
        Detected format name or None
    """
    for line in sample_lines:
        if not line.strip():
            continue
            
        # Check for JSON format
        if line.strip().startswith('{'):
            try:
                json.loads(line)
                return 'json'
            except:
                pass
        
        # Check each format pattern
        for format_name, pattern in LOG_FORMATS.items():
            if re.search(pattern, line):
                return format_name
    
    return None


def parse_json_log(line):
    """Parse JSON format log entry."""
    try:
        data = json.loads(line)
        # Normalize common field names
        normalized = {
            'ip': data.get('remote_addr') or data.get('ip') or data.get('client_ip'),
            'timestamp': data.get('time') or data.get('timestamp') or data.get('@timestamp'),
            'method': data.get('method') or data.get('request_method'),
            'endpoint': data.get('uri') or data.get('path') or data.get('endpoint'),
            'status': str(data.get('status') or data.get('status_code') or '000'),
            'size': int(data.get('body_bytes_sent') or data.get('bytes_sent') or data.get('size') or 0),
            'user_agent': data.get('user_agent') or data.get('http_user_agent'),
            'referrer': data.get('referer') or data.get('http_referer')
        }
        return normalized
    except Exception as e:
        return None


def parse_log_line(line, format_name):
    """
    Parse a single log line based on format.
    
    Args:
        line: Log line string
        format_name: Format identifier
        
    Returns:
        Dictionary with parsed fields or None
    """
    if format_name == 'json':
        return parse_json_log(line)
    
    pattern = LOG_FORMATS.get(format_name)
    if not pattern:
        return None
    
    match = re.search(pattern, line)
    if match:
        data = match.groupdict()
        # Normalize size field
        if 'size' in data:
            try:
                data['size'] = int(data['size']) if data['size'] != '-' else 0
            except:
                data['size'] = 0
        else:
            data['size'] = 0
        
        # For error logs, set default status if not present
        if 'status' not in data:
            data['status'] = '500' if format_name in ['nginx_error', 'apache_error'] else '000'
        
        # Set default method if not present
        if 'method' not in data:
            data['method'] = 'UNKNOWN'
            
        return data
    
    return None


def parse_log_file(file_path, format_name=None):
    """
    Parse web server log file and extract structured data.
    
    Args:
        file_path: Path to the log file
        format_name: Format to use (auto-detect if None)
        
    Returns:
        Dictionary containing parsed log data and statistics
    """
    start_time = time.time()
    
    ip_counter = Counter()
    endpoint_counter = Counter()
    status_counter = Counter()
    method_counter = Counter()
    ip_errors = defaultdict(list)
    user_agent_counter = Counter()
    referrer_counter = Counter()
    
    total_requests = 0
    total_bytes = 0
    malformed_lines = 0
    total_lines_processed = 0
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as log_file:
            lines = log_file.readlines()
            
            # Auto-detect format if not specified
            if not format_name:
                print("Auto-detecting log format...")
                format_name = detect_log_format(lines[:50])
                if format_name:
                    print(f"Detected format: {format_name}")
                else:
                    print("Could not detect format. Trying 'combined' format...")
                    format_name = 'combined'
            
            # Process all lines
            for line_num, line in enumerate(lines, 1):
                line = line.strip()
                total_lines_processed += 1
                
                if not line or line.startswith('#'):
                    continue
                
                data = parse_log_line(line, format_name)
                
                if data and data.get('ip'):
                    ip = data['ip']
                    endpoint = data.get('endpoint', 'UNKNOWN')
                    status = data.get('status', '000')
                    method = data.get('method', 'UNKNOWN')
                    size = data.get('size', 0)
                    
                    # Update counters
                    ip_counter[ip] += 1
                    endpoint_counter[endpoint] += 1
                    status_counter[status] += 1
                    method_counter[method] += 1
                    total_bytes += size
                    total_requests += 1
                    
                    # Track user agents and referrers if available
                    if data.get('user_agent'):
                        user_agent_counter[data['user_agent']] += 1
                    if data.get('referrer') and data['referrer'] != '-':
                        referrer_counter[data['referrer']] += 1
                    
                    # Track error responses per IP for security analysis
                    if status.startswith(('4', '5')):
                        ip_errors[ip].append(status)
                else:
                    malformed_lines += 1
                    if malformed_lines <= 5:
                        print(f"Warning: Malformed line {line_num}: {line[:80]}...")
    
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)
    except PermissionError:
        print(f"Error: Permission denied to read '{file_path}'.")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)
    
    if malformed_lines > 5:
        print(f"... and {malformed_lines - 5} more malformed lines")
    
    end_time = time.time()
    processing_time = end_time - start_time
    lines_per_second = total_lines_processed / processing_time if processing_time > 0 else 0
    
    return {
        'ip_counter': ip_counter,
        'endpoint_counter': endpoint_counter,
        'status_counter': status_counter,
        'method_counter': method_counter,
        'ip_errors': ip_errors,
        'user_agent_counter': user_agent_counter,
        'referrer_counter': referrer_counter,
        'total_requests': total_requests,
        'total_bytes': total_bytes,
        'malformed_lines': malformed_lines,
        'format': format_name,
        'processing_time': processing_time,
        'total_lines_processed': total_lines_processed,
        'lines_per_second': lines_per_second
    }


def analyze_data(parsed_data):
    """
    Analyze parsed log data and generate insights.
    
    Args:
        parsed_data: Dictionary containing parsed log statistics
        
    Returns:
        Dictionary containing analysis results
    """
    ip_counter = parsed_data['ip_counter']
    endpoint_counter = parsed_data['endpoint_counter']
    status_counter = parsed_data['status_counter']
    method_counter = parsed_data['method_counter']
    ip_errors = parsed_data['ip_errors']
    user_agent_counter = parsed_data['user_agent_counter']
    referrer_counter = parsed_data['referrer_counter']
    total_requests = parsed_data['total_requests']
    total_bytes = parsed_data['total_bytes']
    
    # Calculate unique IPs
    unique_ips = len(ip_counter)
    
    # Convert bytes to MB
    total_data_mb = round(total_bytes / 1_048_576, 2)
    
    # Get top 5 endpoints
    top_endpoints = [
        {"path": endpoint, "hits": count}
        for endpoint, count in endpoint_counter.most_common(5)
    ]
    
    # Get top methods
    top_methods = dict(method_counter.most_common())
    
    # Get top user agents
    top_user_agents = [
        {"agent": agent, "hits": count}
        for agent, count in user_agent_counter.most_common(5)
    ]
    
    # Get top referrers
    top_referrers = [
        {"referrer": ref, "hits": count}
        for ref, count in referrer_counter.most_common(5)
    ]
    
    # Categorize status codes
    status_breakdown = {}
    error_count = 0
    
    for status, count in status_counter.items():
        status_breakdown[status] = count
        if status.startswith(('4', '5')):
            error_count += count
    
    # Calculate error rate
    error_rate = round((error_count / total_requests * 100), 2) if total_requests > 0 else 0
    high_error_rate = error_rate > 5.0
    
    # Identify suspicious IPs (more than 10 error responses)
    suspicious_ips = [
        ip for ip, errors in ip_errors.items()
        if len(errors) > 10
    ]
    
    # Identify potential bot traffic (high request rate from single IP)
    potential_bots = [
        {"ip": ip, "requests": count}
        for ip, count in ip_counter.most_common(10)
        if count > total_requests * 0.05  # More than 5% of total traffic
    ]
    
    return {
        'total_requests': total_requests,
        'unique_ips': unique_ips,
        'total_data_mb': total_data_mb,
        'top_endpoints': top_endpoints,
        'top_methods': top_methods,
        'top_user_agents': top_user_agents,
        'top_referrers': top_referrers,
        'status_breakdown': status_breakdown,
        'error_rate': error_rate,
        'high_error_rate': high_error_rate,
        'suspicious_ips': suspicious_ips,
        'potential_bots': potential_bots,
        'error_count': error_count,
        'format': parsed_data['format'],
        'processing_time': parsed_data['processing_time'],
        'total_lines_processed': parsed_data['total_lines_processed'],
        'lines_per_second': parsed_data['lines_per_second']
    }


def generate_console_report(analysis):
    """
    Generate and print a formatted console report.
    
    Args:
        analysis: Dictionary containing analysis results
    """
    print("\n" + "=" * 60)
    print("      WEB SERVER LOG ANALYSIS REPORT")
    print("=" * 60)
    print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Log Format: {analysis['format'].upper()}")
    print(f"Processing Time: {analysis['processing_time']:.2f} seconds")
    print(f"Lines Processed: {analysis['total_lines_processed']:,}")
    print(f"Processing Speed: {analysis['lines_per_second']:,.0f} lines/second\n")
    
    # Summary Section
    print("[SUMMARY]")
    print(f"Total Requests: {analysis['total_requests']:,}")
    print(f"Unique IP Addresses: {analysis['unique_ips']:,}")
    print(f"Total Data Transferred: {analysis['total_data_mb']} MB\n")
    
    # Request Methods
    if analysis['top_methods']:
        print("[REQUEST METHODS]")
        for method, count in analysis['top_methods'].items():
            percentage = (count / analysis['total_requests'] * 100)
            print(f"{method}: {count:,} ({percentage:.1f}%)")
        print()
    
    # Status Code Breakdown
    print("[STATUS CODE BREAKDOWN]")
    status_breakdown = analysis['status_breakdown']
    total = analysis['total_requests']
    
    status_categories = {
        '2xx Success': 0,
        '3xx Redirect': 0,
        '4xx Client Error': 0,
        '5xx Server Error': 0
    }
    
    for status, count in status_breakdown.items():
        if status.startswith('2'):
            status_categories['2xx Success'] += count
        elif status.startswith('3'):
            status_categories['3xx Redirect'] += count
        elif status.startswith('4'):
            status_categories['4xx Client Error'] += count
        elif status.startswith('5'):
            status_categories['5xx Server Error'] += count
    
    for category, count in status_categories.items():
        percentage = (count / total * 100) if total > 0 else 0
        print(f"{category}: {count:,} ({percentage:.1f}%)")
    print()
    
    # Top Endpoints
    print("[TOP 5 ENDPOINTS]")
    for idx, endpoint_data in enumerate(analysis['top_endpoints'], 1):
        print(f"{idx}. {endpoint_data['path']} - {endpoint_data['hits']:,} requests")
    print()
    
    # Top User Agents (if available)
    if analysis['top_user_agents']:
        print("[TOP 5 USER AGENTS]")
        for idx, ua_data in enumerate(analysis['top_user_agents'], 1):
            agent = ua_data['agent'][:60] + "..." if len(ua_data['agent']) > 60 else ua_data['agent']
            print(f"{idx}. {agent} - {ua_data['hits']:,} requests")
        print()
    
    # Top Referrers (if available)
    if analysis['top_referrers']:
        print("[TOP 5 REFERRERS]")
        for idx, ref_data in enumerate(analysis['top_referrers'], 1):
            print(f"{idx}. {ref_data['referrer']} - {ref_data['hits']:,} requests")
        print()
    
    # Security Alerts
    print("[SECURITY ALERTS]")
    alert_found = False
    
    if analysis['suspicious_ips']:
        for ip in analysis['suspicious_ips']:
            print(f"⚠ Suspicious IP detected: {ip} (>10 failed attempts)")
            alert_found = True
    
    if analysis['potential_bots']:
        print("\n⚠ Potential Bot Traffic Detected:")
        for bot in analysis['potential_bots'][:3]:
            print(f"  - {bot['ip']}: {bot['requests']:,} requests")
            alert_found = True
    
    if analysis['high_error_rate']:
        print(f"\n⚠ HIGH ERROR RATE: {analysis['error_rate']}% (threshold: 5%)")
        alert_found = True
    
    if not alert_found:
        print("✓ No suspicious activity detected")
        print(f"✓ Error rate within normal range ({analysis['error_rate']}%)")
    
    print("\n" + "=" * 60)


def generate_json_report(analysis, output_file='report.json'):
    """
    Generate and save JSON report.
    
    Args:
        analysis: Dictionary containing analysis results
        output_file: Path to output JSON file
    """
    report = {
        "execution_time": datetime.now().isoformat(),
        "log_format": analysis['format'],
        "performance": {
            "processing_time_seconds": round(analysis['processing_time'], 2),
            "total_lines_processed": analysis['total_lines_processed'],
            "lines_per_second": round(analysis['lines_per_second'], 0)
        },
        "summary": {
            "total_requests": analysis['total_requests'],
            "unique_ips": analysis['unique_ips'],
            "total_data_mb": analysis['total_data_mb']
        },
        "request_methods": analysis['top_methods'],
        "status_code_breakdown": analysis['status_breakdown'],
        "top_endpoints": analysis['top_endpoints'],
        "top_user_agents": analysis['top_user_agents'],
        "top_referrers": analysis['top_referrers'],
        "alerts": {
            "suspicious_ips": analysis['suspicious_ips'],
            "potential_bots": analysis['potential_bots'],
            "high_error_rate_detected": analysis['high_error_rate'],
            "error_rate_percent": analysis['error_rate']
        }
    }
    
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        print(f"\nReport saved to: {output_file}")
    except Exception as e:
        print(f"Error writing JSON report: {e}")


def main():
    """Main function to orchestrate log analysis."""
    parser = argparse.ArgumentParser(
        description='Analyze web server log files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Supported log formats:
  combined       - Apache/Nginx Combined Log Format (default)
  common         - Apache Common Log Format
  nginx_error    - Nginx Error Log Format
  apache_error   - Apache Error Log Format
  iis            - IIS Log Format
  json           - JSON format logs
  
Examples:
  python log_analyzer.py access.log
  python log_analyzer.py error.log --format nginx_error
  python log_analyzer.py app.log --format json --output custom_report.json
        """
    )
    
    parser.add_argument('log_file', help='Path to log file')
    parser.add_argument('--format', '-f', choices=list(LOG_FORMATS.keys()) + ['json'],
                        help='Log format (auto-detect if not specified)')
    parser.add_argument('--output', '-o', default='report.json',
                        help='Output JSON file path (default: report.json)')
    
    args = parser.parse_args()
    
    # Check if file exists
    if not Path(args.log_file).is_file():
        print(f"Error: File '{args.log_file}' does not exist.")
        sys.exit(1)
    
    print(f"Analyzing log file: {args.log_file}")
    print("Processing...")
    
    # Parse the log file
    parsed_data = parse_log_file(args.log_file, args.format)
    
    if parsed_data['total_requests'] == 0:
        print("\nNo valid log entries found in the file.")
        print("Try specifying a different format with --format")
        sys.exit(1)
    
    # Analyze the data
    analysis = analyze_data(parsed_data)
    
    # Generate reports
    generate_console_report(analysis)
    generate_json_report(analysis, args.output)


if __name__ == "__main__":
    main()