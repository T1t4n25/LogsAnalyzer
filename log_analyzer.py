"""
Web Server Log Analyzer
Analyzes Apache/Nginx access logs and generates comprehensive reports.

Usage:
    python log_analyzer.py <log_file_path>
"""

import re
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


LOG_PATTERN = r'(?P<ip>\S+) .*? \[(?P<timestamp>.*?)\] "(?P<method>\S+) (?P<endpoint>\S+) .*?" (?P<status>\d+) (?P<size>\d+)'


def parse_log_file(file_path):
    """
    Parse web server log file and extract structured data.
    
    Args:
        file_path: Path to the log file
        
    Returns:
        Dictionary containing parsed log data and statistics
    """
    ip_counter = Counter()
    endpoint_counter = Counter()
    status_counter = Counter()
    method_counter = Counter()
    ip_errors = defaultdict(list)
    
    total_requests = 0
    total_bytes = 0
    malformed_lines = 0
    
    pattern = re.compile(LOG_PATTERN)
    
    try:
        with open(file_path, 'r', encoding='utf-8') as log_file:
            for line_num, line in enumerate(log_file, 1):
                line = line.strip()
                if not line:
                    continue
                    
                match = pattern.search(line)
                if match:
                    data = match.groupdict()
                    
                    ip = data['ip']
                    endpoint = data['endpoint']
                    status = data['status']
                    method = data['method']
                    size = int(data['size'])
                    
                    # Update counters
                    ip_counter[ip] += 1
                    endpoint_counter[endpoint] += 1
                    status_counter[status] += 1
                    method_counter[method] += 1
                    total_bytes += size
                    total_requests += 1
                    
                    # Track error responses per IP for security analysis
                    if status.startswith(('4', '5')):
                        ip_errors[ip].append(status)
                else:
                    malformed_lines += 1
                    if malformed_lines <= 5:  # Only show first 5 warnings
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
    
    return {
        'ip_counter': ip_counter,
        'endpoint_counter': endpoint_counter,
        'status_counter': status_counter,
        'method_counter': method_counter,
        'ip_errors': ip_errors,
        'total_requests': total_requests,
        'total_bytes': total_bytes,
        'malformed_lines': malformed_lines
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
    ip_errors = parsed_data['ip_errors']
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
    
    return {
        'total_requests': total_requests,
        'unique_ips': unique_ips,
        'total_data_mb': total_data_mb,
        'top_endpoints': top_endpoints,
        'status_breakdown': status_breakdown,
        'error_rate': error_rate,
        'high_error_rate': high_error_rate,
        'suspicious_ips': suspicious_ips,
        'error_count': error_count
    }


def generate_console_report(analysis):
    """
    Generate and print a formatted console report.
    
    Args:
        analysis: Dictionary containing analysis results
    """
    print("\n" + "=" * 50)
    print("   WEB SERVER LOG ANALYSIS REPORT")
    print("=" * 50)
    print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    # Summary Section
    print("[SUMMARY]")
    print(f"Total Requests: {analysis['total_requests']:,}")
    print(f"Unique IP Addresses: {analysis['unique_ips']:,}")
    print(f"Total Data Transferred: {analysis['total_data_mb']} MB\n")
    
    # Status Code Breakdown
    print("[STATUS CODE BREAKDOWN]")
    status_breakdown = analysis['status_breakdown']
    total = analysis['total_requests']
    
    # Categorize by status code class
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
    
    # Security Alerts
    print("[SECURITY ALERTS]")
    if analysis['suspicious_ips']:
        for ip in analysis['suspicious_ips']:
            print(f"⚠ Suspicious IP detected: {ip} (>10 failed attempts)")
    else:
        print("✓ No suspicious IP activity detected")
    
    if analysis['high_error_rate']:
        print(f"⚠ HIGH ERROR RATE: {analysis['error_rate']}% (threshold: 5%)")
    else:
        print(f"✓ Error rate within normal range ({analysis['error_rate']}%)")
    
    print("\n" + "=" * 50)


def generate_json_report(analysis, output_file='report.json'):
    """
    Generate and save JSON report.
    
    Args:
        analysis: Dictionary containing analysis results
        output_file: Path to output JSON file
    """
    report = {
        "execution_time": datetime.now().isoformat(),
        "summary": {
            "total_requests": analysis['total_requests'],
            "unique_ips": analysis['unique_ips'],
            "total_data_mb": analysis['total_data_mb']
        },
        "status_code_breakdown": analysis['status_breakdown'],
        "top_endpoints": analysis['top_endpoints'],
        "alerts": {
            "suspicious_ips": analysis['suspicious_ips'],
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
    if len(sys.argv) != 2:
        print("Usage: python log_analyzer.py <log_file_path>")
        print("\nExample:")
        print("  python log_analyzer.py access.log")
        sys.exit(1)
    
    log_file_path = sys.argv[1]
    
    # Check if file exists
    if not Path(log_file_path).is_file():
        print(f"Error: File '{log_file_path}' does not exist.")
        sys.exit(1)
    
    print(f"Analyzing log file: {log_file_path}")
    print("Processing...")
    
    # Parse the log file
    parsed_data = parse_log_file(log_file_path)
    
    if parsed_data['total_requests'] == 0:
        print("\nNo valid log entries found in the file.")
        sys.exit(1)
    
    # Analyze the data
    analysis = analyze_data(parsed_data)
    
    # Generate reports
    generate_console_report(analysis)
    generate_json_report(analysis)


if __name__ == "__main__":
    main()