# Web Server Log Analyzer

A Python tool for analyzing web server log files and generating comprehensive reports. Helps DevOps teams quickly identify traffic patterns, errors, and security issues.

## Features

### 📊 Traffic Analytics
- **Total requests** and unique IP counts
- **Data transfer** volume in MB
- **Request method** breakdown (GET, POST, etc.)
- **Top 5 endpoints** by request count
- **Top 5 user agents** and referrers

### 🔍 Status Code Analysis
- Complete breakdown by status code
- Categorization by type (2xx, 3xx, 4xx, 5xx)
- Automatic error rate calculation
- High error rate alerts (>5% threshold)

### 🛡️ Security Insights
- **Suspicious IP detection** - Flags IPs with >10 failed requests
- **Bot traffic identification** - Detects IPs with unusually high request rates
- **Failed login tracking** - Monitors 401/403 patterns
- **Attack pattern recognition** - Identifies potential security threats

### 📝 Multi-Format Support
Automatically detects and parses:
- **Combined Log Format** (Apache/Nginx default)
- **Common Log Format** (Basic Apache)
- **Nginx Error Logs**
- **Apache Error Logs**
- **IIS Logs** (Microsoft)
- **JSON Format** (Modern applications)

### 📤 Dual Output
- **Console**: Clean, formatted human-readable report
- **JSON**: Machine-readable file for integration with other tools

## Requirements

- Python 3.6+
- Standard library only (no external dependencies)

## Usage

### Basic Usage (Auto-detect format)
```bash
python log_analyzer.py access.log
```

### Specify Log Format
```bash
python log_analyzer.py error.log --format nginx_error
```

### Custom Output File
```bash
python log_analyzer.py app.log --output custom_report.json
```

### Combined Options
```bash
python log_analyzer.py server.log --format combined --output analysis.json
```

### View Help
```bash
python log_analyzer.py --help
```

## Command-Line Options

| Option | Short | Description |
|--------|-------|-------------|
| `log_file` | - | Path to the log file (required) |
| `--format` | `-f` | Log format: `combined`, `common`, `nginx_error`, `apache_error`, `iis`, `json` |
| `--output` | `-o` | Output JSON file path (default: `report.json`) |

## Sample Log Formats

### Combined Log Format (Apache/Nginx)
```
192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "https://google.com" "Mozilla/5.0"
```

### JSON Format
```json
{"remote_addr":"192.168.1.1","time":"2023-10-10T13:55:36Z","method":"GET","uri":"/api/users","status":200,"bytes_sent":1234}
```

### Nginx Error Log
```
2023/10/10 13:55:36 [error] 1234#0: *1 connect() failed, client: 192.168.1.1, server: example.com, request: "GET /api/users HTTP/1.1"
```

## Example Output

### Console Report
```
==============================================================
      WEB SERVER LOG ANALYSIS REPORT
==============================================================
Generated: 2023-10-10 14:00:00
Log Format: COMBINED

[SUMMARY]
Total Requests: 15,420
Unique IP Addresses: 124
Total Data Transferred: 45.2 MB

[STATUS CODE BREAKDOWN]
2xx Success: 14,000 (90.8%)
4xx Client Error: 405 (2.6%)
5xx Server Error: 15 (0.1%)

[TOP 5 ENDPOINTS]
1. /api/users - 4,500 requests
2. /login - 1,200 requests

[SECURITY ALERTS]
⚠ Suspicious IP detected: 192.168.1.50 (15 failed attempts)
✓ Error rate within normal range (2.7%)
```

### JSON Report Structure
```json
{
  "execution_time": "2023-10-10T14:00:00Z",
  "log_format": "combined",
  "summary": {
    "total_requests": 15420,
    "unique_ips": 124,
    "total_data_mb": 45.2
  },
  "status_code_breakdown": {
    "200": 14000,
    "404": 120,
    "500": 15
  },
  "top_endpoints": [
    {"path": "/api/users", "hits": 4500}
  ],
  "alerts": {
    "suspicious_ips": ["192.168.1.50"],
    "high_error_rate_detected": false,
    "error_rate_percent": 2.7
  }
}
```

## Creating Test Files

### Quick Test File
```bash
cat > test.log << 'EOF'
192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
10.0.0.1 - - [10/Oct/2023:13:55:37 +0000] "POST /login HTTP/1.1" 401 567 "-" "curl/7.68.0"
192.168.1.50 - - [10/Oct/2023:13:55:38 +0000] "POST /login HTTP/1.1" 401 567 "-" "curl/7.68.0"
192.168.1.50 - - [10/Oct/2023:13:55:39 +0000] "POST /login HTTP/1.1" 401 567 "-" "curl/7.68.0"
192.168.1.50 - - [10/Oct/2023:13:55:40 +0000] "GET /admin HTTP/1.1" 403 234 "-" "curl/7.68.0"
EOF

python log_analyzer.py test.log
```

### Generate Large Test File
```python
import random
from datetime import datetime, timedelta

ips = ['192.168.1.1', '10.0.0.1', '10.0.0.2', '192.168.1.50', '172.16.0.1']
endpoints = ['/api/users', '/login', '/api/products', '/index.html', '/admin']
methods = ['GET', 'POST', 'PUT', 'DELETE']
statuses = ['200', '201', '301', '400', '401', '403', '404', '500']

with open('large_test.log', 'w') as f:
    start_time = datetime(2023, 10, 10, 13, 0, 0)
    for i in range(10000):
        ip = random.choice(ips)
        timestamp = (start_time + timedelta(seconds=i)).strftime('%d/%b/%Y:%H:%M:%S +0000')
        method = random.choice(methods)
        endpoint = random.choice(endpoints)
        status = random.choice(statuses)
        size = random.randint(200, 5000)
        
        f.write(f'{ip} - - [{timestamp}] "{method} {endpoint} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"\n')
```

## Use Cases

### 1. **Daily Traffic Monitoring**
```bash
python log_analyzer.py /var/log/nginx/access.log --output daily_report.json
```

### 2. **Security Audits**
Check for suspicious activity and potential attacks:
```bash
python log_analyzer.py access.log | grep "⚠"
```

### 3. **Performance Analysis**
Identify heavily requested endpoints for optimization:
```bash
python log_analyzer.py access.log | grep -A 5 "TOP 5 ENDPOINTS"
```

### 4. **Error Investigation**
Analyze error logs to identify server issues:
```bash
python log_analyzer.py error.log --format nginx_error
```

## Troubleshooting

### No valid log entries found
- Verify the log format with `--format` option
- Check if file contains actual log data (not empty)
- Ensure file encoding is UTF-8

### Malformed line warnings
- Some lines don't match the expected format (normal for mixed logs)
- First 5 malformed lines are shown for debugging
- Valid entries are still processed

### Permission denied
- Ensure you have read access to the log file
- Use `sudo` if necessary: `sudo python log_analyzer.py /var/log/nginx/access.log`

## Performance

- Handles large files efficiently (tested with 1M+ lines)
- Line-by-line processing prevents memory overflow
- Typical processing speed: ~50,000 lines/second

