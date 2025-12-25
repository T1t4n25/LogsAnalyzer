import random
from datetime import datetime, timedelta

ips = ['192.168.1.1', '10.0.0.1', '10.0.0.2', '192.168.1.50', '172.16.0.1']
endpoints = ['/api/users', '/login', '/api/products', '/index.html', '/admin', '/contact']
methods = ['GET', 'POST', 'PUT', 'DELETE']
statuses = ['200', '201', '301', '400', '401', '403', '404', '500']

with open('large_access.log', 'w') as f:
    start_time = datetime(2023, 10, 10, 13, 0, 0)
    for i in range(1500000):  # Generate 1,500,000 log entries
        ip = random.choice(ips)
        timestamp = (start_time + timedelta(seconds=i)).strftime('%d/%b/%Y:%H:%M:%S +0000')
        method = random.choice(methods)
        endpoint = random.choice(endpoints)
        status = random.choice(statuses)
        size = random.randint(200, 5000)
        
        f.write(f'{ip} - - [{timestamp}] "{method} {endpoint} HTTP/1.1" {status} {size}\n')