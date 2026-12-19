INSERT INTO assets (name, vendor, product, version, environment, cpe_prefix)
VALUES
    ('Primary OLTP Database', 'postgresql', 'postgresql', '15.4', 'production', 'cpe:2.3:a:postgresql:postgresql'),
    ('Analytics Replica DB', 'postgresql', 'postgresql', '16.1', 'production', 'cpe:2.3:a:postgresql:postgresql'),
    ('Edge Reverse Proxy', 'f5', 'nginx', '1.24.0', 'production', 'cpe:2.3:a:f5:nginx'),
    ('TLS Crypto Library', 'openssl', 'openssl', '3.0.8', 'production', 'cpe:2.3:a:openssl:openssl'),
    ('Legacy Web Server', 'apache', 'http_server', '2.4.58', 'production', 'cpe:2.3:a:apache:http_server'),
    ('Bastion SSH Daemon', 'openbsd', 'openssh', '9.3p1', 'production', 'cpe:2.3:a:openbsd:openssh'),
    ('Session Cache Cluster', 'redis', 'redis', '7.2.3', 'production', 'cpe:2.3:a:redis:redis'),
    ('API Runtime', 'nodejs', 'node.js', '20.11.0', 'production', 'cpe:2.3:a:nodejs:node.js'),
    ('Worker Python Runtime', 'python', 'python', '3.11.7', 'staging', 'cpe:2.3:a:python:python'),
    ('Identity Web API', 'microsoft', 'asp.net_core', '8.0.2', 'production', 'cpe:2.3:a:microsoft:asp.net_core')
ON CONFLICT (vendor, product, version, environment) DO NOTHING;
