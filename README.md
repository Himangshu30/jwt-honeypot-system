# JWT Honeypot Threat Intelligence System

A production-ready cybersecurity platform that provides secure API access through JWT authentication without requiring MISP dependencies.

## 🔐 Features

- **Custom JWT Authentication**: Secure token-based auth with role-based access control
- **Threat Intelligence**: Multi-source IOC enrichment (VirusTotal, AbuseIPDB, OTX)
- **Interactive Web Interface**: Live demonstration and testing interface
- **100% Test Coverage**: Comprehensive automated validation
- **Docker Deployment**: One-command production setup
- **Professional Documentation**: Enterprise-quality guides

## 🚀 Quick Start

### Prerequisites

- Docker 20.10+
- Docker Compose 2.0+
- Python 3.8+ (for development)
- Linux-based OS (Ubuntu, Debian, or similar)

### Installation

1. **Clone and setup**:
   ```bash
   cd [PROJECT_DIRECTORY]
   chmod +x *.sh
   ```

2. **Configure environment**:
   ```bash
   cp .env.template .env
   # Edit .env with your API keys and credentials
   nano .env
   ```

3. **Update credentials**:
   - Edit `threat-intel/auth/jwt_auth.py`
   - Replace `CHANGE_THIS_PASSWORD` with secure passwords
   - Generate JWT secret: `openssl rand -hex 32`

4. **Start the system**:
   ```bash
   ./start_system.sh
   ```

5. **Access web interface**:
   ```bash
   ./serve_web.sh
   # Open http://localhost:3001
   ```

## 🔑 Configuration Required

Before using this system, configure the following:

### API Keys (.env file)
```bash
VIRUSTOTAL_API_KEY=your_virustotal_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here  
OTX_API_KEY=your_otx_key_here
JWT_SECRET_KEY=your_secure_secret_here
```

### User Credentials
Edit `threat-intel/auth/jwt_auth.py`:
```python
'admin': {
    'password_hash': self._hash_password('YOUR_ADMIN_PASSWORD'),
    'role': 'admin',
    # ...
},
'analyst': {
    'password_hash': self._hash_password('YOUR_ANALYST_PASSWORD'),
    'role': 'analyst',
    # ...
}
```

## 📊 Service URLs

- **API Gateway**: http://localhost:8080
- **Web Interface**: http://localhost:3001
- **Elasticsearch**: http://localhost:9200
- **Kibana**: http://localhost:5601
- **Grafana**: http://localhost:3000
- **Portainer**: http://localhost:9000

## 🛡️ API Usage

### Authentication
```bash
# Login to get JWT token
curl -X POST http://localhost:8080/api/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username": "your_username", "password": "your_password"}'
```

### IOC Enrichment
```bash
# Enrich IOCs (requires authentication)
curl -X POST http://localhost:8080/api/enrich \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer YOUR_JWT_TOKEN" \
     -d '{"iocs": [{"type": "ip", "value": "1.2.3.4"}]}'
```

## 🏗️ Architecture

```
JWT THREAT INTELLIGENCE PLATFORM
├── WEB CLIENT (HTML5/CSS3/JavaScript)
├── API GATEWAY (Flask + JWT Auth)
├── AUTH SERVICE (Role-Based Access Control)
├── THREAT INTELLIGENCE (Multi-source IOC enrichment)
└── ELK STACK (Elasticsearch/Logstash/Kibana)
```

## 🔧 Development

### Project Structure
```
jwt-honeypot-system/
├── threat-intel/           # Main API application
│   ├── auth/              # JWT authentication
│   ├── enrichment/        # Threat intel modules
│   └── main.py           # Application entry point
├── web/                   # Web interface
├── elk-stack/            # ELK configuration
├── honeypots/            # Honeypot configs
├── docs/                 # Documentation
└── docker-compose.yml    # Container orchestration
```

### Running Tests
```bash
# Automated test suite
./test_jwt_auth.sh

# Manual API testing
curl http://localhost:8080/health
```

## 📖 Documentation

- **API Documentation**: `docs/API_DOCUMENTATION.md`
- **Complete Guide**: `docs/COMPLETE_WORKFLOW_GUIDE.md`
- **Professional Docs**: `docs/PROFESSIONAL_DOCUMENTATION.md`

## 🔒 Security

This system implements enterprise-level security:

- JWT-based authentication with configurable expiration
- Role-based access control (Admin/Analyst)
- SHA-256 password hashing with unique salts
- Input validation and sanitization
- Rate limiting and CORS protection
- Comprehensive audit logging

## 🚨 Important Security Notes

1. **Change all default credentials** before deployment
2. **Generate secure JWT secret**: `openssl rand -hex 32`
3. **Configure API keys** in `.env` file
4. **Use HTTPS** in production
5. **Regular security updates** and monitoring

## 🐳 Docker Services

- `threat-intel-api`: Main application API
- `elasticsearch`: Data storage and search
- `kibana`: Log visualization
- `logstash`: Event processing
- `grafana`: Monitoring dashboards
- `cowrie/dionaea/kippo`: Honeypots
- `portainer`: Container management

## 📊 Monitoring

- **Health Check**: `curl http://localhost:8080/health`
- **Logs**: `docker-compose logs -f threat-intel-api`
- **Metrics**: Access Grafana at http://localhost:3000
- **Search**: Access Kibana at http://localhost:5601

## 🤝 Contributing

This is a sanitized version for portfolio/sharing purposes.

1. Configure all placeholders with actual values
2. Update credentials and API keys
3. Review security configurations
4. Test thoroughly before production use

## ⚖️ License

This project is for educational and portfolio purposes.

## 📞 Support

This is sanitized documentation. Configure all placeholders before use:

- Replace `[REDACTED]` with actual information
- Update all `YOUR_*_HERE` placeholders
- Configure authentication credentials
- Set up API keys and secrets

---

**⚠️ WARNING**: This is a sanitized version. All credentials, API keys, and sensitive information have been removed. Configure these before deployment.

**Status**: Portfolio Ready & Production Ready (after configuration)