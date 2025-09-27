#!/bin/bash

# Honeypot Threat Intelligence System Startup Script (JWT Enabled)
# Author: [REDACTED]

set -e

echo "🔐 Starting Honeypot Threat Intelligence System (JWT Enabled)"
echo "=================================================="

# Check if .env file exists
if [ ! -f .env ]; then
    echo "⚠️  .env file not found. Creating from template..."
    cp .env.template .env
    echo "✅ Created .env file. Please update with your API keys and credentials!"
    echo "   Configure the following in .env:"
    echo "   - VIRUSTOTAL_API_KEY"
    echo "   - ABUSEIPDB_API_KEY"
    echo "   - OTX_API_KEY"
    echo "   - JWT_SECRET_KEY"
    echo "   - User credentials in jwt_auth.py"
fi

# Check if Docker is running
if ! docker info > /dev/null 2>&1; then
    echo "❌ Docker is not running. Please start Docker first."
    exit 1
fi

# Check if docker-compose is available
if ! command -v docker-compose &> /dev/null && ! command -v docker &> /dev/null; then
    echo "❌ docker-compose or docker compose is not available. Please install Docker Compose first."
    exit 1
fi

# Determine compose command
COMPOSE_CMD="docker-compose"
if ! command -v docker-compose &> /dev/null; then
    COMPOSE_CMD="docker compose"
fi

# Create data directories
echo "📁 Creating data directories..."
mkdir -p data/logs
mkdir -p data/elasticsearch
mkdir -p data/kibana
mkdir -p data/threat-intel

# Set proper permissions
echo "🔒 Setting permissions..."
if [ -f create_structure.sh ]; then
    chmod +x create_structure.sh
fi

# Build and start services
echo "🏗️  Building and starting services..."
$COMPOSE_CMD down --remove-orphans
$COMPOSE_CMD up --build -d

# Wait for services to be ready
echo "⏳ Waiting for services to start..."
sleep 30

# Check service health
echo "🔍 Checking service health..."

# Check Elasticsearch
echo "Checking Elasticsearch..."
until curl -s http://localhost:9200/_cluster/health > /dev/null 2>&1; do
    echo "Waiting for Elasticsearch..."
    sleep 5
done
echo "✅ Elasticsearch is ready"

# Check threat intel service
echo "Checking Threat Intelligence service..."
until curl -s http://localhost:8080/health > /dev/null 2>&1; do
    echo "Waiting for Threat Intelligence service..."
    sleep 5
done
echo "✅ Threat Intelligence service is ready"

echo ""
echo "🎉 System started successfully!"
echo ""
echo "📊 Service URLs:"
echo "  • Threat Intel API: http://localhost:8080"
echo "  • Elasticsearch:    http://localhost:9200"
echo "  • Kibana:           http://localhost:5601"
echo "  • Grafana:          http://localhost:3000"
echo "  • Portainer:        http://localhost:9000"
echo ""
echo "🔑 Authentication:"
echo "  • Configure credentials in threat-intel/auth/jwt_auth.py"
echo "  • Default credentials need to be updated for security"
echo ""
echo "📖 Documentation:"
echo "  • API Documentation: docs/API_DOCUMENTATION.md"
echo "  • Complete Guide: docs/COMPLETE_WORKFLOW_GUIDE.md"
echo ""
echo "🚀 Example Commands:"
echo "  # Health check (no auth required)"
echo "  curl http://localhost:8080/health"
echo ""
echo "  # Login to get JWT token (update credentials first)"
echo '  curl -X POST http://localhost:8080/api/auth/login \'
echo '       -H "Content-Type: application/json" \'
echo '       -d '\''{"username": "YOUR_USERNAME", "password": "YOUR_PASSWORD"}'\'''
echo ""
echo "📱 Web Interface:"
echo "  • Run: ./serve_web.sh"
echo "  • Access: http://localhost:3001"
echo ""
echo "🔧 Management:"
echo "  • View logs: $COMPOSE_CMD logs -f threat-intel-api"
echo "  • Stop system: $COMPOSE_CMD down"
echo ""
echo "⚠️  IMPORTANT: Update default credentials and API keys before production use!"
echo ""