#!/bin/bash

# JWT Honeypot Threat Intelligence System
# Web Interface Server Script
# Author: [REDACTED]

set -e

echo "🌐 Starting JWT Honeypot Web Interface"
echo "======================================"

# Check if web directory exists
if [ ! -d "web" ]; then
    echo "❌ Web directory not found. Please run from project root."
    exit 1
fi

# Check if index.html exists
if [ ! -f "web/index.html" ]; then
    echo "❌ Web interface files not found."
    exit 1
fi

# Check if API is running
echo "🔍 Checking if API is running..."
if ! curl -s http://localhost:8080/health > /dev/null 2>&1; then
    echo "⚠️  API is not running. Starting API first is recommended."
    echo "   Run: ./start_system.sh"
    echo ""
    echo "   Continuing anyway - web interface will work once API is started."
fi

# Kill any existing web server on port 3001
if lsof -ti:3001 > /dev/null 2>&1; then
    echo "🔄 Stopping existing web server..."
    kill $(lsof -ti:3001) 2>/dev/null || true
    sleep 2
fi

echo "🚀 Starting web server on port 3001..."
echo ""
echo "📱 Web Interface URLs:"
echo "   • Main Interface: http://localhost:3001"
echo "   • Direct File:    http://localhost:3001/index.html"
echo ""
echo "🔗 Related Services:"
echo "   • API Health:     http://localhost:8080/health"
echo "   • API Gateway:    http://localhost:8080"
echo ""
echo "📋 Configuration Needed:"
echo "   • Update credentials in threat-intel/auth/jwt_auth.py"
echo "   • Configure API keys in .env file"
echo "   • Update [CONFIGURE_USERNAME] and [CONFIGURE_PASSWORD] in web interface"
echo ""
echo "💡 Usage Tips:"
echo "   • Login with configured credentials to get JWT token"
echo "   • Use token for API requests in web interface"
echo "   • Check browser console for any errors"
echo ""

# Start simple HTTP server
cd web

# Try Python 3 first, then Python 2
if command -v python3 &> /dev/null; then
    echo "Using Python 3 HTTP server..."
    python3 -m http.server 3001
elif command -v python &> /dev/null; then
    echo "Using Python 2 HTTP server..."
    python -m SimpleHTTPServer 3001
else
    echo "❌ Python not found. Install Python to run the web server."
    echo ""
    echo "Alternative: Use any static web server to serve the web/ directory"
    echo "Examples:"
    echo "  • Node.js: npx serve -s web -l 3001"
    echo "  • PHP: cd web && php -S localhost:3001"
    echo "  • Nginx: Configure to serve web/ directory"
    exit 1
fi