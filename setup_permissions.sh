#!/bin/bash

# JWT Honeypot Threat Intelligence System
# Permission Setup Script
# Author: [REDACTED]

echo "🔒 Setting up file permissions for JWT Honeypot system..."

# Make all shell scripts executable
chmod +x *.sh

# Make Python files executable if they have shebangs
find . -name "*.py" -exec grep -l "#!/" {} \; | xargs chmod +x

# Set proper permissions for configuration files
chmod 600 .env* 2>/dev/null || true

# Set directory permissions
chmod 755 threat-intel/
chmod 755 web/
chmod 755 docs/ 2>/dev/null || true

echo "✅ Permissions set successfully!"
echo ""
echo "📋 Files made executable:"
echo "   • *.sh scripts"
echo "   • Python files with shebangs"
echo ""
echo "🔒 Secure permissions applied to:"
echo "   • .env files (600)"
echo "   • Directories (755)"
echo ""
echo "🚀 Ready to run! Try:"
echo "   ./start_system.sh"