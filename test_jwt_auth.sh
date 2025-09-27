#!/bin/bash

# JWT Honeypot Threat Intelligence System
# Automated Testing Script
# Author: [REDACTED]

set -e

API_BASE="http://localhost:8080"
TEST_PASSED=0
TEST_FAILED=0

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration - UPDATE THESE WITH YOUR ACTUAL CREDENTIALS
ADMIN_USER="admin"  # UPDATE THIS
ADMIN_PASS="CONFIGURE_PASSWORD"  # UPDATE THIS
ANALYST_USER="analyst"  # UPDATE THIS
ANALYST_PASS="CONFIGURE_PASSWORD"  # UPDATE THIS

echo -e "${BLUE}🔐 JWT Honeypot Threat Intelligence System${NC}"
echo -e "${BLUE}===========================================${NC}"
echo ""

# Check if credentials are configured
if [[ "$ADMIN_PASS" == "CONFIGURE_PASSWORD" || "$ANALYST_PASS" == "CONFIGURE_PASSWORD" ]]; then
    echo -e "${RED}❌ CONFIGURATION REQUIRED${NC}"
    echo ""
    echo "Please update credentials in this test script:"
    echo "1. Edit test_jwt_auth.sh"
    echo "2. Update ADMIN_USER, ADMIN_PASS, ANALYST_USER, ANALYST_PASS"
    echo "3. Make sure these match your configured credentials in jwt_auth.py"
    echo ""
    echo "Or set environment variables:"
    echo "export ADMIN_USER=your_admin_username"
    echo "export ADMIN_PASS=your_admin_password"
    echo "export ANALYST_USER=your_analyst_username"
    echo "export ANALYST_PASS=your_analyst_password"
    echo ""
    exit 1
fi

# Use environment variables if set
ADMIN_USER=${ADMIN_USER:-$ADMIN_USER}
ADMIN_PASS=${ADMIN_PASS:-$ADMIN_PASS}
ANALYST_USER=${ANALYST_USER:-$ANALYST_USER}
ANALYST_PASS=${ANALYST_PASS:-$ANALYST_PASS}

print_test_header() {
    echo -e "${BLUE}Testing: $1${NC}"
}

print_success() {
    echo -e "${GREEN}✅ PASS: $1${NC}"
    ((TEST_PASSED++))
}

print_failure() {
    echo -e "${RED}❌ FAIL: $1${NC}"
    ((TEST_FAILED++))
}

print_warning() {
    echo -e "${YELLOW}⚠️  WARNING: $1${NC}"
}

# Test 1: Health Check
print_test_header "Health Check (No Authentication)"
HEALTH_RESPONSE=$(curl -s -w "%{http_code}" "$API_BASE/health" -o /tmp/health.json)
if [ "$HEALTH_RESPONSE" = "200" ]; then
    print_success "Health check endpoint accessible"
else
    print_failure "Health check failed (HTTP $HEALTH_RESPONSE)"
fi

# Test 2: Protected endpoint without auth
print_test_header "Protected Endpoint Without Authentication"
PROTECTED_RESPONSE=$(curl -s -w "%{http_code}" "$API_BASE/api/stats" -o /dev/null)
if [ "$PROTECTED_RESPONSE" = "401" ]; then
    print_success "Protected endpoint correctly returns 401"
else
    print_failure "Protected endpoint should return 401, got $PROTECTED_RESPONSE"
fi

# Test 3: Admin Login
print_test_header "Admin Login"
ADMIN_LOGIN_RESPONSE=$(curl -s -w "%{http_code}" \
    -X POST "$API_BASE/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\": \"$ADMIN_USER\", \"password\": \"$ADMIN_PASS\"}" \
    -o /tmp/admin_login.json)

if [ "$ADMIN_LOGIN_RESPONSE" = "200" ]; then
    ADMIN_TOKEN=$(cat /tmp/admin_login.json | python3 -c "import sys, json; print(json.load(sys.stdin)['token'])" 2>/dev/null || echo "")
    if [ -n "$ADMIN_TOKEN" ]; then
        print_success "Admin login successful, token received"
    else
        print_failure "Admin login response missing token"
    fi
else
    print_failure "Admin login failed (HTTP $ADMIN_LOGIN_RESPONSE)"
    ADMIN_TOKEN=""
fi

# Test 4: Analyst Login
print_test_header "Analyst Login"
ANALYST_LOGIN_RESPONSE=$(curl -s -w "%{http_code}" \
    -X POST "$API_BASE/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\": \"$ANALYST_USER\", \"password\": \"$ANALYST_PASS\"}" \
    -o /tmp/analyst_login.json)

if [ "$ANALYST_LOGIN_RESPONSE" = "200" ]; then
    ANALYST_TOKEN=$(cat /tmp/analyst_login.json | python3 -c "import sys, json; print(json.load(sys.stdin)['token'])" 2>/dev/null || echo "")
    if [ -n "$ANALYST_TOKEN" ]; then
        print_success "Analyst login successful, token received"
    else
        print_failure "Analyst login response missing token"
    fi
else
    print_failure "Analyst login failed (HTTP $ANALYST_LOGIN_RESPONSE)"
    ANALYST_TOKEN=""
fi

# Test 5: Admin access to stats
if [ -n "$ADMIN_TOKEN" ]; then
    print_test_header "Admin Access to Stats"
    ADMIN_STATS_RESPONSE=$(curl -s -w "%{http_code}" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        "$API_BASE/api/stats" \
        -o /tmp/admin_stats.json)
    
    if [ "$ADMIN_STATS_RESPONSE" = "200" ]; then
        print_success "Admin can access stats endpoint"
    else
        print_failure "Admin stats access failed (HTTP $ADMIN_STATS_RESPONSE)"
    fi
fi

# Test 6: Admin user management
if [ -n "$ADMIN_TOKEN" ]; then
    print_test_header "Admin User Management"
    ADMIN_USERS_RESPONSE=$(curl -s -w "%{http_code}" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        "$API_BASE/api/auth/users" \
        -o /tmp/admin_users.json)
    
    if [ "$ADMIN_USERS_RESPONSE" = "200" ]; then
        print_success "Admin can access user management"
    else
        print_failure "Admin user management failed (HTTP $ADMIN_USERS_RESPONSE)"
    fi
fi

# Test 7: Analyst denied admin access
if [ -n "$ANALYST_TOKEN" ]; then
    print_test_header "Analyst Denied Admin Access"
    ANALYST_ADMIN_RESPONSE=$(curl -s -w "%{http_code}" \
        -H "Authorization: Bearer $ANALYST_TOKEN" \
        "$API_BASE/api/auth/users" \
        -o /dev/null)
    
    if [ "$ANALYST_ADMIN_RESPONSE" = "403" ]; then
        print_success "Analyst correctly denied admin access (403)"
    else
        print_failure "Analyst should be denied admin access, got $ANALYST_ADMIN_RESPONSE"
    fi
fi

# Test 8: Analyst access to stats
if [ -n "$ANALYST_TOKEN" ]; then
    print_test_header "Analyst Access to Stats"
    ANALYST_STATS_RESPONSE=$(curl -s -w "%{http_code}" \
        -H "Authorization: Bearer $ANALYST_TOKEN" \
        "$API_BASE/api/stats" \
        -o /tmp/analyst_stats.json)
    
    if [ "$ANALYST_STATS_RESPONSE" = "200" ]; then
        print_success "Analyst can access stats endpoint"
    else
        print_failure "Analyst stats access failed (HTTP $ANALYST_STATS_RESPONSE)"
    fi
fi

# Test 9: Invalid token rejection
print_test_header "Invalid Token Rejection"
INVALID_TOKEN_RESPONSE=$(curl -s -w "%{http_code}" \
    -H "Authorization: Bearer invalid.token.here" \
    "$API_BASE/api/stats" \
    -o /dev/null)

if [ "$INVALID_TOKEN_RESPONSE" = "401" ]; then
    print_success "Invalid token correctly rejected (401)"
else
    print_failure "Invalid token should return 401, got $INVALID_TOKEN_RESPONSE"
fi

# Test 10: Token verification
if [ -n "$ADMIN_TOKEN" ]; then
    print_test_header "Token Verification"
    TOKEN_VERIFY_RESPONSE=$(curl -s -w "%{http_code}" \
        -X POST "$API_BASE/api/auth/verify" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -o /tmp/token_verify.json)
    
    if [ "$TOKEN_VERIFY_RESPONSE" = "200" ]; then
        print_success "Token verification successful"
    else
        print_failure "Token verification failed (HTTP $TOKEN_VERIFY_RESPONSE)"
    fi
fi

# Clean up temporary files
rm -f /tmp/health.json /tmp/admin_login.json /tmp/analyst_login.json
rm -f /tmp/admin_stats.json /tmp/analyst_stats.json /tmp/admin_users.json
rm -f /tmp/token_verify.json

# Final results
echo ""
echo -e "${BLUE}=========================================${NC}"
echo -e "${BLUE}TEST RESULTS${NC}"
echo -e "${BLUE}=========================================${NC}"
echo -e "Tests Passed: ${GREEN}$TEST_PASSED${NC}"
echo -e "Tests Failed: ${RED}$TEST_FAILED${NC}"

TOTAL_TESTS=$((TEST_PASSED + TEST_FAILED))
if [ $TOTAL_TESTS -gt 0 ]; then
    SUCCESS_RATE=$((TEST_PASSED * 100 / TOTAL_TESTS))
    echo -e "Success Rate: ${GREEN}$SUCCESS_RATE%${NC}"
fi

if [ $TEST_FAILED -eq 0 ]; then
    echo ""
    echo -e "${GREEN}🎉 All tests passed! JWT authentication system is working correctly.${NC}"
    exit 0
else
    echo ""
    echo -e "${RED}⚠️  Some tests failed. Please check the configuration and try again.${NC}"
    echo ""
    echo -e "${YELLOW}Common issues:${NC}"
    echo "1. API service not running (run: ./start_system.sh)"
    echo "2. Credentials not configured properly"
    echo "3. JWT secret key mismatch"
    echo "4. Network connectivity issues"
    exit 1
fi