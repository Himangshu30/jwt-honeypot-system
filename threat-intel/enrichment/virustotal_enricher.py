#!/usr/bin/env python3
"""
VirusTotal Threat Intelligence Enricher
Enriches IOCs using VirusTotal API

Author: [REDACTED]
"""

import time
import requests
import logging
from datetime import datetime
from typing import Dict, Optional

logger = logging.getLogger(__name__)

class VirusTotalEnricher:
    """VirusTotal API client for threat intelligence enrichment"""
    
    def __init__(self, api_key: str):
        """Initialize VirusTotal enricher
        
        Args:
            api_key: VirusTotal API key (get from https://www.virustotal.com/gui/my-apikey)
        """
        self.api_key = api_key or "YOUR_VIRUSTOTAL_API_KEY_HERE"
        self.base_url = "https://www.virustotal.com/vtapi/v2"
        self.session = requests.Session()
        self.session.headers.update({
            'apikey': self.api_key,
            'User-Agent': 'HoneypotThreatIntel/1.0'
        })
        
        # Rate limiting (4 requests per minute for free API)
        self.rate_limit_delay = 15  # seconds between requests
        self.last_request_time = 0
        
        if self.api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE":
            logger.warning("VirusTotal API key not configured - using placeholder")
        else:
            logger.info("VirusTotal enricher initialized")
    
    def _make_request(self, url: str, params: Dict = None) -> Optional[Dict]:
        """Make rate-limited request to VirusTotal API"""
        try:
            # Check if API key is configured
            if self.api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE":
                return {
                    'error': 'API key not configured',
                    'message': 'Please configure your VirusTotal API key in the .env file'
                }
            
            # Rate limiting
            current_time = time.time()
            time_since_last = current_time - self.last_request_time
            if time_since_last < self.rate_limit_delay:
                sleep_time = self.rate_limit_delay - time_since_last
                logger.debug(f"Rate limiting: sleeping for {sleep_time:.2f} seconds")
                time.sleep(sleep_time)
            
            response = self.session.get(url, params=params, timeout=30)
            self.last_request_time = time.time()
            
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 204:
                logger.warning("VirusTotal API rate limit exceeded")
                return None
            elif response.status_code == 403:
                logger.error("VirusTotal API access forbidden - check API key")
                return None
            else:
                logger.error(f"VirusTotal API error: {response.status_code}")
                return None
                
        except requests.RequestException as e:
            logger.error(f"VirusTotal API request failed: {e}")
            return None
    
    def enrich_hash(self, file_hash: str) -> Dict:
        """Enrich file hash with VirusTotal data"""
        try:
            logger.debug(f"Enriching hash: {file_hash}")
            
            url = f"{self.base_url}/file/report"
            params = {'resource': file_hash}
            
            response_data = self._make_request(url, params)
            
            if not response_data:
                return {'error': 'API request failed'}
            
            if 'error' in response_data:
                return response_data
            
            if response_data.get('response_code') == 0:
                return {'status': 'not_found', 'message': 'Hash not found in VirusTotal'}
            
            # Extract relevant information
            enriched = {
                'scan_id': response_data.get('scan_id'),
                'sha256': response_data.get('sha256'),
                'md5': response_data.get('md5'),
                'sha1': response_data.get('sha1'),
                'positives': response_data.get('positives', 0),
                'total': response_data.get('total', 0),
                'scan_date': response_data.get('scan_date'),
                'permalink': response_data.get('permalink'),
                'detection_ratio': f"{response_data.get('positives', 0)}/{response_data.get('total', 0)}",
                'malicious': response_data.get('positives', 0) > 0,
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Extract antivirus detections
            scans = response_data.get('scans', {})
            detections = []
            for av_name, scan_result in scans.items():
                if scan_result.get('detected'):
                    detections.append({
                        'antivirus': av_name,
                        'result': scan_result.get('result'),
                        'version': scan_result.get('version'),
                        'update': scan_result.get('update')
                    })
            
            enriched['detections'] = detections
            
            logger.debug(f"Hash enrichment completed: {enriched['detection_ratio']}")
            return enriched
            
        except Exception as e:
            logger.error(f"Error enriching hash {file_hash}: {e}")
            return {'error': str(e)}
    
    def enrich_domain(self, domain: str) -> Dict:
        """Enrich domain with VirusTotal data"""
        try:
            logger.debug(f"Enriching domain: {domain}")
            
            url = f"{self.base_url}/domain/report"
            params = {'domain': domain}
            
            response_data = self._make_request(url, params)
            
            if not response_data:
                return {'error': 'API request failed'}
            
            if 'error' in response_data:
                return response_data
            
            if response_data.get('response_code') == 0:
                return {'status': 'not_found', 'message': 'Domain not found in VirusTotal'}
            
            # Extract relevant information
            enriched = {
                'domain': domain,
                'categories': response_data.get('categories', []),
                'subdomains': response_data.get('subdomains', []),
                'resolutions': response_data.get('resolutions', []),
                'detected_urls': response_data.get('detected_urls', []),
                'detected_downloaded_samples': response_data.get('detected_downloaded_samples', []),
                'detected_communicating_samples': response_data.get('detected_communicating_samples', []),
                'whois': response_data.get('whois'),
                'whois_timestamp': response_data.get('whois_timestamp'),
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Calculate risk metrics
            enriched['malicious_urls_count'] = len(response_data.get('detected_urls', []))
            enriched['malicious_samples_count'] = len(response_data.get('detected_downloaded_samples', []))
            enriched['communicating_samples_count'] = len(response_data.get('detected_communicating_samples', []))
            
            # Determine if domain is malicious
            enriched['malicious'] = (
                enriched['malicious_urls_count'] > 0 or 
                enriched['malicious_samples_count'] > 0
            )
            
            logger.debug(f"Domain enrichment completed: {enriched['malicious']}")
            return enriched
            
        except Exception as e:
            logger.error(f"Error enriching domain {domain}: {e}")
            return {'error': str(e)}
    
    def enrich_ip(self, ip_address: str) -> Dict:
        """Enrich IP address with VirusTotal data"""
        try:
            logger.debug(f"Enriching IP: {ip_address}")
            
            url = f"{self.base_url}/ip-address/report"
            params = {'ip': ip_address}
            
            response_data = self._make_request(url, params)
            
            if not response_data:
                return {'error': 'API request failed'}
            
            if 'error' in response_data:
                return response_data
            
            if response_data.get('response_code') == 0:
                return {'status': 'not_found', 'message': 'IP not found in VirusTotal'}
            
            # Extract relevant information
            enriched = {
                'ip': ip_address,
                'asn': response_data.get('asn'),
                'as_owner': response_data.get('as_owner'),
                'country': response_data.get('country'),
                'resolutions': response_data.get('resolutions', []),
                'detected_urls': response_data.get('detected_urls', []),
                'detected_downloaded_samples': response_data.get('detected_downloaded_samples', []),
                'detected_communicating_samples': response_data.get('detected_communicating_samples', []),
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Calculate risk metrics
            enriched['malicious_urls_count'] = len(response_data.get('detected_urls', []))
            enriched['malicious_samples_count'] = len(response_data.get('detected_downloaded_samples', []))
            enriched['communicating_samples_count'] = len(response_data.get('detected_communicating_samples', []))
            
            # Determine if IP is malicious
            enriched['malicious'] = (
                enriched['malicious_urls_count'] > 0 or 
                enriched['malicious_samples_count'] > 0
            )
            
            logger.debug(f"IP enrichment completed: {enriched['malicious']}")
            return enriched
            
        except Exception as e:
            logger.error(f"Error enriching IP {ip_address}: {e}")
            return {'error': str(e)}
    
    def get_status(self) -> Dict:
        """Get enricher status and health"""
        try:
            if self.api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE":
                return {
                    'service': 'virustotal',
                    'status': 'not_configured',
                    'api_key_configured': False,
                    'message': 'API key not configured',
                    'last_check': datetime.utcnow().isoformat(),
                    'rate_limit_delay': self.rate_limit_delay
                }
            
            # Test API connectivity with a simple request
            test_hash = "d41d8cd98f00b204e9800998ecf8427e"  # Empty file MD5
            test_result = self.enrich_hash(test_hash)
            
            if 'error' not in test_result:
                status = 'healthy'
            else:
                status = 'unhealthy'
            
            return {
                'service': 'virustotal',
                'status': status,
                'api_key_configured': bool(self.api_key and self.api_key != "YOUR_VIRUSTOTAL_API_KEY_HERE"),
                'last_check': datetime.utcnow().isoformat(),
                'rate_limit_delay': self.rate_limit_delay
            }
            
        except Exception as e:
            logger.error(f"Error getting VirusTotal status: {e}")
            return {
                'service': 'virustotal',
                'status': 'error',
                'error': str(e),
                'last_check': datetime.utcnow().isoformat()
            }