#!/usr/bin/env python3
"""
Threat Intelligence Enricher for Honeypot System
Main application entry point

Author: [REDACTED]
Description: Central service for enriching IOCs with threat intelligence data
"""

import os
import sys
import time
import json
import logging
import threading
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
import schedule

# Import authentication
from auth import auth_bp, require_auth, require_admin, require_analyst

# Import custom modules
from enrichment.virustotal_enricher import VirusTotalEnricher
from enrichment.abuseipdb_enricher import AbuseIPDBEnricher
from enrichment.otx_enricher import OTXEnricher
from data_processor import DataProcessor
from ioc_extractor import IOCExtractor
from elasticsearch_client import ElasticsearchClient

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/data/logs/enricher.log'),
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)

class ThreatIntelligenceEnricher:
    """Main threat intelligence enrichment service"""
    
    def __init__(self):
        """Initialize the enricher service"""
        self.app = Flask(__name__)
        
        # Enable CORS for API access
        CORS(self.app)
        
        # Register authentication blueprint
        self.app.register_blueprint(auth_bp)
        
        self.setup_routes()
        
        # Initialize components
        self.es_client = ElasticsearchClient()
        self.ioc_extractor = IOCExtractor()
        self.data_processor = DataProcessor()
        
        # Initialize threat intelligence sources
        self.vt_enricher = VirusTotalEnricher(
            api_key=os.getenv('VIRUSTOTAL_API_KEY')
        )
        self.abuseipdb_enricher = AbuseIPDBEnricher(
            api_key=os.getenv('ABUSEIPDB_API_KEY')
        )
        self.otx_enricher = OTXEnricher(
            api_key=os.getenv('OTX_API_KEY')
        )
        
        # Configuration
        self.enrichment_interval = int(os.getenv('ENRICHMENT_INTERVAL', '300'))  # 5 minutes
        self.batch_size = int(os.getenv('BATCH_SIZE', '100'))
        
        logger.info("Threat Intelligence Enricher initialized")
    
    def setup_routes(self):
        """Set up Flask API routes"""
        
        @self.app.route('/health', methods=['GET'])
        def health_check():
            """Health check endpoint (public access)"""
            return jsonify({
                'status': 'healthy',
                'timestamp': datetime.utcnow().isoformat(),
                'version': '1.0.0',
                'authentication': 'JWT enabled',
                'endpoints': {
                    'auth': '/api/auth/*',
                    'enrich': '/api/enrich',
                    'stats': '/api/stats'
                }
            })
        
        @self.app.route('/api/admin/cleanup', methods=['POST'])
        @require_admin()
        def manual_cleanup():
            """Manual cleanup endpoint (admin only)"""
            try:
                cutoff_days = request.json.get('days', 30) if request.json else 30
                cutoff_date = datetime.utcnow() - timedelta(days=cutoff_days)
                
                self.es_client.cleanup_old_data(cutoff_date)
                
                return jsonify({
                    'message': 'Cleanup completed successfully',
                    'cutoff_date': cutoff_date.isoformat(),
                    'days': cutoff_days
                }), 200
            except Exception as e:
                logger.error(f"Manual cleanup error: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/admin/users/<username>/enrichment-stats', methods=['GET'])
        @require_admin()
        def get_user_enrichment_stats(username):
            """Get enrichment statistics for a specific user (admin only)"""
            try:
                # This would require implementing user tracking in enrichment
                # For now, return general stats
                stats = self.get_enrichment_stats()
                return jsonify({
                    'user': username,
                    'stats': stats
                }), 200
            except Exception as e:
                logger.error(f"User stats error: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/enrich', methods=['POST'])
        @require_analyst()
        def enrich_iocs():
            """Manual IOC enrichment endpoint (requires analyst role)"""
            try:
                data = request.get_json()
                iocs = data.get('iocs', [])
                
                if not iocs:
                    return jsonify({'error': 'No IOCs provided'}), 400
                
                results = []
                for ioc in iocs:
                    enriched = self.enrich_single_ioc(ioc)
                    results.append(enriched)
                
                return jsonify({
                    'status': 'success',
                    'enriched_iocs': results,
                    'count': len(results)
                })
            
            except Exception as e:
                logger.error(f"Error in manual enrichment: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/stats', methods=['GET'])
        @require_analyst()
        def get_stats():
            """Get enrichment statistics (requires analyst role)"""
            try:
                stats = self.get_enrichment_stats()
                return jsonify(stats)
            except Exception as e:
                logger.error(f"Error getting stats: {e}")
                return jsonify({'error': str(e)}), 500
    
    def enrich_single_ioc(self, ioc_data):
        """Enrich a single IOC with threat intelligence"""
        try:
            ioc_type = ioc_data.get('type')
            ioc_value = ioc_data.get('value')
            
            enriched_data = {
                'original': ioc_data,
                'enrichment_timestamp': datetime.utcnow().isoformat(),
                'sources': {}
            }
            
            # Enrich based on IOC type
            if ioc_type == 'ip':
                enriched_data['sources']['abuseipdb'] = self.abuseipdb_enricher.enrich_ip(ioc_value)
                enriched_data['sources']['otx'] = self.otx_enricher.enrich_ip(ioc_value)
                
            elif ioc_type == 'hash':
                enriched_data['sources']['virustotal'] = self.vt_enricher.enrich_hash(ioc_value)
                enriched_data['sources']['otx'] = self.otx_enricher.enrich_hash(ioc_value)
                
            elif ioc_type == 'domain':
                enriched_data['sources']['virustotal'] = self.vt_enricher.enrich_domain(ioc_value)
                enriched_data['sources']['otx'] = self.otx_enricher.enrich_domain(ioc_value)
            
            # Calculate threat score
            enriched_data['threat_score'] = self.calculate_threat_score(enriched_data)
            
            # Store enriched data
            self.store_enriched_ioc(enriched_data)
            
            return enriched_data
            
        except Exception as e:
            logger.error(f"Error enriching IOC {ioc_data}: {e}")
            return {'error': str(e), 'original': ioc_data}
    
    def calculate_threat_score(self, enriched_data):
        """Calculate a threat score based on enrichment data"""
        score = 0
        
        # VirusTotal scoring
        vt_data = enriched_data['sources'].get('virustotal', {})
        if vt_data.get('positives', 0) > 0:
            score += min(vt_data.get('positives', 0) * 2, 20)
        
        # AbuseIPDB scoring
        abuse_data = enriched_data['sources'].get('abuseipdb', {})
        if abuse_data.get('abuseConfidencePercentage', 0) > 0:
            score += abuse_data.get('abuseConfidencePercentage', 0) / 10
        
        # OTX scoring
        otx_data = enriched_data['sources'].get('otx', {})
        if otx_data.get('pulse_count', 0) > 0:
            score += min(otx_data.get('pulse_count', 0), 10)
        
        return min(score, 100)  # Cap at 100
    
    def store_enriched_ioc(self, enriched_data):
        """Store enriched IOC data in Elasticsearch"""
        try:
            index_name = f"threat-intel-enriched-{datetime.utcnow().strftime('%Y.%m.%d')}"
            self.es_client.index_document(index_name, enriched_data)
            logger.debug(f"Stored enriched IOC in {index_name}")
        except Exception as e:
            logger.error(f"Error storing enriched IOC: {e}")
    
    def run_scheduled_enrichment(self):
        """Run scheduled enrichment of new IOCs"""
        try:
            logger.info("Starting scheduled IOC enrichment")
            
            # Get new IOCs from honeypot logs
            new_iocs = self.extract_new_iocs()
            
            if not new_iocs:
                logger.info("No new IOCs to process")
                return
            
            logger.info(f"Processing {len(new_iocs)} new IOCs")
            
            # Process in batches
            for i in range(0, len(new_iocs), self.batch_size):
                batch = new_iocs[i:i + self.batch_size]
                self.process_ioc_batch(batch)
                
                # Rate limiting
                time.sleep(2)
            
            logger.info("Scheduled enrichment completed")
            
        except Exception as e:
            logger.error(f"Error in scheduled enrichment: {e}")
    
    def extract_new_iocs(self):
        """Extract new IOCs from recent honeypot logs"""
        try:
            # Get logs from the last enrichment interval
            since = datetime.utcnow() - timedelta(seconds=self.enrichment_interval)
            
            # Query honeypot logs
            logs = self.es_client.search_logs(since)
            
            # Extract IOCs
            iocs = []
            for log in logs:
                extracted = self.ioc_extractor.extract_iocs(log)
                iocs.extend(extracted)
            
            # Remove duplicates and already processed IOCs
            unique_iocs = self.deduplicate_iocs(iocs)
            
            return unique_iocs
            
        except Exception as e:
            logger.error(f"Error extracting IOCs: {e}")
            return []
    
    def deduplicate_iocs(self, iocs):
        """Remove duplicate IOCs and those already processed"""
        seen = set()
        unique = []
        
        for ioc in iocs:
            ioc_key = f"{ioc['type']}:{ioc['value']}"
            if ioc_key not in seen:
                seen.add(ioc_key)
                
                # Check if already processed recently
                if not self.es_client.ioc_recently_processed(ioc):
                    unique.append(ioc)
        
        return unique
    
    def process_ioc_batch(self, iocs):
        """Process a batch of IOCs"""
        for ioc in iocs:
            try:
                self.enrich_single_ioc(ioc)
            except Exception as e:
                logger.error(f"Error processing IOC {ioc}: {e}")
    
    def get_enrichment_stats(self):
        """Get enrichment statistics"""
        try:
            stats = {
                'total_processed_today': self.es_client.count_processed_today(),
                'high_risk_iocs_today': self.es_client.count_high_risk_today(),
                'sources_status': {
                    'virustotal': self.vt_enricher.get_status(),
                    'abuseipdb': self.abuseipdb_enricher.get_status(),
                    'otx': self.otx_enricher.get_status()
                },
                'last_enrichment': self.get_last_enrichment_time()
            }
            return stats
        except Exception as e:
            logger.error(f"Error getting stats: {e}")
            return {}
    
    def get_last_enrichment_time(self):
        """Get the timestamp of the last enrichment run"""
        try:
            return self.es_client.get_latest_enrichment_timestamp()
        except Exception as e:
            logger.error(f"Error getting last enrichment time: {e}")
            return None
    
    def schedule_jobs(self):
        """Schedule periodic enrichment jobs"""
        schedule.every(self.enrichment_interval).seconds.do(self.run_scheduled_enrichment)
        
        # Daily cleanup job
        schedule.every().day.at("02:00").do(self.cleanup_old_data)
        
        logger.info("Scheduled jobs configured")
    
    def cleanup_old_data(self):
        """Clean up old enrichment data"""
        try:
            logger.info("Running daily cleanup")
            cutoff_date = datetime.utcnow() - timedelta(days=30)
            self.es_client.cleanup_old_data(cutoff_date)
            logger.info("Daily cleanup completed")
        except Exception as e:
            logger.error(f"Error in daily cleanup: {e}")
    
    def run_scheduler(self):
        """Run the background scheduler"""
        while True:
            schedule.run_pending()
            time.sleep(60)  # Check every minute
    
    def start(self):
        """Start the enricher service"""
        logger.info("Starting Threat Intelligence Enricher")
        
        # Schedule jobs
        self.schedule_jobs()
        
        # Start scheduler in background thread
        scheduler_thread = threading.Thread(target=self.run_scheduler, daemon=True)
        scheduler_thread.start()
        
        # Start Flask API
        self.app.run(host='0.0.0.0', port=8080, debug=False)

def main():
    """Main entry point"""
    try:
        enricher = ThreatIntelligenceEnricher()
        enricher.start()
    except KeyboardInterrupt:
        logger.info("Shutting down Threat Intelligence Enricher")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()