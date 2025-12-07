import socket
from urllib.parse import urlparse

import requests
from config import Config

class AbuseIpDbAPI:
    URL = 'https://api.abuseipdb.com/api/v2/check'

    def __init__(self):
        Config.validate()
        self.api_key = Config.ABUSEIPDB_API_KEY
        self.headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }

    def check_ip(self, ip_address: str):
        querystring = {
            "ipAddress": ip_address,
            "maxAgeInDays": 90
        }

        response = requests.request(method='GET', url=self.URL, headers=self.headers, params=querystring)
        data = response.json()
        return self._parse_response(data)

    def check_domain(self, domain: str) -> dict:
        try:
            # resolve domain to ip address
            ip_address = socket.gethostbyname(domain)

            result = self.check_ip(ip_address)

            result['original_domain'] = domain

            return result

        except socket.gaierror:
            return {
                'source': 'AbuseIPDB',
                'error': f'Could not resolve domain: {domain}',
                'original_domain': domain
            }
        except Exception as e:
            return {
                'source': 'AbuseIPDB',
                'error': str(e),
                'original_domain': domain
            }

    @staticmethod
    def _parse_response(data: dict) -> dict:
        abuse_data = data['data']

        return {
            'source': 'AbuseIPDB',
            'type': 'ip',
            'ip': abuse_data['ipAddress'],
            'abuse_confidence_score': abuse_data['abuseConfidenceScore'],
            'total_reports': abuse_data['totalReports'],
            'country': abuse_data.get('countryCode'),
            'isp': abuse_data.get('isp', 'Unknown'),
            'is_whitelisted': abuse_data['isWhitelisted'],
            'threat_level': abuse_data['abuseConfidenceScore'],
            'last_reported': abuse_data.get('lastReportedAt')
        }