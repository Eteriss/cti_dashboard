import requests
from config import Config
from utils.threat_analyzer import get_threat_level


class VirusTotalAPI:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self):
        Config.validate()
        self.api_key = Config.VIRUSTOTAL_API_KEY
        self.headers = {
            "accept": "application/json",
            "x-apikey": self.api_key
        }

    def get_ip_info(self, ip_address: str) -> dict:
        try:
            url = f"{self.BASE_URL}/ip_addresses/{ip_address}"
            response = requests.get(url, headers=self.headers)
            response.raise_for_status()
            return self._parse_ip_response(response.json())
        except:
            return {}


    def get_domain_info(self, domain: str) -> dict:
        try:
            url = f"{self.BASE_URL}/domains/{domain}"
            response = requests.get(url, headers=self.headers)
            response.raise_for_status()
            return self._parse_domain_response(response.json())
        except:
            return {}

    def get_url_info(self, url: str) -> dict:
        try:
            url = f"{self.BASE_URL}/urls/{url}"
            response = requests.get(url, headers=self.headers)
            response.raise_for_status()
            return self._parse_url_response(response.json())
        except:
            return {}

    def get_file_info(self, file_hash: str) -> dict:
        try:
            url = f"{self.BASE_URL}/files/{file_hash}"
            response = requests.get(url, headers=self.headers)
            response.raise_for_status()
            return self._parse_file_response(response.json())
        except:
            return {}

    @staticmethod
    def _parse_ip_response(data: dict) -> dict:
        attrs = data['data']['attributes']
        stats = attrs['last_analysis_stats']

        return {
            'type': 'ip',
            'ip': data['data']['id'],
            'detection_ratio': f"{stats['malicious'] + stats['suspicious']}/{sum(stats.values())}",
            'threat_level': get_threat_level(stats['malicious'], stats['suspicious']),
            'reputation': attrs['reputation'],
            'country': attrs['country'],
            'as_owner': attrs.get('as_owner', 'Unknown'),
            'asn': attrs.get('asn'),
            'flagged_engines': [
                {'name': engine, 'result': details['result']}
                for engine, details in attrs['last_analysis_results'].items()
                if details['category'] in ['malicious', 'suspicious']
            ],
            'stats': stats,
            'last_analysis': attrs['last_analysis_date']
        }

    @staticmethod
    def _parse_url_response(data: dict) -> dict:
        attrs = data['data']['attributes']
        stats = attrs['last_analysis_stats']

        return {
            'type': 'url',
            'indicator': attrs.get('url'),
            'detection_ratio': f"{stats['malicious'] + stats['suspicious']}/{sum(stats.values())}",
            'threat_level': get_threat_level(stats['malicious'], stats['suspicious']),
            'title': attrs.get('title', 'N/A'),
            'categories': attrs.get('categories', {}),
            'final_url': attrs.get('last_final_url'),
            'stats': stats
        }

    @staticmethod
    def _parse_file_response(data: dict) -> dict:
        attrs = data['data']['attributes']
        stats = attrs['last_analysis_stats']

        return {
            'type': 'file',
            'indicator': data['data']['id'],
            'detection_ratio': f"{stats['malicious'] + stats['suspicious']}/{sum(stats.values())}",
            'threat_level': get_threat_level(stats['malicious'], stats['suspicious']),
            'file_name': attrs.get('meaningful_name', 'Unknown'),
            'file_type': attrs.get('type_description'),
            'file_size': attrs.get('size'),
            'md5': attrs.get('md5'),
            'sha256': attrs.get('sha256'),
            'stats': stats
        }

    @staticmethod
    def _parse_domain_response(data: dict) -> dict:
        attrs = data['data']['attributes']
        stats = attrs['last_analysis_stats']

        return {
            'type': 'domain',
            'indicator': data['data']['id'],
            'detection_ratio': f"{stats['malicious'] + stats['suspicious']}/{sum(stats.values())}",
            'threat_level': get_threat_level(stats['malicious'], stats['suspicious']),
            'categories': attrs.get('categories', {}),
            'registrar': attrs.get('registrar'),
            'creation_date': attrs.get('creation_date'),
            'stats': stats
        }