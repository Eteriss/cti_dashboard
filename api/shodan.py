import shodan
from config import Config


class ShodanAPI:
    def __init__(self):
        Config.validate()
        self.api_key = Config.SHODAN_API_KEY
        self.api = shodan.Shodan(self.api_key)

    def get_ip_info(self, ip_address: str) -> dict:
        try:
            host = self.api.host(ip_address)
            return self._parse_response(host, ip_address)
        except shodan.APIError as e:
            print('Error: {}'.format(e))
            return {}

    def _parse_response(self, host: dict, ip_address: str) -> dict:
        services = []
        for item in host.get('data', []):
            service = {
                'port': item.get('port'),
                'transport': item.get('transport', 'tcp'),
                'product': item.get('product', 'Unknown'),
                'version': item.get('version', ''),
                'banner': item.get('data', '')[:200]  # truncate banner
            }
            services.append(service)

        # vulnerabilities (CVEs)
        all_vulns = []
        for item in host.get('data', []):
            vulns = item.get('vulns', {})
            all_vulns.extend(vulns.keys())

        # unique vulns
        unique_vulns = list(set(all_vulns))

        return {
            'source': 'Shodan',
            'type': 'ip',
            'ip': host.get('ip_str', ip_address),

            # location info
            'country': host.get('country_name'),
            'country_code': host.get('country_code'),
            'city': host.get('city'),
            'region': host.get('region_code'),
            'latitude': host.get('latitude'),
            'longitude': host.get('longitude'),

            # network info
            'organization': host.get('org', 'Unknown'),
            'isp': host.get('isp', 'Unknown'),
            'asn': host.get('asn', 'Unknown'),

            # host info
            'hostnames': host.get('hostnames', []),
            'domains': host.get('domains', []),
            'operating_system': host.get('os'),

            # security info
            'open_ports': host.get('ports', []),
            'num_open_ports': len(host.get('ports', [])),
            'services': services,
            'num_services': len(services),
            'vulnerabilities': unique_vulns,
            'num_vulnerabilities': len(unique_vulns),
            'threat_level': self._get_threat_level(unique_vulns, services),

            # tags
            'tags': host.get('tags', []),

            # last updated
            'last_update': host.get('last_update'),
        }

    @staticmethod
    def _get_threat_level(vulns: list, services: list) -> str:

        risky_ports = [21, 23, 445, 3389, 5900, 1433, 3306]  # FTP, Telnet, SMB, RDP, VNC, SQL

        exposed_risky = any(s['port'] in risky_ports for s in services)

        if len(vulns) >= 5:
            return 'HIGH'
        elif len(vulns) >= 2 or exposed_risky:
            return 'MEDIUM'
        elif len(vulns) >= 1 or len(services) > 10:
            return 'LOW'
        return 'CLEAN'
