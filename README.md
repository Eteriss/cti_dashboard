# Live Cyber Threat Intelligence Dashboard

A comprehensive threat intelligence dashboard that aggregates data from multiple security vendors to provide real-time analysis of Indicators of Compromise (IoCs).

## Overview

This tool queries multiple threat intelligence sources (VirusTotal, AbuseIPDB, and Shodan) to provide a unified view of potential security threats. It supports analysis of IP addresses, domains, URLs, and file hashes.

## Features

- Multi-vendor threat intelligence aggregation
- Support for multiple indicator types (IP, domain, URL, hash)
- Interactive web dashboard built with Streamlit
- Command-line interface for quick lookups
- Visual threat level indicators and detection gauges
- Detailed service and vulnerability information
- Export functionality for analysis results

## Supported Indicators

- **IP Addresses**: IPv4 and IPv6
- **Domains**: FQDN lookups
- **URLs**: Full URL analysis with domain resolution
- **File Hashes**: MD5, SHA1, SHA256

## Supported Threat Intelligence Sources

### VirusTotal
- Comprehensive malware and URL analysis
- Detection ratios from 90+ security vendors
- Reputation scoring
- Historical data

### AbuseIPDB
- IP reputation and abuse confidence scoring
- Report history and statistics
- ISP and geolocation information
- Automatically resolves domains and URLs to IPs

### Shodan
- Open port and service detection
- Vulnerability identification (CVEs)
- Banner grabbing and service fingerprinting
- Geolocation and network information

## Project Structure
```
cti_dashboard/
├── .env                    # API keys
├── .gitignore
├── requirements.txt
├── README.md
├── config.py              # Configuration management
├── utils/
│   ├── __init__.py
│   ├── artifact_detector.py   # IoC type detection
│   └── threat_analyzer.py     # Threat level calculation
├── api/
│   ├── __init__.py
│   ├── virustotal.py      # VirusTotal API client
│   ├── abuseipdb.py       # AbuseIPDB API client
│   └── shodan.py          # Shodan API client
└── dashboard/
    ├── __init__.py
    └── app.py             # Streamlit dashboard
```

## Usage

### Web Dashboard

Run the Streamlit dashboard:
```bash
streamlit run dashboard/app.py
```

The dashboard will open in your default browser at `http://localhost:8501`

## Disclaimer

This tool is for educational and research purposes. Users are responsible for ensuring their use complies with applicable laws and regulations. The authors are not responsible for misuse of this tool.