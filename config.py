import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API')
    SHODAN_API_KEY = os.getenv('SHODAN_API')
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API')

    @classmethod
    def validate(cls):
        if not cls.VIRUSTOTAL_API_KEY:
            raise ValueError("VIRUSTOTAL_API key not found in .env")
        if not cls.ABUSEIPDB_API_KEY:
            raise ValueError("ABUSEIPDB_API key not found in .env")
        if not cls.SHODAN_API_KEY:
            raise ValueError("SHODAN_API key not found in .env")