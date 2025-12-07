def get_threat_level(malicious: int, suspicious: int) -> str:
    if malicious >= 5:
        return 'HIGH'
    elif malicious >= 2 or suspicious >= 5:
        return 'MEDIUM'
    elif malicious >= 1 or suspicious >= 1:
        return 'LOW'
    return 'CLEAN'