from typing import Literal
import ipaddress
from urllib.parse import urlparse

ArtifactType = Literal['ip', 'url', 'hash', 'domain']

def get_artifact_type(artifact: str) -> ArtifactType | None:
    try:
        ipaddress.ip_address(artifact)
        return 'ip'
    except ValueError:
        pass

    parsed = urlparse(artifact)
    if parsed.scheme in ['http', 'https']:
        return 'url'

    if len(artifact) in [32, 40, 64] and artifact.isalnum():
        return 'hash'

    if '.' in artifact and not artifact.startswith('.'):
        return 'domain'

    return None