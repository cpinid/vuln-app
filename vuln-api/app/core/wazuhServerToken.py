import os

from time import time

WAZUH_TOKEN_TTL = int(os.getenv("WAZUH_TOKEN_TTL", "300"))


class WazuhServerToken:
    """Token de sesión del API de Wazuh (puerto 55000).

    Es una credencial opaca: la emite y la valida Wazuh. No se decodifica
    localmente porque su firma solo la puede verificar Wazuh.
    """

    def __init__(self, token: str):
        self.token = token
        self.obtained_at = int(time())

    def is_expired(self) -> bool:
        return int(time()) - self.obtained_at >= WAZUH_TOKEN_TTL
