# app/services/security.py
import re
import base64
from app.core.exceptions import InvalidNewPassword, DomainNotFound
from urllib.parse import urlparse, quote

#Valida la "fuerza" de la contrasena, se va armando el string que se enviara a mostrar
def validate_strong_password(password: str) -> None:
    errors = []
    if len(password) < 8:
        errors.append("mínimo 8 caracteres")
    if not re.search(r"[A-Z]", password):
        errors.append("al menos una letra mayúscula")
    if not re.search(r"[a-z]", password):
        errors.append("al menos una letra minúscula")
    if not re.search(r"\d", password):
        errors.append("al menos un número")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-]", password):
        errors.append("al menos un carácter especial (!@#$%^&*...)")
    if errors:
        raise InvalidNewPassword(f"La contraseña no es suficientemente robusta: {', '.join(errors)}")

#Verifica si el dominio ingresado se encuentra en los dominios asignados en el .env
def verify_domain(wazuh_url: str, domains: set[str] | list[str]) -> bool:
    """Valida que una URL de Wazuh use HTTPS y un host explícitamente permitido."""
    try:
        parsed = urlparse(wazuh_url)
        hostname = parsed.hostname
        # Leer port también valida que el valor de puerto tenga formato correcto.
        parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError("URL de Wazuh inválida") from exc

    if (
        parsed.scheme.lower() != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("La URL de Wazuh debe ser HTTPS, tener hostname y no incluir credenciales ni query")

    allowed_hosts = {domain.strip().lower() for domain in domains if domain.strip()}
    if hostname.lower() not in allowed_hosts:
        raise DomainNotFound("El dominio de Wazuh no está en la lista de permitidos")
    return True

#Genera encabezados con autenticacion http
def get_auth_header(user: str, password: str):
    auth_str = f"{user}:{password}"
    encoded_auth = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
    return {"Authorization": f"Basic {encoded_auth}", 
            "Content-Type": "application/json"}


def get_token_header(token: str):
    return {"Authorization": f"Bearer {token}"}

def get_wazuh_url(indexer_url: str):
    parsed = urlparse(indexer_url)
    safe_base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"
    return safe_base_url

