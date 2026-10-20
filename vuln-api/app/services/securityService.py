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
def verifyDomain(indexer_url: str, Domains: set[str]) -> bool:
    hostname = urlparse(indexer_url).hostname

    if not hostname:
        raise ValueError(f"URL invalida o sin hostname: {indexer_url}")
    
    if hostname.lower() not in Domains:
        raise DomainNotFound(f"El dominio del indexador no está en la lista de permitidos")
    else:
        return True

#Genera encabezados con autenticacion http
def get_auth_header(user: str, password: str):
    auth_str = f"{user}:{password}"
    encoded_auth = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
    return {"Authorization": f"Basic {encoded_auth}", 
            "Content-Type": "application/json"}


def get_token_header(token: str):
    return {"Authorization": f"Bearer {token}"}

def getWazuhUrl(indexer_url: str, wzU: str, wzP: str):
    parsed = urlparse(indexer_url)
    safe_base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"
    return safe_base_url

