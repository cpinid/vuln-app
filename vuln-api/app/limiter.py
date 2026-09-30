from slowapi import Limiter
from slowapi.util import get_remote_address

# Utiliza la dirección IP del cliente para llevar el conteo de los intentos
limiter = Limiter(key_func=get_remote_address)