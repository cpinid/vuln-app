#app/services/crypto.py
import os
from pydoc import plain
from unittest import result
import bcrypt
from cryptography.fernet import Fernet

from app.core.exceptions import InvalidPasswordError

# Generar una vez y guardar en .env:  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")
if not ENCRYPTION_KEY:
    raise RuntimeError("ENCRYPTION_KEY no está definida en las variables de entorno")

fernet = Fernet(ENCRYPTION_KEY.encode())

def encrypt(value: str) -> str:
    return fernet.encrypt(value.encode()).decode()

def decrypt(value: str) -> str:
    return fernet.decrypt(value.encode()).decode()

#Encripta/haseha la contrasena en bcrypt
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

#Verifica si la contrasena hasheada es la misma que la ingresada
def verify_password(plain, hashed):
    try: 
        if not bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8")):
            raise InvalidPasswordError("La contraseña no es correcta")
        return True
    except (ValueError, TypeError) as exc:
        raise InvalidPasswordError("Formato de contraseña o hash invalido") from exc
    
