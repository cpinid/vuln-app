# app/core/exceptions.py

class UserNotFoundError(Exception):
    """Lanzada cuando un usuario no existe en la base de datos."""
    pass

class UsernameAlreadyExistsError(Exception):
    """Lanzada cuando se intenta usar un username ya ocupado."""
    pass

class InvalidPasswordError(Exception):
    """Lanzada cuando la contraseña no cumple las reglas (por ejemplo, es igual a la actual)."""
    pass
class InvalidToken(Exception):
    """Lanzada cuando el jwt es distinto o expiro"""
    pass
class RoleCantDo(Exception):
    """Lanzada cuando el rol del usuario no tiene permisos de hacer ese cambio"""
    pass