# app/core/exceptions.py

#Lista de excepciones propias creadas para poder mantener el codigo fuera de ligarse con FASTAPI
#Por lo tanto puede ser porteado a otra sin problemas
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
class InvalidNewPassword(Exception):
    """Lanzada cuando alguno de los parametros de la contrasenia no cumple con los estandares de seguridad"""
    pass
class InvalidError(Exception):
    """Lanzada cuando el error que ocurrio no se sabe porque paso (MUy probable que sea la base de datos)"""
    pass
class UserIsSame(Exception):
    """Lanzada cuando un usuario intenta realizar una acción prohibida sobre sí mismo (ej. auto-eliminarse)."""
    pass