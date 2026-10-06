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
class NotFoundInDb(Exception):
    """Lanzada cuando se va a buscar informacion a la base de datos y no hay nada"""
    pass
class DomainNotFound(Exception):
    """Lanzada cuando alguno de los dominios permitidos no fue encontrado"""
    pass
class ConnectionTimeoutError(Exception):
    """Lanzada cuando se finaliza el tiempo de espera para una peticion de conexion"""
    pass
class SSLError(Exception):
    """Lanzada cuando hay un error en la validacion de certificados SSL"""
    pass
class DatabaseError(Exception):
    """Lanzada cuando la base de datos sufre un error y no se puede guardar los datos"""
    pass