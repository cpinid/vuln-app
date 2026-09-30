# app/db.py
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

DATABASE_URL = os.getenv("DATABASE_URL")

# Se verifica el database_url, si no está definido, se lanza un error crítico.
if not DATABASE_URL:
    raise RuntimeError("ERROR CRITICO, no se ha definido una URL para la base de datos.")

# Definimos los argumentos de conexión por defecto
connect_args = {}
if DATABASE_URL.startswith("postgresql"):
    connect_args["sslmode"] = "require"

#Crea el motor, y verifica si es que connect_args tiene argumentos, si no, se pasa None para que sea default
engine = create_engine(
    DATABASE_URL, 
    connect_args=connect_args if connect_args else None
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()