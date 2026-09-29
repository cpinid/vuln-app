# app/db.py
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

DATABASE_URL = os.getenv("DATABASE_URL")

# Definimos los argumentos de conexión por defecto
connect_args = {}

# SI NO ES SQLITE, añadimos el SSL 
if not DATABASE_URL:
    raise RuntimeError("ERROR CRITICO, no se ha definido una URL para la base de datos.")

else:
    connect_args["sslmode"] = "require"
    
    engine = create_engine(
        DATABASE_URL, 
        connect_args=connect_args
    )

    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    Base = declarative_base()

    def get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

