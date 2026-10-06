# app/db.py
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

database_url = os.getenv("DATABASE_URL")

# Se verifica el database_url, si no está definido, se lanza un error crítico.
if not database_url:
    raise RuntimeError("ERROR CRITICO, no se ha definido una URL para la base de datos.")

engine = create_engine(database_url)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()