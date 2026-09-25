# app/main.py
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.db import Base, engine, SessionLocal
from app.models import User
from app.auth import hash_password

# Importar routers
from app.routers import auth, users, connections, vulns

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 1. Crear tablas en la BD
    Base.metadata.create_all(bind=engine)
    
    # 2. Crear usuario admin default si no existe
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == "admin").first():
            print("Creando usuario admin default...")
            db.add(User(
                username="admin", 
                password_hash=hash_password("admin"), 
                is_active=True,
                is_default_password=True,
            ))
            db.commit()
    yield

app = FastAPI(
    title="Vulnerability Aggregator API", 
    root_path="/api",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost", 
        "https://localhost",
        "http://127.0.0.1",
        "https://127.0.0.1"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Registrar rutas
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(connections.router)
app.include_router(vulns.router)