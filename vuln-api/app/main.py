# app/main.py
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.db import Base, engine, SessionLocal
from app.services.cryptoService import hash_password
from app.limiter import limiter

from pathlib import Path
from sqlalchemy import text

# Importar routers
from app.routers import authRouter, usersRouter, connectionsRouter, vulnsRouter, groupRouter, agentsRouter, timelineCacheRouter
import app.models
from app.models import User

MIGRATION_FILE = Path(__file__).resolve().parent.parent / "migrations" / "20-post-schema.sql"

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 1. Crear las tablas que faltan, incluidas agents y agent_groups.
    # create_all no modifica las columnas ni las claves de tablas ya existentes.
    Base.metadata.create_all(bind=engine)

    # 1.2 Migración (hypertables, índices y funciones)
    # Solo PostgreSQL: el SQL usa TimescaleDB y tipos que SQLite no soporta
    # (en los tests se corre con SQLite en memoria).
    if engine.dialect.name == "postgresql" and MIGRATION_FILE.exists():
        with engine.begin() as conn:
            conn.exec_driver_sql(MIGRATION_FILE.read_text())

    # 2. Crear usuario admin default si no existe
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == "admin").first():
            print("Creando usuario admin default...")
            db.add(User(
                username="admin",
                password_hash=hash_password("admin"),
                is_active=False,
                is_default_password=True,
                role="admin",
            ))
            db.commit()
    yield

#Inicializa la app con fastapi
app = FastAPI(
    title="Vulnerability Aggregator API",
    root_path="/api",
    lifespan=lifespan
)

#LImitador para limitar la cantidad de peticiones en x tiempo
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

#Permisos de cors para direcciones ips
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


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Añade cabeceras base de navegador a respuestas exitosas y de error de la API."""
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    )
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response

# Registrar rutas
app.include_router(authRouter.router)
app.include_router(usersRouter.router)
app.include_router(groupRouter.router)
app.include_router(connectionsRouter.router)
app.include_router(vulnsRouter.router)
app.include_router(agentsRouter.router)
app.include_router(timelineCacheRouter.router)
