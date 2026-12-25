import os

import redis.asyncio as redis
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import database_models

load_dotenv()

db_url = os.getenv("DATABASE_URL")
if not db_url:
    raise RuntimeError("DATABASE_URL is not set")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

engine = create_engine(db_url, pool_pre_ping=True)
session = sessionmaker(autoflush=False, bind=engine, autocommit=False)
database_models.Base.metadata.create_all(bind=engine)

redis_url = os.getenv("REDIS_URL")
if not redis_url:
    raise RuntimeError("REDIS_URL is not set")

# Upstash URLs use rediss:// (TLS), which redis.from_url handles automatically
r = redis.from_url(redis_url, decode_responses=True)