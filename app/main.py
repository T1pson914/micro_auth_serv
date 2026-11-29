from contextlib import asynccontextmanager
from fastapi import FastAPI
from core import redis_connection,engine




@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        yield
    finally:
        await redis_connection.aclose(close_connection_pool=True)
        await engine.dispose()


app = FastAPI(lifespan=lifespan)