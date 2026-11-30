from contextlib import asynccontextmanager
from fastapi import FastAPI
from core import engine
from auth.routes import router as auth_router



@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        yield
    finally:
        await engine.dispose()


app = FastAPI(lifespan=lifespan)
app.include_router(auth_router)