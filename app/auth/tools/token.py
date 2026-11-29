from typing import Literal
from uuid import uuid4,UUID
from datetime import datetime,timezone,timedelta
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
import jwt
from auth.models import RefreshToken
from core import settings,get_session



def create_token(user_id: int, token_type: Literal["access","refresh"]) -> tuple[str,dict]:

    exp = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)

    if token_type=="refresh":
        exp = datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_expire_days)

    payload = {
        'sub':str(user_id),
        'jti':uuid4(),
        'exp':exp,
        'token_type':token_type
    }

    return jwt.encode(payload,settings.jwt_secret_key,settings.jwt_algorithm),payload



def create_access_token(user_id: int) -> str:
    access_token,_ = create_token(user_id,'access')
    return access_token



async def create_refresh_token(user_id: int, session: AsyncSession) -> str:

    refresh_token,payload = create_token(user_id,'refresh')

    saved = RefreshToken(
        jti=payload.get('jti'),
        expired_at=payload.get('exp'),
        user_id=user_id
    )

    session.add(saved)

    await session.commit()

    return refresh_token



async def create_token_pair(user_id: int, session: AsyncSession) -> dict[str,str]:

    access_token = create_access_token(user_id)

    refresh_token = await create_refresh_token(user_id,session)

    return {'access_token':access_token,'refresh_token':refresh_token}



def decode_access_token(access_token: str) -> dict:
    pass



async def decode_refresh_token(refresh_token: str) -> dict:
    pass