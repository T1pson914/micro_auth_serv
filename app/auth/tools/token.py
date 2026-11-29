from typing import Literal
from uuid import uuid4
from datetime import datetime,timezone,timedelta
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete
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
    credentials_error = HTTPException(status_code=403,detail='Could not validate access token.')
    try:
        payload = jwt.decode(access_token,settings.jwt_secret_key,[settings.jwt_algorithm])
        jti = payload.get('jti')
        exp = payload.get('exp')
        token_type = payload.get('token_type')
        if not jti or not exp or token_type!='access':
            raise credentials_error
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=403,detail='Access token expired.')
    except jwt.PyJWTError:
        raise credentials_error
    return payload



async def decode_refresh_token(refresh_token: str,session: AsyncSession) -> dict:
    credentials_error = HTTPException(status_code=403,detail='Could not validate access token.')
    try:
        payload = jwt.decode(refresh_token,settings.jwt_secret_key,[settings.jwt_algorithm])
        jti = payload.get('jti')
        exp = payload.get('exp')
        token_type = payload.get('token_type')
        if not jti or not exp or token_type!='refresh':
            raise credentials_error
    except jwt.ExpiredSignatureError:
        await session.execute(delete(RefreshToken).where(RefreshToken.jti==jti))
        await session.commit()
        raise HTTPException(status_code=403,detail='Refresh token expired.')
    except jwt.PyJWTError:
        raise credentials_error
    return payload
