from typing import Literal,TypedDict
from uuid import uuid4,UUID
from datetime import datetime,timezone,timedelta
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete,update
import jwt
from auth.models import RefreshToken
from core import settings



class Payload(TypedDict):
    sub: str
    jti: UUID
    exp: datetime
    token_type: str


class TokenRepository:


    def __init__(self) -> None:
        pass


    def create_token(self,user_id: int, token_type: Literal['access','refresh']) -> tuple[str,Payload]:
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


    def decode_token(self,token: str, valid_token_type: Literal['access','refresh']) -> Payload:
        credentials_error = HTTPException(status_code=403,detail=f'Could not validate {valid_token_type} token.')
        try:
            payload = jwt.decode(token,settings.jwt_secret_key,[settings.jwt_algorithm])
            jti = payload.get('jti')
            exp = payload.get('exp')
            token_type = payload.get('token_type')
            if not jti or not exp or token_type!=valid_token_type:
                raise credentials_error
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=403,detail=f'{valid_token_type} token expired.')
        except jwt.PyJWTError:
            raise credentials_error
        return payload



class AccessTokenRepository(TokenRepository):

    def __init__(self) -> None:
        super().__init__()

    def create_token(self,user_id: int) -> str:
        access_token,_ = super().create_token(user_id,'access')
        return access_token

    def decode_token(self, access_token: str) -> Payload:
        return super().decode_token(access_token,'access')



class RefreshTokenRepository(TokenRepository):

    
    def __init__(self, session: AsyncSession) -> None:
        super().__init__()
        self.session = session


    async def create_token(self,user_id: int) -> str:
        refresh_token,payload = super().create_token(user_id)
        saved = RefreshToken(
            jti=payload.get('jti'),
            expired_at=payload.get('exp'),
            user_id=user_id
        )
        self.session.add(saved)
        await self.session.commit()
        return refresh_token


    async def decode_token(self, refresh_token: str) -> Payload:
        try:
            payload = super().decode_token(refresh_token,'refresh')
            jti = payload.get('jti')
        except jwt.ExpiredSignatureError:
            await self.session.execute(delete(RefreshToken).where(RefreshToken.jti==jti))
            await self.session.commit()
            raise HTTPException(status_code=403,detail='Refresh token expired.')
        except Exception as err:
            raise err
        return payload


    async def rotate(self, refresh_token: str) -> str:
        payload = await self.decode_token(refresh_token)
        user_id = int(payload.get('sub'))
        new_refresh_token,new_payload = super().create_token(user_id,'refresh')
        jti = payload.get('jti')
        result = await self.session.execute(
            update(RefreshToken).where(RefreshToken.jti==jti).values(
                jti=new_payload.get('jti'),
                expired_at=new_payload.get('exp')
            )
        )
        await self.session.commit()
        if result.rowcount==0:
            raise HTTPException(status_code=403,detail='Session is deleted.')
        return new_refresh_token