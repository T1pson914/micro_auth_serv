from typing import Annotated
from fastapi import APIRouter,Depends,Body,HTTPException,Response,Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from auth.models import User,RefreshToken
from core import get_session
from .schemas import LoginSchema,RegisterSchema
from .tools import password_manager,create_token_pair



router = APIRouter()



@router.post('/register')
async def create_user(
    payload: Annotated[RegisterSchema,Body()],
    session: Annotated[AsyncSession,Depends(get_session)]
) -> dict:
    email = payload.email
    username = payload.username
    potential_user = await session.scalar(select(User).where((User.email==email) | (User.username==username)))
    if potential_user:
        errs = {}
        if potential_user.email==email:
            errs['email'] = 'User with this email already exists.'
        if potential_user.username==username:
            errs['username'] = 'User with this username already exists.'
        raise HTTPException(status_code=400,detail=errs)

    hashed_password = password_manager.hash(payload.password)

    user = User(email=email,username=username,hashed_password=hashed_password)

    session.add(user)

    await session.commit()

    return {'message':'the registration is successfult done'}



@router.post('/login')
async def login(
    payload: Annotated[LoginSchema,Body()],
    session: Annotated[AsyncSession,Depends(get_session)],
    response: Response
) -> dict:
    
    potential_user = await session.scalar(select(User).where(User.email==payload.email))

    if not potential_user or not password_manager.verify(payload.password,potential_user.hashed_password):
        raise HTTPException(status_code=403,detail='Invalid email or password')

    tokens = await create_token_pair(potential_user.user_id,session)

    refresh_token = tokens.pop('refresh_token')

    response.set_cookie(
        'refresh_token',
        refresh_token,
        max_age=3600*24*30,
        httponly=True,
        samesite='lax',
    )

    return tokens