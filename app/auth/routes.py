from typing import Annotated
from fastapi import APIRouter,Depends,Body,HTTPException,Response,Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select,update,delete
from auth.models import User,RefreshToken
from core import get_session
from .schemas import LoginSchema,RegisterSchema
from .tools import password_manager,AccessTokenRepository,RefreshTokenRepository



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

    access_token = AccessTokenRepository().create_token(potential_user.user_id)

    refresh_token = await RefreshTokenRepository(session).create_token(potential_user.user_id)

    response.set_cookie(
        'refresh_token',
        refresh_token,
        max_age=3600*24*30,
        httponly=True,
        samesite='lax',
    )

    return {'access_token':access_token}



@router.post('/update-access')
async def update_access(
    request: Request,
    session: Annotated[AsyncSession,Depends(get_session)]
) -> dict:
    
    refresh_token = request.cookies.get('refresh_token')
    if not refresh_token:
        raise HTTPException(status_code=403,detail='You have not refresh token.')

    refresh_token_rep = RefreshTokenRepository(session)
    
    payload = await refresh_token_rep.decode_token(refresh_token,session)

    user_id = int(payload.get('sub'))

    access_token_rep = AccessTokenRepository()

    access_token = access_token_rep.create_token(user_id)

    return {'access_token':access_token}



@router.post('/rotate-refresh')
async def rotate_refresh(
    request: Request,
    session: Annotated[AsyncSession,Depends(get_session)],
    response: Response
) -> dict:
    
    refresh_token = request.cookies.get('refresh_token')
    if not refresh_token:
        raise HTTPException(status_code=403,detail='You have not refresh token.')

    refresh_token_rep = RefreshTokenRepository(session)

    new_refresh_token = await refresh_token_rep.rotate(refresh_token)

    response.set_cookie(
        'refresh_token',
        new_refresh_token,
        max_age=3600*24*30,
        httponly=True,
        samesite='lax',        
    )

    return {'message':'rotation successfuly done.'}

    

@router.post('/logout')
async def logout(
    request: Request,
    session: Annotated[AsyncSession,Depends(get_session)],
    response: Response
) -> dict:

    refresh_token = request.cookies.get('refresh_token')
    if not refresh_token:
        raise HTTPException(status_code=403,detail='You have not refresh token.')

    refresh_token_rep = RefreshTokenRepository(session)

    payload = await refresh_token_rep.decode_token(refresh_token,session)

    jti = payload.get('jti')

    await session.execute(delete(RefreshToken).where(RefreshToken.jti==jti))

    await session.commit()

    response.delete_cookie(
        'refresh_token',
        httponly=True,
        samesite='lax'
    )

    return {'message':'logout is successfuly done'}



@router.post('/logout-all')
async def logout_all(
    request: Request,
    session: Annotated[AsyncSession,Depends(get_session)],
    response: Response
) -> dict:

    refresh_token = request.cookies.get('refresh_token')
    if not refresh_token:
        raise HTTPException(status_code=403,detail='You have not refresh token.')

    refresh_token_rep = RefreshTokenRepository(session)

    payload = await refresh_token_rep.decode_token(refresh_token,session)

    user_id = int(payload.get('user_id'))

    await session.execute(delete(RefreshToken).where(RefreshToken.user_id==user_id))

    await session.commit()

    response.delete_cookie(
        'refresh_token',
        httponly=True,
        samesite='lax'
    )

    return {'message':'logout is successfuly done'}
