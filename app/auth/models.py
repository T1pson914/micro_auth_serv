from uuid import UUID
from datetime import datetime,timezone
from sqlalchemy.orm import Mapped,mapped_column,relationship
from sqlalchemy import Integer,String,ForeignKey,Uuid,TIMESTAMP,PrimaryKeyConstraint,UniqueConstraint
from core import Base




class User(Base):

    __tablename__ = 'users'

    user_id: Mapped[int] = mapped_column(Integer)

    username: Mapped[str] = mapped_column(String(30),nullable=False)

    email: Mapped[str] = mapped_column(String(50),nullable=False)

    hashed_password: Mapped[str] = mapped_column(String(150),nullable=False)

    refresh_token: Mapped[list['RefreshToken']] = relationship('RefreshToken',back_populates='user',passive_deletes=True)

    __table_args__ = (
        PrimaryKeyConstraint('user_id',name='pk_users'),
        UniqueConstraint('username',name='uq_users_username'),
        UniqueConstraint('email',name='uq_users_email')
    )



class RefreshToken(Base):

    __tablename__ = 'refresh_tokens'

    row_id: Mapped[int] = mapped_column(Integer)

    jti: Mapped[UUID] = mapped_column(Uuid(as_uuid=True),nullable=False)

    user_id: Mapped[int] = mapped_column(ForeignKey('users.user_id',ondelete='CASCADE'),nullable=False)

    user: Mapped['User'] = relationship('RefreshToken',back_populates='refresh_token')

    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True),nullable=False,default=lambda :datetime.now(timezone.utc))

    expired_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True),nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint('row_id',name='pk_refresh_tokens'),
        UniqueConstraint('jti',name='uq_refresh_tokens_jti')
    )