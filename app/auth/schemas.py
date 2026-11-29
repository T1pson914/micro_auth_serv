from pydantic import BaseModel,EmailStr



class RegisterSchema(BaseModel):
    email: EmailStr
    username: str
    password: str


class RegisterConfirmSchema(BaseModel):
    email: str
    code: int


class LoginSchema(BaseModel):
    email: str
    password: str


class LoginConfirmSchema(BaseModel):
    email: str
    code: int
