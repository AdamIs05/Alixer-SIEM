import uuid
from pydantic import BaseModel, ConfigDict, EmailStr, Field

ROLE_NAMES = "^(administrator|soc_manager|soc_analyst|viewer)$"


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    username: str
    email: str
    role: str
    status: str


class LoginOut(BaseModel):
    user: UserOut
    csrf_token: str


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=ROLE_NAMES)


class UserUpdate(BaseModel):
    role: str | None = Field(default=None, pattern=ROLE_NAMES)
    status: str | None = Field(default=None, pattern="^(active|disabled)$")
