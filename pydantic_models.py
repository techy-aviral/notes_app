from pydantic import BaseModel,Field,ConfigDict
from uuid import UUID,uuid4
from datetime import datetime

class TokenData(BaseModel):
    sub: UUID | None = None
    username: str | None = None
    jti: UUID | None = None
    exp: int | None = None

class RegisterUser(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    full_name: str
    username: str
    password: str
    email: str

class User(BaseModel):
    id: UUID
    username: str
    full_name: str
    email: str 
    model_config = ConfigDict(from_attributes=True)


class UserInDB(User):
    password: str

class Notes(BaseModel):
    title: str | None = Field(None,max_length=1000,min_length=1)
    content: str = Field(max_length=2000,min_length=1)
    tag: str | None = Field(None,max_length=200)
    created_at: datetime = Field(default_factory=datetime.now)

class NotesInDB(Notes):
    note_id: UUID = Field(default_factory=uuid4)
    user_id: UUID | None
