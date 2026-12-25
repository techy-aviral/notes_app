from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy import Column,String,DateTime,ForeignKey
from datetime import datetime
Base=declarative_base()

class Users(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=True),primary_key=True,index=True)
    full_name = Column(String,nullable=False)
    username = Column(String,nullable=False)
    password = Column(String,nullable=False)
    email= Column(String,nullable=False)



class Notes(Base):
    __tablename__ = "notes"
    note_id = Column(UUID(as_uuid=True),primary_key=True,index=True)
    user_id= Column(UUID(as_uuid=True),ForeignKey(Users.id),nullable=False)
    title = Column(String,nullable=True)
    content= Column(String,nullable=False)
    tag = Column(String,nullable=True)
    created_at = Column(DateTime,nullable=False)

