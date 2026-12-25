import os
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.templating import Jinja2Templates
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

import database_models
from database import r, session
from pydantic_models import Notes, NotesInDB, RegisterUser, TokenData, User

load_dotenv()
public_url = os.getenv("FASTAPI_PUBLIC_URL")

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
templates = Jinja2Templates(directory="templates")

password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

app = FastAPI()

ALLOWED_ORIGINS = [
    public_url.rstrip("/")
]


app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
    error_pages = {
        400: "errors/400.html",
        401: "errors/401.html",
        403: "errors/403.html",
        404: "errors/404.html",
        405: "errors/405.html",
        422: "errors/422.html",
        500: "errors/500.html",
    }

    template = error_pages.get(exc.status_code, "errors/500.html")

    return templates.TemplateResponse(
        request=request,
        name=template,
        context={"error": exc.detail},
        status_code=exc.status_code,
        headers=exc.headers,
    )


@app.exception_handler(Exception)
async def internal_server_error_handler(request: Request, exc: Exception):
    return templates.TemplateResponse(
        request=request,
        name="errors/500.html",
        context={"error": "Something went wrong. Please try again."},
        status_code=500,
    )


@app.middleware("http")
async def csrf_origin_check(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")

        if origin not in ALLOWED_ORIGINS:
            return JSONResponse(
                status_code=403,
                content={"detail": "Invalid request origin"},
            )

    return await call_next(request)


# Database dependency
def get_db():
    db = session()
    try:
        yield db
    finally:
        db.close()


# Password verification & hashing
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return password_hash.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return password_hash.hash(password)


# User lookup & authentication
def get_user(username: str, db: Session):
    return (
        db.query(database_models.Users)
        .filter(database_models.Users.username == username)
        .first()
    )


def authenticate_user(username: str, password: str, db: Session):
    check_user = get_user(username, db)
    if not check_user:
        return False
    if not verify_password(password, check_user.password):
        return False
    return check_user


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = (
        datetime.now(UTC) + expires_delta
        if expires_delta
        else datetime.now(UTC) + timedelta(minutes=15)
    )
    to_encode.update({"exp": expire, "jti": str(uuid4())})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


# JWT retrieval
def retrieve_jwt(request: Request) -> TokenData:
    token = request.cookies.get("access_token")

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "sub", "username", "jti"]},
        )

        return TokenData(
            sub=payload["sub"],
            username=payload["username"],
            jti=payload["jti"],
            exp=payload["exp"],
        )

    except InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


# JTI blacklist check (async Redis client)
async def retrieve_jti(token: Annotated[TokenData, Depends(retrieve_jwt)]) -> TokenData:
    if not token.jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    if await r.exists(f"blacklist:{token.jti}"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
        )

    return token


# Current user dependency
async def get_current_user(
    token: Annotated[TokenData, Depends(retrieve_jti)],
    db: Session = Depends(get_db),
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not token.username or not token.sub:
        raise credentials_exception

    user = get_user(token.username, db)

    if user is None or str(user.id) != str(token.sub):
        raise credentials_exception

    return user


# Root page
@app.get("/")
async def get_root(request: Request, db: Session = Depends(get_db)):
    try:
        raw_token = retrieve_jwt(request)
        valid_token = await retrieve_jti(raw_token)
        await get_current_user(valid_token, db)
        return RedirectResponse(url="/users/me")
    except HTTPException:
        return templates.TemplateResponse(request=request, name="login.html")


# Register page
@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(request=request, name="register.html")


# Register POST endpoint
@app.post("/register")
async def register_user(
    RegisterFormdata: Annotated[RegisterUser, Form()],
    request: Request,
    db: Session = Depends(get_db),
):
    if get_user(RegisterFormdata.username, db):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered",
        )

    user_data = RegisterFormdata.model_dump()
    user_data["password"] = get_password_hash(RegisterFormdata.password)
    registeruser = database_models.Users(**user_data)

    try:
        db.add(registeruser)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered",
        )

    return RedirectResponse(url="/login", status_code=303)


# Login page
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")


# Login endpoint
@app.post("/login")
async def login_for_access_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    response: Response,
    db: Session = Depends(get_db),
):
    user = authenticate_user(form_data.username, form_data.password, db)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        data={"sub": str(user.id), "username": user.username},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    )

    redirect_response = RedirectResponse(url="/users/me", status_code=303)
    redirect_response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )

    return redirect_response


# User home page
@app.get("/users/me")
async def read_users_me(
    current_user: Annotated[User, Depends(get_current_user)],
    request: Request,
    db: Session = Depends(get_db),
):
    note_by_id = (
        db.query(database_models.Notes)
        .filter(database_models.Notes.user_id == current_user.id)
        .all()
    )
    return templates.TemplateResponse(
        request=request,
        name="user.html",
        context={"user": current_user, "notes": note_by_id},
    )


# New notes HTML page
@app.get("/notes")
async def new_notes_page(request: Request):
    return templates.TemplateResponse(request=request, name="notes.html")


# Create note
@app.post("/notes")
async def add_notes(
    current_user: Annotated[User, Depends(get_current_user)],
    notesFormData: Annotated[Notes, Form()],
    request: Request,
    db: Session = Depends(get_db),
):
    saved_notes = NotesInDB(
        title=notesFormData.title,
        content=notesFormData.content,
        tag=notesFormData.tag,
        user_id=current_user.id,
    )
    notes_in_db = database_models.Notes(**saved_notes.model_dump())

    try:
        db.add(notes_in_db)
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not save note",
        )

    return RedirectResponse(url="/users/me", status_code=303)


# Delete note
@app.delete("/notes/{note_id}")
async def delete_note(
    current_user: Annotated[User, Depends(get_current_user)],
    note_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    note = (
        db.query(database_models.Notes)
        .filter(
            database_models.Notes.note_id == note_id,
            database_models.Notes.user_id == current_user.id,
        )
        .first()
    )
    if not note:
        raise HTTPException(status_code=404, detail="No items found")

    db.delete(note)
    db.commit()


# Update note page
@app.get("/notes/{note_id}")
async def update_note_page(
    current_user: Annotated[User, Depends(get_current_user)],
    note_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    note = (
        db.query(database_models.Notes)
        .filter(
            database_models.Notes.note_id == note_id,
            database_models.Notes.user_id == current_user.id,
        )
        .first()
    )
    if not note:
        raise HTTPException(status_code=404, detail="No items found")

    return templates.TemplateResponse(
        request=request,
        name="note_edit.html",
        context={"note": note},
    )


# Update note PATCH endpoint
@app.patch("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
async def update_note(
    current_user: Annotated[User, Depends(get_current_user)],
    note_id: UUID,
    changes: Notes,
    db: Session = Depends(get_db),
):
    note = (
        db.query(database_models.Notes)
        .filter(
            database_models.Notes.note_id == note_id,
            database_models.Notes.user_id == current_user.id,
        )
        .first()
    )
    if not note:
        raise HTTPException(status_code=404, detail="No items found")

    for field, value in changes.model_dump(exclude_unset=True).items():
        setattr(note, field, value)
    db.commit()


# Logout
@app.post("/logout")
async def logout(token: Annotated[TokenData, Depends(retrieve_jwt)]):
    if token.exp and token.jti:
        remaining_time = int(token.exp - datetime.now(UTC).timestamp())
        if remaining_time > 0:
            await r.set(f"blacklist:{token.jti}", "revoked", ex=remaining_time)

    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(
        key="access_token",
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response