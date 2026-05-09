from datetime import datetime, timedelta, timezone
from typing import Optional
import os
import secrets

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.security import (
    HTTPBasic,
    HTTPBasicCredentials,
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

load_dotenv()

MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin")
JWT_SECRET = os.getenv("JWT_SECRET", "change-me-in-real-project")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))

if MODE not in {"DEV", "PROD"}:
    raise RuntimeError("MODE must be DEV or PROD")

limiter = Limiter(key_func=get_remote_address, default_limits=[])

app = FastAPI(
    title="KR3 FastAPI Auth",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

basic_security = HTTPBasic(auto_error=True)
bearer_security = HTTPBearer(auto_error=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class UserBase(BaseModel):
    username: str = Field(..., min_length=1)


class User(UserBase):
    password: str = Field(..., min_length=1)


class UserInDB(UserBase):
    hashed_password: str


fake_users_db: dict[str, UserInDB] = {
    "user1": UserInDB(
        username="user1",
        hashed_password=pwd_context.hash("correctpass"),
    )
}


def unauthorized(detail: str = "Unauthorized") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Basic"},
    )


def find_user_by_username(username: str) -> Optional[UserInDB]:
    for stored_username, user in fake_users_db.items():
        if secrets.compare_digest(
            username.encode("utf-8"),
            stored_username.encode("utf-8"),
        ):
            return user
    return None


def verify_basic_plain(
    credentials: HTTPBasicCredentials = Depends(basic_security),
) -> str:
    correct_username = secrets.compare_digest(
        credentials.username.encode("utf-8"),
        b"admin",
    )
    correct_password = secrets.compare_digest(
        credentials.password.encode("utf-8"),
        b"admin",
    )
    if not (correct_username and correct_password):
        raise unauthorized("Incorrect username or password")
    return credentials.username


def auth_user(
    credentials: HTTPBasicCredentials = Depends(basic_security),
) -> UserInDB:
    user = find_user_by_username(credentials.username)
    if user is None:
        raise unauthorized("Invalid credentials")

    username_ok = secrets.compare_digest(
        credentials.username.encode("utf-8"),
        user.username.encode("utf-8"),
    )
    password_ok = pwd_context.verify(credentials.password, user.hashed_password)

    if not (username_ok and password_ok):
        raise unauthorized("Invalid credentials")

    return user


def verify_docs_user(
    credentials: HTTPBasicCredentials = Depends(basic_security),
) -> str:
    username_ok = secrets.compare_digest(
        credentials.username.encode("utf-8"),
        DOCS_USER.encode("utf-8"),
    )
    password_ok = secrets.compare_digest(
        credentials.password.encode("utf-8"),
        DOCS_PASSWORD.encode("utf-8"),
    )
    if not (username_ok and password_ok):
        raise unauthorized("Docs authorization failed")
    return credentials.username


def create_access_token(username: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user_from_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_security),
) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Token missing")

    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    username = payload.get("sub")
    if not isinstance(username, str) or not username:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    return username


@app.get("/")
def root():
    return {"message": f"App is running in {MODE} mode"}


# -------------------- 6.1 --------------------

@app.get("/task61/login")
def task61_login(_: str = Depends(verify_basic_plain)):
    return {"message": "You got my secret, welcome"}


# -------------------- 6.2 + 6.5 register --------------------

@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")
def register(request: Request, user: User):
    existing_user = find_user_by_username(user.username)
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )

    fake_users_db[user.username] = UserInDB(
        username=user.username,
        hashed_password=pwd_context.hash(user.password),
    )
    return {"message": "New user created"}


@app.get("/login")
def basic_login(current_user: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {current_user.username}!"}


# -------------------- 6.4 + 6.5 JWT --------------------

@app.post("/jwt/login")
@limiter.limit("5/minute")
def jwt_login(request: Request, user: User):
    user_in_db = find_user_by_username(user.username)
    if user_in_db is None:
        raise HTTPException(status_code=404, detail="User not found")

    username_ok = secrets.compare_digest(
        user.username.encode("utf-8"),
        user_in_db.username.encode("utf-8"),
    )
    password_ok = pwd_context.verify(user.password, user_in_db.hashed_password)

    if not (username_ok and password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed",
        )

    token = create_access_token(user_in_db.username)
    return {"access_token": token, "token_type": "bearer"}


@app.get("/protected_resource")
def protected_resource(username: str = Depends(get_current_user_from_token)):
    return {"message": "Access granted", "username": username}


# -------------------- 6.3 docs protection --------------------

if MODE == "DEV":

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_route(_: str = Depends(verify_docs_user)):
        return JSONResponse(app.openapi())

    @app.get("/docs", include_in_schema=False)
    def docs_route(_: str = Depends(verify_docs_user)):
        return get_swagger_ui_html(
            openapi_url="/openapi.json",
            title="Protected docs",
        )