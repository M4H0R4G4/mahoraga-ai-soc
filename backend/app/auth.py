"""Two environment-managed accounts. JWTs have a fixed signing algorithm and TTL."""

import hmac
import os
import time
from collections import deque
from dataclasses import dataclass
from typing import Annotated

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, SecretStr
from starlette.concurrency import run_in_threadpool

bearer = HTTPBearer(auto_error=False)
hasher = PasswordHasher()
ISSUER = "mahoraga-ai-soc"
TTL = 3600


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: SecretStr = Field(min_length=1, max_length=512)


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    exp: int

    def public(self):
        return {"username": self.username, "role": self.role}


class Accounts:
    def __init__(self):
        self._key = os.environ["JWT_SECRET"]
        if len(self._key.encode()) < 32:
            raise ValueError("JWT_SECRET deve ter pelo menos 32 bytes.")
        self._hashes = {}
        for name in ("admin", "analyst"):
            password = os.environ[f"{name.upper()}_PASSWORD"]
            if not 8 <= len(password) <= 512:
                raise ValueError("Use senhas de 8 a 512 caracteres.")
            self._hashes[name] = hasher.hash(password)
        self._attempts = deque(maxlen=3000)

    def issue(self, username: str) -> dict:
        now = int(time.time())
        principal = Principal(username, username, now + TTL)
        token = jwt.encode(
            {
                "sub": username,
                "iss": ISSUER,
                "exp": principal.exp,
                "iat": now,
                "role": principal.role,
            },
            self._key,
            algorithm="HS256",
        )
        return {"access_token": token, **principal.public()}

    async def login(self, client: str, data: Credentials):
        now = time.monotonic()
        while self._attempts and self._attempts[0][0] <= now - 60:
            self._attempts.popleft()
        if sum(key == client for _, key in self._attempts) >= 15:
            raise HTTPException(429, "Muitas tentativas. Aguarde um minuto.")
        self._attempts.append((now, client))
        digest = self._hashes.get(data.username, self._hashes["analyst"])
        try:
            await run_in_threadpool(
                hasher.verify, digest, data.password.get_secret_value()
            )
        except VerifyMismatchError:
            raise HTTPException(401, "Usuário ou senha inválidos.") from None
        if data.username not in self._hashes:
            raise HTTPException(401, "Usuário ou senha inválidos.")
        return self.issue(data.username)

    def verify(self, token: str) -> Principal:
        try:
            payload = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                issuer=ISSUER,
                options={"require": ["sub", "iss", "exp", "iat", "role"]},
            )
            if payload["sub"] in self._hashes and payload["role"] == payload["sub"]:
                return Principal(payload["sub"], payload["role"], payload["exp"])
        except jwt.InvalidTokenError:
            pass
        raise HTTPException(401, "Sessão inválida ou expirada.")


def current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Principal:
    if not credentials:
        raise HTTPException(401, "Autenticação necessária.")
    return request.app.state.accounts.verify(credentials.credentials)


def admin(user: Annotated[Principal, Depends(current_user)]):
    if user.role != "admin":
        raise HTTPException(403, "Ação exclusiva de administradores.")
    return user


def agent_key() -> str:
    """Shared secret of the native host agents. Empty disables the agent API."""
    key = os.getenv("AGENT_TOKEN", "")
    if key and len(key.encode()) < 32:
        raise ValueError("AGENT_TOKEN deve ter pelo menos 32 bytes.")
    return key


def agent_access(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> None:
    expected = request.app.state.agent_token
    if not expected:
        raise HTTPException(503, "Ingestão do agente desativada. Defina AGENT_TOKEN.")
    supplied = credentials.credentials if credentials else ""
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, "Token do agente inválido.")
