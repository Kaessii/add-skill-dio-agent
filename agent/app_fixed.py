import hashlib
import hmac
import os
import sqlite3

ITERATIONS = 600_000
ALGORITMO = "pbkdf2_sha256"

# Hash usado para "compensar" o tempo de resposta quando o usuario nao existe,
# evitando que um atacante descubra quais usernames estao cadastrados.
_HASH_DUMMY = None


def _hash_password(senha, salt=None, iteracoes=ITERATIONS):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, iteracoes)
    return f"{ALGORITMO}${iteracoes}${salt.hex()}${digest.hex()}"


def _verificar_senha(senha, armazenada):
    try:
        algoritmo, iteracoes, salt_hex, digest_hex = armazenada.split("$")
        if algoritmo != ALGORITMO:
            return False
        calculado = hashlib.pbkdf2_hmac(
            "sha256",
            senha.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iteracoes),
        )
        return hmac.compare_digest(calculado, bytes.fromhex(digest_hex))
    except (ValueError, AttributeError, TypeError):
        return False


def _tempo_constantes(senha):
    global _HASH_DUMMY
    if _HASH_DUMMY is None:
        _HASH_DUMMY = _hash_password("dummy-password-for-timing")
    _verificar_senha(senha, _HASH_DUMMY)


def fazer_login(usuario, senha, caminho_bd="database.db"):
    # Entrada invalida (None, bytes, lista etc.) nao vira query.
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "Acesso Negado."

    conexao = sqlite3.connect(caminho_bd)
    try:
        cursor = conexao.cursor()
        # Parametrização: o valor nunca e interpretado como SQL.
        cursor.execute(
            "SELECT password FROM usuarios WHERE username = ?",
            (usuario,),
        )
        linha = cursor.fetchone()
    finally:
        conexao.close()

    if linha is None:
        _tempo_constantes(senha)  # custo de tempo similar ao caso valido
        return "Acesso Negado."

    if _verificar_senha(senha, linha[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."
