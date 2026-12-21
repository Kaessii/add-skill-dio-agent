import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('database.db')
    cursor = conexao.cursor()

    query = f"SELECT * FROM usuarios WHERE username='{usuario}' AND password='{senha}'"

    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado."
