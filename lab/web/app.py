"""Alvo de laboratório: soft-404 estável, 401, 403 e SQLi error-based em SQLite."""
import os
import sqlite3

from flask import Flask, Response, request

app = Flask(__name__)
DB = os.environ.get("LAB_DB", "/data/lab.db")

INDEX = "<html><body><h1>lab</h1><a href='/login'>login</a></body></html>"
SOFT404 = (
    "<html><body><h1>Page not found</h1>"
    "<p>O caminho requisitado nao existe neste host.</p></body></html>"
)


def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con = sqlite3.connect(DB)
    con.execute("create table if not exists items (id integer primary key, name text)")
    if not con.execute("select count(*) from items").fetchone()[0]:
        con.executemany(
            "insert into items (id, name) values (?, ?)",
            [(1, "alpha"), (2, "beta"), (3, "gamma")],
        )
    con.commit()
    con.close()


@app.route("/")
def index():
    return Response(INDEX)


@app.route("/login")
def login():
    return Response(
        "<html><body><form method='post'>"
        "<input name='user'><input name='pass' type='password'>"
        "</form></body></html>"
    )


@app.route("/admin")
def admin():
    return Response("credenciais obrigatorias\n", status=401)


@app.route("/private")
def private():
    return Response("proibido\n", status=403)


@app.route("/api/item", methods=["GET", "POST"])
def item():
    raw = request.values.get("id", "1")
    con = sqlite3.connect(DB)
    try:
        row = con.execute(f"select id, name from items where id = {raw}").fetchone()
    except sqlite3.Error as exc:
        return Response(f"SQLSTATE[HY000]: General error: {exc}\n", status=500)
    finally:
        con.close()
    if row is None:
        return Response("nao encontrado\n", status=404)
    return Response(f"{row[0]}:{row[1]}\n")


@app.errorhandler(404)
def soft404(_err):
    return Response(SOFT404, status=200)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
