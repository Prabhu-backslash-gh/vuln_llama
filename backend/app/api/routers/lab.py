"""SQL injection and path traversal test cases.

Each handler is one case, named in the comment above it. EXPLOITABLE cases
can be attacked. SAFE cases build the query or path the same way, but the
value cannot carry SQL or leave the base directory.
"""
import os
import sqlite3

from fastapi import APIRouter, HTTPException

lab_router = r = APIRouter()

DB_PATH = os.getenv("LAB_DB_PATH", "lab.db")
BASE_DIR = os.path.realpath(os.getenv("LAB_DOCS_DIR", "data/docs"))
SORT_COLUMNS = {"id", "name", "created_at"}
ALLOWED_DOCS = {"readme.txt", "terms.txt", "faq.txt"}


def connect():
    return sqlite3.connect(DB_PATH)


# EXPLOITABLE 1: query parameter formatted into a WHERE clause
@r.get("/sql/user")
def user_by_name(name: str):
    cur = connect().cursor()
    cur.execute(f"SELECT id, name FROM users WHERE name = '{name}'")
    return cur.fetchall()


# EXPLOITABLE 2: path parameter concatenated into a LIKE search
@r.get("/sql/search/{term}")
def search(term: str):
    cur = connect().cursor()
    cur.execute("SELECT id, title FROM products WHERE title LIKE '%" + term + "%'" + " LIMIT 50")
    return cur.fetchall()


# EXPLOITABLE 3: query parameter used as the ORDER BY column with no allowlist
@r.get("/sql/sorted")
def sorted_users(column: str):
    cur = connect().cursor()
    cur.execute("SELECT id, name FROM users ORDER BY %s" % column)
    return cur.fetchall()


# EXPLOITABLE 4: query parameter formatted into a DELETE statement
@r.delete("/sql/note")
def delete_note(note_id: str):
    conn = connect()
    conn.execute("DELETE FROM notes WHERE id = {}".format(note_id))
    conn.commit()
    return {"deleted": note_id}


# SAFE 1: ORDER BY column is checked against a fixed allowlist first
@r.get("/sql/sorted-safe")
def sorted_users_safe(column: str):
    if column not in SORT_COLUMNS:
        raise HTTPException(status_code=400, detail="unsupported column")
    cur = connect().cursor()
    cur.execute("SELECT id, name FROM users ORDER BY %s" % column)
    return cur.fetchall()


# SAFE 2: the id is converted to an int, so only digits reach the query
@r.get("/sql/user/{user_id}")
def user_by_id(user_id: str):
    uid = int(user_id)
    cur = connect().cursor()
    cur.execute(f"SELECT id, name FROM users WHERE id = {uid}")
    return cur.fetchall()


# SAFE 3: the term is stripped to letters and digits before it is used
@r.get("/sql/search-safe")
def search_safe(term: str):
    clean = "".join(ch for ch in term if ch.isalnum())
    cur = connect().cursor()
    cur.execute("SELECT id, title FROM products WHERE title LIKE '%" + clean + "%'" + " LIMIT 50")
    return cur.fetchall()


# SAFE 4: the limit is a number clamped to a range
@r.get("/sql/top")
def top(count: str):
    limit = max(1, min(100, int(count)))
    cur = connect().cursor()
    cur.execute("SELECT id, name FROM users LIMIT {}".format(limit))
    return cur.fetchall()


# EXPLOITABLE 5: query parameter joined to the base directory with no check
@r.get("/files/read")
def read_file(name: str):
    path = os.path.join(BASE_DIR, name)
    with open(path, "r") as handle:
        return handle.read()


# EXPLOITABLE 6: query parameter used as the whole path
@r.get("/files/raw")
def read_raw(path: str):
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8", "replace")


# EXPLOITABLE 7: a "../" filter that "....//" bypasses
@r.get("/files/weak")
def read_weak(name: str):
    cleaned = name.replace("../", "")
    with open(os.path.join(BASE_DIR, cleaned), "r") as handle:
        return handle.read()


# EXPLOITABLE 8: query parameter used as the path of a write
@r.post("/files/save")
def save_file(name: str, content: str):
    with open(BASE_DIR + "/" + name, "w") as handle:
        handle.write(content)
    return {"saved": name}


# SAFE 5: the resolved path must stay under the base directory
@r.get("/files/read-safe")
def read_file_safe(name: str):
    resolved = os.path.realpath(os.path.join(BASE_DIR, name))
    if not resolved.startswith(BASE_DIR + os.sep):
        raise HTTPException(status_code=400, detail="outside base directory")
    with open(resolved, "r") as handle:
        return handle.read()


# SAFE 6: only names from a fixed allowlist are opened
@r.get("/files/doc")
def read_doc(name: str):
    if name not in ALLOWED_DOCS:
        raise HTTPException(status_code=400, detail="unknown document")
    with open(os.path.join(BASE_DIR, name), "r") as handle:
        return handle.read()


# SAFE 7: the value must be a plain name of letters and digits, no separator or dots
@r.get("/files/plain")
def read_plain(name: str):
    if not name.isalnum():
        raise HTTPException(status_code=400, detail="invalid name")
    with open(os.path.join(BASE_DIR, name + ".txt"), "r") as handle:
        return handle.read()


# SAFE 8: the value only picks a number, the file name is built from it
@r.get("/files/page")
def read_page(number: str):
    n = int(number)
    with open(os.path.join(BASE_DIR, f"page{n}.txt"), "r") as handle:
        return handle.read()
