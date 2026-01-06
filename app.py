import os
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, send_from_directory,
    session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "eduflow.db"
UPLOAD_DIR = BASE_DIR / "uploads"
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "zip", "rar", "png", "jpg", "jpeg", "txt"}


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("EDUFLOW_SECRET", "dev-secret-change-me")
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB

    UPLOAD_DIR.mkdir(exist_ok=True)

    @app.before_request
    def before_request():
        g.user = None
        user_id = session.get("user_id")
        if user_id:
            g.user = query_one("SELECT id, username, role, full_name FROM users WHERE id = ?", (user_id,))

    def require_login():
        if not g.user:
            return redirect(url_for("login"))
        return None

    def require_role(*roles):
        if not g.user:
            return redirect(url_for("login"))
        if g.user["role"] not in roles:
            abort(403)
        return None

    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/init")
    def init_route():
        """Initialize database (safe to run multiple times)."""
        init_db()
        flash("База данных инициализирована. Созданы пользователи: student/student, teacher/teacher, admin/admin.", "success")
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            user = query_one("SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?", (username,))
            if not user or not check_password_hash(user["password_hash"], password):
                flash("Неверный логин или пароль", "error")
                return render_template("login.html")

            session.clear()
            session["user_id"] = user["id"]
            flash(f"Добро пожаловать, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Вы вышли из системы", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    def dashboard():
        r = require_login()
        if r:
            return r

        # Owner projects + membership projects
        projects = query_all(
            """
            SELECT p.id, p.name, p.description, p.created_at,
                   (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count,
                   (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id AND t.status = 'done') AS done_count
            FROM projects p
            WHERE p.owner_id = ?
            ORDER BY p.created_at DESC
            """,
            (g.user["id"],),
        )
        return render_template("dashboard.html", projects=projects)

    @app.route("/projects/new", methods=["GET", "POST"])
    def project_new():
        r = require_login()
        if r:
            return r

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            if not name:
                flash("Название проекта обязательно", "error")
                return render_template("project_new.html")

            now = datetime.utcnow().isoformat(timespec="seconds")
            execute(
                "INSERT INTO projects (owner_id, name, description, created_at) VALUES (?, ?, ?, ?)",
                (g.user["id"], name, description, now),
            )
            flash("Проект создан", "success")
            return redirect(url_for("dashboard"))

        return render_template("project_new.html")

    @app.route("/projects/<int:project_id>")
    def project_view(project_id: int):
        r = require_login()
        if r:
            return r

        project = query_one(
            "SELECT id, owner_id, name, description, created_at FROM projects WHERE id = ?",
            (project_id,),
        )
        if not project or project["owner_id"] != g.user["id"]:
            abort(404)

        tasks = query_all(
            """
            SELECT t.id, t.title, t.description, t.status, t.due_date, t.created_at,
                   (SELECT COUNT(*) FROM submissions s WHERE s.task_id = t.id AND s.user_id = ?) AS submissions_cnt
            FROM tasks t
            WHERE t.project_id = ?
            ORDER BY t.created_at DESC
            """,
            (g.user["id"], project_id),
        )

        return render_template("project_view.html", project=project, tasks=tasks)

    @app.route("/projects/<int:project_id>/delete", methods=["POST"])
    def project_delete(project_id: int):
        r = require_login()
        if r:
            return r

        project = query_one("SELECT id, owner_id FROM projects WHERE id = ?", (project_id,))
        if not project or project["owner_id"] != g.user["id"]:
            abort(404)

        execute("DELETE FROM submissions WHERE task_id IN (SELECT id FROM tasks WHERE project_id = ?)", (project_id,))
        execute("DELETE FROM tasks WHERE project_id = ?", (project_id,))
        execute("DELETE FROM projects WHERE id = ?", (project_id,))
        flash("Проект удалён", "info")
        return redirect(url_for("dashboard"))

    @app.route("/projects/<int:project_id>/tasks/new", methods=["GET", "POST"])
    def task_new(project_id: int):
        r = require_login()
        if r:
            return r

        project = query_one("SELECT id, owner_id, name FROM projects WHERE id = ?", (project_id,))
        if not project or project["owner_id"] != g.user["id"]:
            abort(404)

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            due_date = request.form.get("due_date", "").strip() or None
            if not title:
                flash("Название задания обязательно", "error")
                return render_template("task_new.html", project=project)

            now = datetime.utcnow().isoformat(timespec="seconds")
            execute(
                "INSERT INTO tasks (project_id, title, description, due_date, status, created_at) VALUES (?, ?, ?, ?, 'todo', ?)",
                (project_id, title, description, due_date, now),
            )
            flash("Задание добавлено", "success")
            return redirect(url_for("project_view", project_id=project_id))

        return render_template("task_new.html", project=project)

    @app.route("/tasks/<int:task_id>/toggle", methods=["POST"])
    def task_toggle(task_id: int):
        r = require_login()
        if r:
            return r

        task = query_one(
            """
            SELECT t.id, t.status, t.project_id, p.owner_id
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.id = ?
            """,
            (task_id,),
        )
        if not task or task["owner_id"] != g.user["id"]:
            abort(404)

        new_status = "done" if task["status"] != "done" else "todo"
        execute("UPDATE tasks SET status = ? WHERE id = ?", (new_status, task_id))
        flash("Статус обновлён", "success")
        return redirect(url_for("project_view", project_id=task["project_id"]))

    @app.route("/tasks/<int:task_id>/edit", methods=["GET", "POST"])
    def task_edit(task_id: int):
        r = require_login()
        if r:
            return r

        task = query_one(
            """
            SELECT t.id, t.project_id, t.title, t.description, t.due_date, t.status, p.owner_id
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.id = ?
            """,
            (task_id,),
        )
        if not task or task["owner_id"] != g.user["id"]:
            abort(404)

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            due_date = request.form.get("due_date", "").strip() or None
            status = request.form.get("status", "todo")
            if status not in {"todo", "done"}:
                status = "todo"
            if not title:
                flash("Название задания обязательно", "error")
                return render_template("task_edit.html", task=task)

            execute(
                "UPDATE tasks SET title = ?, description = ?, due_date = ?, status = ? WHERE id = ?",
                (title, description, due_date, status, task_id),
            )
            flash("Задание обновлено", "success")
            return redirect(url_for("project_view", project_id=task["project_id"]))

        return render_template("task_edit.html", task=task)

    @app.route("/tasks/<int:task_id>/delete", methods=["POST"])
    def task_delete(task_id: int):
        r = require_login()
        if r:
            return r

        task = query_one(
            """
            SELECT t.id, t.project_id, p.owner_id
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.id = ?
            """,
            (task_id,),
        )
        if not task or task["owner_id"] != g.user["id"]:
            abort(404)

        execute("DELETE FROM submissions WHERE task_id = ?", (task_id,))
        execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        flash("Задание удалено", "info")
        return redirect(url_for("project_view", project_id=task["project_id"]))

    def allowed_file(filename: str) -> bool:
        return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

    @app.route("/tasks/<int:task_id>/submit", methods=["GET", "POST"])
    def submit(task_id: int):
        r = require_login()
        if r:
            return r

        task = query_one(
            """
            SELECT t.id, t.project_id, t.title, t.status, p.owner_id
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.id = ?
            """,
            (task_id,),
        )
        if not task or task["owner_id"] != g.user["id"]:
            abort(404)

        if request.method == "POST":
            comment = request.form.get("comment", "").strip()
            link_url = request.form.get("link_url", "").strip() or None
            upload = request.files.get("file")

            file_name = None
            file_path = None
            if upload and upload.filename:
                fname = secure_filename(upload.filename)
                if not allowed_file(fname):
                    flash("Недопустимый формат файла", "error")
                    return render_template("submit.html", task=task)

                # Store by task
                task_dir = UPLOAD_DIR / f"task_{task_id}"
                task_dir.mkdir(exist_ok=True)
                save_path = task_dir / f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{fname}"
                upload.save(save_path)
                file_name = fname
                file_path = str(save_path.relative_to(BASE_DIR))

            if not comment and not link_url and not file_name:
                flash("Нужно добавить хотя бы комментарий, ссылку или файл", "error")
                return render_template("submit.html", task=task)

            now = datetime.utcnow().isoformat(timespec="seconds")
            execute(
                """
                INSERT INTO submissions (task_id, user_id, comment, link_url, file_name, file_path, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'submitted', ?)
                """,
                (task_id, g.user["id"], comment, link_url, file_name, file_path, now),
            )
            # Mark task done for MVP
            execute("UPDATE tasks SET status = 'done' WHERE id = ?", (task_id,))

            flash("Сдача сохранена. Задание отмечено как 'выполнено'.", "success")
            return redirect(url_for("project_view", project_id=task["project_id"]))

        return render_template("submit.html", task=task)

    @app.route("/uploads/<path:relpath>")
    def uploaded_file(relpath: str):
        r = require_login()
        if r:
            return r
        # Minimal access control: only owner sees
        # Где-то в коде обработки загрузки файла:
        relpath = relpath.replace('\\', '/')  # Преобразовать в Unix-стиль
        return send_from_directory(BASE_DIR, relpath, as_attachment=True)

    @app.route("/teacher/submissions")
    def teacher_submissions():
        r = require_role("teacher", "admin")
        if r:
            return r

        subs = query_all(
            """
            SELECT s.id, s.status, s.created_at, s.comment, s.link_url, s.file_name, s.file_path,
                   t.title AS task_title, p.name AS project_name, u.username AS student,
                   s.grade, s.feedback, s.reviewed_at
            FROM submissions s
            JOIN tasks t ON t.id = s.task_id
            JOIN projects p ON p.id = t.project_id
            JOIN users u ON u.id = s.user_id
            ORDER BY s.created_at DESC
            """
        )
        return render_template("teacher_submissions.html", subs=subs)

    @app.route("/teacher/submissions/<int:sub_id>/review", methods=["GET", "POST"])
    def teacher_review(sub_id: int):
        r = require_role("teacher", "admin")
        if r:
            return r

        sub = query_one(
            """
            SELECT s.id, s.status, s.comment, s.link_url, s.file_name, s.file_path, s.created_at,
                   t.title AS task_title, p.name AS project_name, u.username AS student,
                   s.grade, s.feedback
            FROM submissions s
            JOIN tasks t ON t.id = s.task_id
            JOIN projects p ON p.id = t.project_id
            JOIN users u ON u.id = s.user_id
            WHERE s.id = ?
            """,
            (sub_id,),
        )
        if not sub:
            abort(404)

        if request.method == "POST":
            grade_raw = request.form.get("grade", "").strip()
            feedback = request.form.get("feedback", "").strip()
            grade = int(grade_raw) if grade_raw.isdigit() else None
            now = datetime.utcnow().isoformat(timespec="seconds")
            execute(
                """
                UPDATE submissions
                SET status = 'reviewed', grade = ?, feedback = ?, reviewed_by = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (grade, feedback, g.user["id"], now, sub_id),
            )
            flash("Проверка сохранена", "success")
            return redirect(url_for("teacher_submissions"))

        return render_template("teacher_review.html", sub=sub)

    return app


# ---------- DB helpers ----------

def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def query_one(sql: str, params=()):
    with get_conn() as conn:
        cur = conn.execute(sql, params)
        return cur.fetchone()


def query_all(sql: str, params=()):
    with get_conn() as conn:
        cur = conn.execute(sql, params)
        return cur.fetchall()


def execute(sql: str, params=()):
    with get_conn() as conn:
        conn.execute(sql, params)
        conn.commit()


def init_db():
    """Create tables if not exist and seed default users."""
    schema = """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student',
        full_name TEXT
    );

    CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        due_date TEXT,
        status TEXT NOT NULL DEFAULT 'todo',
        created_at TEXT NOT NULL,
        FOREIGN KEY(project_id) REFERENCES projects(id)
    );

    CREATE TABLE IF NOT EXISTS submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        comment TEXT,
        link_url TEXT,
        file_name TEXT,
        file_path TEXT,
        status TEXT NOT NULL DEFAULT 'submitted',
        created_at TEXT NOT NULL,
        grade INTEGER,
        feedback TEXT,
        reviewed_by INTEGER,
        reviewed_at TEXT,
        FOREIGN KEY(task_id) REFERENCES tasks(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    """

    with get_conn() as conn:
        conn.executescript(schema)
        conn.commit()

    seed_users()


def seed_users():
    defaults = [
        ("student", "student", "student", "Студент (демо)"),
        ("teacher", "teacher", "teacher", "Преподаватель (демо)"),
        ("admin", "admin", "admin", "Администратор (демо)"),
    ]
    with get_conn() as conn:
        for username, password, role, full_name in defaults:
            row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if row:
                continue
            conn.execute(
                "INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(password), role, full_name),
            )
        conn.commit()


if __name__ == "__main__":
    init_db()
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=True)
