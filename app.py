from datetime import date, datetime, timedelta
import csv
import hashlib
import hmac
import io
import os
import secrets
import sqlite3

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

DB_PATH = "isma_portal.db"
SECRET_KEY = os.environ.get("ISMA_SECRET_KEY", secrets.token_hex(32))

app = FastAPI(title="ISMA Portal - نظام الإدارة البحرية")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
templates = Jinja2Templates(directory="templates")


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    return hmac.compare_digest(actual_digest, expected_digest)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def compute_status(expiry_str: str) -> str:
    try:
        exp = datetime.strptime(expiry_str, "%Y-%m-%d").date()
    except ValueError:
        return "غير محدد"
    today = date.today()
    if exp < today:
        return "منتهي"
    if exp <= today + timedelta(days=30):
        return "قريب الانتهاء"
    return "ساري"


def init_db() -> None:
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS vessels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            reg_number TEXT NOT NULL UNIQUE,
            vessel_type TEXT NOT NULL,
            port_name TEXT NOT NULL,
            tonnage REAL NOT NULL,
            expiry_date TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS seafarers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            passport_no TEXT NOT NULL UNIQUE,
            rank_title TEXT NOT NULL,
            nationality TEXT NOT NULL,
            expiry_date TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS companies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_name TEXT NOT NULL,
            license_no TEXT NOT NULL UNIQUE,
            activity_type TEXT NOT NULL,
            city TEXT NOT NULL,
            expiry_date TEXT NOT NULL
        )
        """
    )

    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO users (email, password_hash, full_name) VALUES (?, ?, ?)",
            ("admin@isma.iq", hash_password("Isma@2026"), "مدير النظام البحري"),
        )

    today = date.today()

    if cur.execute("SELECT COUNT(*) FROM vessels").fetchone()[0] == 0:
        vessels_seed = [
            ("دجلة الخير", "IRQ-VSL-1042", "ناقلة بضائع عامة", "أم قصر", 4850.0, (today + timedelta(days=140)).isoformat()),
            ("نجم المعقل", "IRQ-VSL-2088", "قاطرة بحرية", "المعقل - البصرة", 920.0, (today + timedelta(days=18)).isoformat()),
            ("شط الفاو", "IRQ-VSL-3015", "سفينة إسناد بحري", "الفاو الكبير", 3100.0, (today - timedelta(days=12)).isoformat()),
        ]
        cur.executemany(
            "INSERT INTO vessels (name, reg_number, vessel_type, port_name, tonnage, expiry_date) VALUES (?, ?, ?, ?, ?, ?)",
            vessels_seed,
        )

    if cur.execute("SELECT COUNT(*) FROM seafarers").fetchone()[0] == 0:
        seafarers_seed = [
            ("علي حسن كاظم", "SF-98412", "ربان بحري", "عراقي", (today + timedelta(days=210)).isoformat()),
            ("مصطفى جاسم محمد", "SF-77309", "مهندس بحري أول", "عراقي", (today + timedelta(days=22)).isoformat()),
            ("حيدر كريم صالح", "SF-55190", "ضابط ملاحة", "عراقي", (today - timedelta(days=5)).isoformat()),
        ]
        cur.executemany(
            "INSERT INTO seafarers (full_name, passport_no, rank_title, nationality, expiry_date) VALUES (?, ?, ?, ?, ?)",
            seafarers_seed,
        )

    if cur.execute("SELECT COUNT(*) FROM companies").fetchone()[0] == 0:
        companies_seed = [
            ("شركة الخليج للخدمات البحرية", "LIC-501", "توكيلات ملاحية وخدمات", "البصرة", (today + timedelta(days=190)).isoformat()),
            ("شركة الفاو للملاحة والنقل", "LIC-508", "نقل بحري ولوجستيات", "البصرة", (today + timedelta(days=25)).isoformat()),
        ]
        cur.executemany(
            "INSERT INTO companies (company_name, license_no, activity_type, city, expiry_date) VALUES (?, ?, ?, ?, ?)",
            companies_seed,
        )

    conn.commit()
    conn.close()


def get_current_user(request: Request) -> dict | None:
    user_email = request.session.get("user_email")
    if not user_email:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT id, email, full_name FROM users WHERE email = ?",
        (user_email,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def require_login(request: Request) -> RedirectResponse | None:
    if not get_current_user(request):
        return RedirectResponse(url="/login", status_code=303)
    return None


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    if get_current_user(request):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": error},
    )


@app.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    normalized_email = email.strip().lower()
    conn = get_db()
    user = conn.execute(
        "SELECT id, email, password_hash, full_name FROM users WHERE lower(email) = ?",
        (normalized_email,),
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password_hash"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": "البريد الإلكتروني أو كلمة المرور غير صحيحة"},
            status_code=401,
        )

    request.session["user_email"] = user["email"]
    request.session["user_name"] = user["full_name"]
    return RedirectResponse(url="/", status_code=303)


@app.post("/logout")
def logout_submit(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=303)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, q: str = "", status_filter: str = "الكل"):
    redirect = require_login(request)
    if redirect:
        return redirect

    user = get_current_user(request)
    conn = get_db()
    vessels_rows = [dict(r) for r in conn.execute("SELECT * FROM vessels ORDER BY id DESC").fetchall()]
    seafarers_rows = [dict(r) for r in conn.execute("SELECT * FROM seafarers ORDER BY id DESC").fetchall()]
    companies_rows = [dict(r) for r in conn.execute("SELECT * FROM companies ORDER BY id DESC").fetchall()]
    conn.close()

    for item in vessels_rows + seafarers_rows + companies_rows:
        item["status"] = compute_status(item["expiry_date"])

    def match_filters(row: dict, text_fields: list[str]) -> bool:
        st_ok = status_filter == "الكل" or row["status"] == status_filter
        if not q.strip():
            return st_ok
        needle = q.strip().lower()
        txt_ok = any(needle in str(row.get(f, "")).lower() for f in text_fields)
        return st_ok and txt_ok

    filtered_vessels = [r for r in vessels_rows if match_filters(r, ["name", "reg_number", "vessel_type", "port_name"])]
    filtered_seafarers = [r for r in seafarers_rows if match_filters(r, ["full_name", "passport_no", "rank_title"])]
    filtered_companies = [r for r in companies_rows if match_filters(r, ["company_name", "license_no", "activity_type", "city"])]

    all_items = vessels_rows + seafarers_rows + companies_rows
    expiring_soon = [x for x in all_items if x["status"] == "قريب الانتهاء"]
    expired_items = [x for x in all_items if x["status"] == "منتهي"]

    stats = {
        "vessels_count": len(vessels_rows),
        "seafarers_count": len(seafarers_rows),
        "companies_count": len(companies_rows),
        "expiring_soon_count": len(expiring_soon),
        "expired_count": len(expired_items),
    }

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "user": user,
            "stats": stats,
            "vessels": filtered_vessels,
            "seafarers": filtered_seafarers,
            "companies": filtered_companies,
            "expiring_soon": expiring_soon,
            "expired_items": expired_items,
            "q": q,
            "status_filter": status_filter,
        },
    )


@app.post("/vessels/add")
def add_vessel(
    request: Request,
    name: str = Form(...),
    reg_number: str = Form(...),
    vessel_type: str = Form(...),
    port_name: str = Form(...),
    tonnage: float = Form(...),
    expiry_date: str = Form(...),
):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO vessels (name, reg_number, vessel_type, port_name, tonnage, expiry_date) VALUES (?, ?, ?, ?, ?, ?)",
            (name.strip(), reg_number.strip(), vessel_type.strip(), port_name.strip(), tonnage, expiry_date.strip()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="رقم التسجيل مسجل مسبقاً")
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.post("/vessels/delete/{item_id}")
def delete_vessel(request: Request, item_id: int):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    conn.execute("DELETE FROM vessels WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.post("/seafarers/add")
def add_seafarer(
    request: Request,
    full_name: str = Form(...),
    passport_no: str = Form(...),
    rank_title: str = Form(...),
    nationality: str = Form("عراقي"),
    expiry_date: str = Form(...),
):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO seafarers (full_name, passport_no, rank_title, nationality, expiry_date) VALUES (?, ?, ?, ?, ?)",
            (full_name.strip(), passport_no.strip(), rank_title.strip(), nationality.strip(), expiry_date.strip()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="رقم الجواز البحري مسجل مسبقاً")
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.post("/seafarers/delete/{item_id}")
def delete_seafarer(request: Request, item_id: int):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    conn.execute("DELETE FROM seafarers WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.post("/companies/add")
def add_company(
    request: Request,
    company_name: str = Form(...),
    license_no: str = Form(...),
    activity_type: str = Form(...),
    city: str = Form("البصرة"),
    expiry_date: str = Form(...),
):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO companies (company_name, license_no, activity_type, city, expiry_date) VALUES (?, ?, ?, ?, ?)",
            (company_name.strip(), license_no.strip(), activity_type.strip(), city.strip(), expiry_date.strip()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="رقم الإجازة مسجل مسبقاً")
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.post("/companies/delete/{item_id}")
def delete_company(request: Request, item_id: int):
    redirect = require_login(request)
    if redirect:
        return redirect

    conn = get_db()
    conn.execute("DELETE FROM companies WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/", status_code=303)


@app.get("/export/{table_name}")
def export_csv(request: Request, table_name: str):
    redirect = require_login(request)
    if redirect:
        return redirect

    allowed = {"vessels", "seafarers", "companies"}
    if table_name not in allowed:
        raise HTTPException(status_code=400, detail="جدول غير صالح")

    conn = get_db()
    rows = [dict(r) for r in conn.execute(f"SELECT * FROM {table_name} ORDER BY id DESC").fetchall()]
    conn.close()

    for r in rows:
        r["status"] = compute_status(r["expiry_date"])

    output = io.StringIO()
    if rows:
        writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={table_name}_export.csv"},
    )
