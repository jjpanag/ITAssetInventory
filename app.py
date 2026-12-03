from dotenv import load_dotenv

load_dotenv()

import os
from pathlib import Path
from flask import Flask

app = Flask(__name__)

# Security configuration
secret_key = os.environ.get("SECRET_KEY")

if not secret_key:
    raise RuntimeError("SECRET_KEY environment variable is missing")

app.config["SECRET_KEY"] = secret_key

# SQLite database location
BASE_DIR = Path(__file__).resolve().parent

DB_PATH = Path(
    os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "inventory.db")
    )
)

DB_PATH.parent.mkdir(parents=True, exist_ok=True)



import os, sqlite3, csv, io, secrets
from datetime import date, datetime
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, Response, abort
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR=os.path.abspath(os.path.dirname(__file__))
DB_PATH=os.environ.get("INVENTORY_DB",os.path.join(APP_DIR,"inventory.db"))
app=Flask(__name__)
app.secret_key=os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"]=True
app.config["SESSION_COOKIE_SAMESITE"]="Lax"

SCHEMA="""
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','staff')), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS employees(
 id INTEGER PRIMARY KEY, employee_code TEXT UNIQUE, name TEXT NOT NULL,
 department TEXT, email TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assets(
 id INTEGER PRIMARY KEY, asset_tag TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
 category TEXT, brand TEXT, model TEXT, serial_number TEXT UNIQUE,
 status TEXT NOT NULL DEFAULT 'Available',
 location TEXT, purchase_date TEXT, warranty_end TEXT, notes TEXT,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assignments(
 id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES assets(id),
 employee_id INTEGER NOT NULL REFERENCES employees(id), issued_at TEXT NOT NULL,
 due_date TEXT, returned_at TEXT, issued_by INTEGER REFERENCES users(id),
 returned_by INTEGER REFERENCES users(id), notes TEXT);
CREATE TABLE IF NOT EXISTS asset_history(
 id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES assets(id),
 user_id INTEGER REFERENCES users(id), action TEXT NOT NULL,
 details TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_assets_tag ON assets(asset_tag);
CREATE INDEX IF NOT EXISTS idx_assignments_asset ON assignments(asset_id);
"""
def db():
    if "db" not in g:
        g.db=sqlite3.connect(str(DB_PATH))
        g.db.row_factory=sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db
@app.teardown_appcontext
def close_db(exc):
    conn=g.pop("db",None)
    if conn: conn.close()
def init_db():
    conn=sqlite3.connect(str(DB_PATH))
    conn.executescript(SCHEMA); conn.commit(); conn.close()
def log(asset_id,action,details=""):
    db().execute("INSERT INTO asset_history(asset_id,user_id,action,details,created_at) VALUES(?,?,?,?,?)",
      (asset_id,session.get("user_id"),action,details,datetime.now().isoformat(timespec="seconds")))
def login_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not session.get("user_id"): return redirect(url_for("login",next=request.path))
        return fn(*a,**kw)
    return wrapped
def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*a,**kw):
        if session.get("role")!="admin": abort(403)
        return fn(*a,**kw)
    return wrapped
@app.before_request
def csrf_guard():
    if request.method=="POST":
        token=session.get("_csrf")
        supplied=request.form.get("_csrf")
        if not token or not supplied or not secrets.compare_digest(token,supplied):
            abort(400,"Invalid or missing CSRF token")
@app.context_processor
def inject():
    if "_csrf" not in session: session["_csrf"]=secrets.token_urlsafe(32)
    return {"csrf_token":session["_csrf"],"current_user":session.get("username"),"role":session.get("role")}
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        user=db().execute("SELECT * FROM users WHERE username=?",(request.form.get("username","").strip(),)).fetchone()
        if user and check_password_hash(user["password_hash"],request.form.get("password","")):
            session.clear(); session["user_id"]=user["id"]; session["username"]=user["username"]; session["role"]=user["role"]
            session["_csrf"]=secrets.token_urlsafe(32)
            return redirect(url_for("index"))
        flash("Invalid username or password.","error")
    return render_template("login.html")
@app.route("/logout",methods=["POST"])
@login_required
def logout():
    session.clear(); return redirect(url_for("login"))
@app.route("/")
@login_required
def index():
    d=db()
    counts={r["status"]:r["n"] for r in d.execute("SELECT status,count(*) n FROM assets GROUP BY status")}
    total=d.execute("SELECT count(*) FROM assets").fetchone()[0]
    expiring=d.execute("SELECT * FROM assets WHERE warranty_end IS NOT NULL AND warranty_end<>'' AND warranty_end BETWEEN ? AND ? ORDER BY warranty_end",(date.today().isoformat(),date.today().replace(year=date.today().year+1).isoformat())).fetchall()
    return render_template("dashboard.html",total=total,counts=counts,expiring=expiring)
@app.route("/assets")
@login_required
def assets():
    q=request.args.get("q","").strip()
    rows=db().execute("""SELECT a.*,e.name assigned_to FROM assets a
      LEFT JOIN assignments x ON x.asset_id=a.id AND x.returned_at IS NULL
      LEFT JOIN employees e ON e.id=x.employee_id
      WHERE (?='' OR a.asset_tag LIKE ? OR a.name LIKE ? OR a.serial_number LIKE ?)
      ORDER BY a.asset_tag""",(q,f"%{q}%",f"%{q}%",f"%{q}%")).fetchall()
    return render_template("assets.html",assets=rows,q=q)
@app.route("/assets/new",methods=["GET","POST"])
@login_required
def asset_new():
    if request.method=="POST":
        f=request.form
        tag=f.get("asset_tag","").strip()
        if not tag: flash("Asset tag is required.","error")
        else:
            try:
                cur=db().execute("""INSERT INTO assets(asset_tag,name,category,brand,model,serial_number,status,location,purchase_date,warranty_end,notes,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",(tag,f.get("name","").strip(),f.get("category"),f.get("brand"),f.get("model"),f.get("serial_number") or None,f.get("status","Available"),f.get("location"),f.get("purchase_date") or None,f.get("warranty_end") or None,f.get("notes"),datetime.now().isoformat(timespec="seconds"),datetime.now().isoformat(timespec="seconds")))
                log(cur.lastrowid,"Created",f"Asset {tag} registered"); db().commit(); flash("Asset created.","success"); return redirect(url_for("assets"))
            except sqlite3.IntegrityError: db().rollback(); flash("Asset tag or serial number already exists.","error")
    return render_template("asset_form.html",asset=None)
@app.route("/assets/<int:asset_id>/edit",methods=["GET","POST"])
@login_required
def asset_edit(asset_id):
    d=db(); asset=d.execute("SELECT * FROM assets WHERE id=?",(asset_id,)).fetchone()
    if not asset: abort(404)
    if request.method=="POST":
        f=request.form
        try:
            d.execute("""UPDATE assets SET asset_tag=?,name=?,category=?,brand=?,model=?,serial_number=?,status=?,location=?,purchase_date=?,warranty_end=?,notes=?,updated_at=? WHERE id=?""",
            (f.get("asset_tag","").strip(),f.get("name","").strip(),f.get("category"),f.get("brand"),f.get("model"),f.get("serial_number") or None,f.get("status"),f.get("location"),f.get("purchase_date") or None,f.get("warranty_end") or None,f.get("notes"),datetime.now().isoformat(timespec="seconds"),asset_id))
            log(asset_id,"Updated","Asset details updated"); d.commit(); flash("Asset updated.","success"); return redirect(url_for("assets"))
        except sqlite3.IntegrityError: d.rollback(); flash("Asset tag or serial number already exists.","error")
    return render_template("asset_form.html",asset=asset)
@app.route("/employees")
@login_required
def employees():
    return render_template("employees.html",employees=db().execute("SELECT * FROM employees ORDER BY name").fetchall())
@app.route("/employees/new",methods=["GET","POST"])
@login_required
def employee_new():
    if request.method=="POST":
        f=request.form
        try:
            db().execute("INSERT INTO employees(employee_code,name,department,email,created_at) VALUES(?,?,?,?,?)",(f.get("employee_code") or None,f.get("name","").strip(),f.get("department"),f.get("email"),datetime.now().isoformat(timespec="seconds")))
            db().commit(); flash("Employee added.","success"); return redirect(url_for("employees"))
        except sqlite3.IntegrityError: db().rollback(); flash("Employee code already exists.","error")
    return render_template("employee_form.html")
@app.route("/assignments")
@login_required
def assignments():
    rows=db().execute("""SELECT x.*,a.asset_tag,a.name asset_name,e.name employee_name,u.username issued_by_name
    FROM assignments x JOIN assets a ON a.id=x.asset_id JOIN employees e ON e.id=x.employee_id
    LEFT JOIN users u ON u.id=x.issued_by ORDER BY x.id DESC""").fetchall()
    return render_template("assignments.html",assignments=rows)
@app.route("/assignments/new",methods=["GET","POST"])
@login_required
def assignment_new():
    d=db()
    if request.method=="POST":
        aid=request.form.get("asset_id"); eid=request.form.get("employee_id")
        asset=d.execute("SELECT * FROM assets WHERE id=?",(aid,)).fetchone()
        active=d.execute("SELECT id FROM assignments WHERE asset_id=? AND returned_at IS NULL",(aid,)).fetchone()
        if not asset or asset["status"]!="Available" or active:
            flash("Asset is not available for assignment.","error")
        else:
            d.execute("INSERT INTO assignments(asset_id,employee_id,issued_at,due_date,issued_by,notes) VALUES(?,?,?,?,?,?)",(aid,eid,date.today().isoformat(),request.form.get("due_date") or None,session["user_id"],request.form.get("notes")))
            d.execute("UPDATE assets SET status='Assigned',updated_at=? WHERE id=?",(datetime.now().isoformat(timespec="seconds"),aid))
            log(aid,"Assigned",f"Assigned to employee ID {eid}"); d.commit(); flash("Asset assigned.","success"); return redirect(url_for("assignments"))
    available=d.execute("SELECT * FROM assets WHERE status='Available' ORDER BY asset_tag").fetchall()
    people=d.execute("SELECT * FROM employees ORDER BY name").fetchall()
    return render_template("assignment_form.html",assets=available,employees=people)
@app.route("/assignments/<int:assignment_id>/return",methods=["POST"])
@login_required
def assignment_return(assignment_id):
    d=db(); row=d.execute("SELECT * FROM assignments WHERE id=? AND returned_at IS NULL",(assignment_id,)).fetchone()
    if not row: abort(404)
    d.execute("UPDATE assignments SET returned_at=?,returned_by=? WHERE id=?",(date.today().isoformat(),session["user_id"],assignment_id))
    d.execute("UPDATE assets SET status='Available',updated_at=? WHERE id=?",(datetime.now().isoformat(timespec="seconds"),row["asset_id"]))
    log(row["asset_id"],"Returned",f"Assignment {assignment_id} returned"); d.commit(); flash("Asset returned.","success")
    return redirect(url_for("assignments"))
@app.route("/history")
@login_required
def history():
    rows=db().execute("SELECT h.*,a.asset_tag,a.name asset_name,u.username FROM asset_history h JOIN assets a ON a.id=h.asset_id LEFT JOIN users u ON u.id=h.user_id ORDER BY h.id DESC LIMIT 500").fetchall()
    return render_template("history.html",rows=rows)
@app.route("/reports.csv")
@login_required
def report_csv():
    rows=db().execute("""SELECT a.asset_tag,a.name,a.category,a.brand,a.model,a.serial_number,a.status,a.location,a.purchase_date,a.warranty_end,e.name assigned_to
    FROM assets a LEFT JOIN assignments x ON x.asset_id=a.id AND x.returned_at IS NULL LEFT JOIN employees e ON e.id=x.employee_id ORDER BY a.asset_tag""").fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(rows[0].keys() if rows else ["asset_tag","name","category","brand","model","serial_number","status","location","purchase_date","warranty_end","assigned_to"])
    for r in rows: w.writerow(tuple(r))
    return Response(out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=it_asset_inventory.csv"})
@app.route("/users",methods=["GET","POST"])
@admin_required
def users():
    d=db()
    if request.method=="POST":
        username=request.form.get("username","").strip(); password=request.form.get("password",""); role=request.form.get("role","staff")
        if len(password)<12: flash("Use a password with at least 12 characters.","error")
        elif role not in ("admin","staff"): flash("Invalid role.","error")
        else:
            try:
                d.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(username,generate_password_hash(password),role,datetime.now().isoformat(timespec="seconds")))
                d.commit(); flash("User created.","success")
            except sqlite3.IntegrityError: d.rollback(); flash("Username already exists.","error")
    return render_template("users.html",users=d.execute("SELECT id,username,role,created_at FROM users ORDER BY username").fetchall())
@app.route("/users/<int:user_id>/delete",methods=["POST"])
@admin_required
def user_delete(user_id):
    if user_id==session["user_id"]: flash("You cannot delete your own account.","error")
    else:
        db().execute("DELETE FROM users WHERE id=?",(user_id,)); db().commit(); flash("User deleted.","success")
    return redirect(url_for("users"))
@app.route("/barcode/<int:asset_id>")
@login_required
def barcode(asset_id):
    asset=db().execute("SELECT * FROM assets WHERE id=?",(asset_id,)).fetchone()
    if not asset: abort(404)
    # QR code is generated in-browser from the asset tag; no external service.
    return render_template("barcode.html",asset=asset)
@app.errorhandler(403)
def forbidden(e): return render_template("error.html",message="Administrator access required."),403
if __name__=="__main__":
    init_db()
    app.run(host="voidwalker",port=5000,debug=False)

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
