# IT Asset Inventory (Flask + SQLite)

## Requirements
- Python 3.10+
- A modern browser

## Install (Windows PowerShell)
```powershell
cd it_asset_inventory
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python init_db.py
python app.py
```
Open http://127.0.0.1:5000

On macOS/Linux, create/activate the venv with `python3 -m venv .venv` and `source .venv/bin/activate`.

## First run
`init_db.py` creates tables and prompts for the first administrator. Create staff accounts from **Users** while logged in as admin. Keep passwords at least 12 characters.

## Included
- Login, admin/staff roles, password hashing
- Asset registration and editing
- Employee records
- Issue/return workflow; prevents assigning an unavailable asset
- Asset history/audit log
- Warranty end date and dashboard warranty list
- CSV inventory export (Excel can open CSV)
- Browser-generated QR code for each asset (QR contains asset tag)

## Important operational notes
- This is a starter app for a trusted local machine, not hardened production software.
- It binds to `127.0.0.1` only. Do not expose it to the internet.
- Set a stable `SECRET_KEY` environment variable before use and back up `inventory.db`.
- Use HTTPS, secure cookie settings, stronger admin controls, database backups, and security review before LAN or production deployment.
- Do not store passwords, recovery codes, or other secrets in asset notes.
- Use unique asset tags and avoid putting personal information in QR codes.
- CSV export can contain employee information; store and share it appropriately.
- Deleting a user with linked assignment history may be blocked by SQLite foreign-key constraints. Disable/deactivate accounts rather than deleting in a production system.
