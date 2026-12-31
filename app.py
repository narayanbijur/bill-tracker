#!/usr/bin/env python3
"""Simple bill tracker for a CA firm with two offices.

Data backend: if the DATABASE_URL environment variable is set, data
lives in that PostgreSQL database (used on Render, so data survives
restarts and redeploys). Otherwise data lives in a local SQLite file
(bill_tracker.db) next to this file, so backing up is just copying
that one file. PostgreSQL needs psycopg2-binary (see requirements.txt).

Start:  python3 app.py
Then open in a browser:  http://<server-computer-IP>:8000
First login:  admin / admin123  (change it immediately on the Users page)

Staff in the second office reach it over the office network, a VPN,
or a secure tunnel (see README.md). Do NOT expose port 8000
directly to the public internet without HTTPS in front of it.
"""
import email
import hashlib
import html
import io
import json
import os
import secrets
import sqlite3
import re
import sys
import urllib.parse
from datetime import date, timedelta
from email import policy as email_policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None  # upload parsing is disabled until pypdf is installed

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "bill_tracker.db")
PORT = int(os.environ.get("BILL_TRACKER_PORT", "8000"))
SESSIONS = {}  # token -> (username, role)
STATUSES = ["Draft", "Sent", "Paid", "Part-paid", "Overdue", "Settled", "Balance billed"]
RECEIVED_UNDER_NAMES = ["NMR Associates", "G R & Associates", "Narayan Bijur",
    "Amith Kumar Bijur", "Dinesh Kumar", "Vipin L Thakur", "Amol Gole",
    "Prashant", "Ravi"]
RECEIVED_UNDER_EXCLUDED = {"Rohit Agarwal", "Geeta Agarwal"}
CYCLES = ["Monthly", "Quarterly", "Yearly", "One-time"]


DATABASE_URL = os.environ.get("DATABASE_URL", "")

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    _PG_ERROR = (psycopg2.IntegrityError,)
except Exception:
    psycopg2 = None
    _PG_ERROR = ()
INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + _PG_ERROR


class Con:
    """Thin wrapper so the same code works on SQLite and PostgreSQL."""
    def __init__(self, raw, is_pg):
        self.raw = raw
        self.is_pg = is_pg

    def execute(self, sql, params=()):
        if self.is_pg:
            sql = sql.replace("?", "%s")
            cur = self.raw.cursor(cursor_factory=RealDictCursor)
        else:
            cur = self.raw.cursor()
        cur.execute(sql, params)
        return cur

    def commit(self):
        self.raw.commit()

    def close(self):
        self.raw.close()


def db():
    if DATABASE_URL and psycopg2:
        url = DATABASE_URL
        if "sslmode=" not in url:
            url += ("&" if "?" in url else "?") + "sslmode=require"
        return Con(psycopg2.connect(url), True)
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return Con(con, False)


def init_db():
    con = db()
    id_type = "SERIAL PRIMARY KEY" if con.is_pg else "INTEGER PRIMARY KEY"
    for stmt in [
        f"""CREATE TABLE IF NOT EXISTS users (
            id {id_type}, username TEXT UNIQUE NOT NULL,
            pass_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL)""",
        f"""CREATE TABLE IF NOT EXISTS clients (
            id {id_type}, name TEXT NOT NULL, gstin TEXT,
            contact TEXT, phone TEXT, email TEXT, office TEXT,
            cycle TEXT NOT NULL DEFAULT 'Monthly', fee REAL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 1, created_at TEXT)""",
        f"""CREATE TABLE IF NOT EXISTS bills (
            id {id_type}, bill_no TEXT UNIQUE NOT NULL,
            client_id INTEGER NOT NULL REFERENCES clients(id),
            period_label TEXT NOT NULL, bill_date TEXT NOT NULL,
            due_date TEXT, amount REAL NOT NULL, gst_percent REAL DEFAULT 18,
            total REAL NOT NULL, status TEXT NOT NULL DEFAULT 'Draft',
            notes TEXT, created_by TEXT, amount_paid REAL DEFAULT 0, issued_by TEXT, created_at TEXT, bill_kind TEXT DEFAULT 'Final', balance_bill_id INTEGER, heading TEXT, not_approved INTEGER DEFAULT 0)""",
    ]:
        con.execute(stmt)
    # Commit the base tables first. On PostgreSQL a failed statement
    # aborts the whole transaction, so the ALTERs below (which fail
    # on a fresh database, where the columns already exist in the
    # CREATE TABLE above) must run in their own transactions —
    # otherwise the audit_log CREATE after them crashes with
    # InFailedSqlTransaction, which is exactly what broke the
    # first Neon deploy.
    con.commit()
    for alter in [
        "ALTER TABLE bills ADD COLUMN amount_paid REAL DEFAULT 0",
        "ALTER TABLE clients ADD COLUMN created_by TEXT",
        "ALTER TABLE bills ADD COLUMN issued_by TEXT",
        "ALTER TABLE bills ADD COLUMN created_at TEXT",
        "ALTER TABLE clients ADD COLUMN created_at TEXT",
        "ALTER TABLE bills ADD COLUMN bill_kind TEXT DEFAULT 'Final'",
        "ALTER TABLE bills ADD COLUMN balance_bill_id INTEGER",
        "ALTER TABLE bills ADD COLUMN heading TEXT",
        "ALTER TABLE payments ADD COLUMN tds_amount REAL DEFAULT 0",
        "ALTER TABLE bills ADD COLUMN not_approved INTEGER DEFAULT 0",
        "ALTER TABLE payments ADD COLUMN paid_by TEXT",
        "ALTER TABLE payments ADD COLUMN received_under TEXT",
        "ALTER TABLE payments ADD COLUMN is_not_approved_cash INTEGER DEFAULT 0",
    ]:
        try:
            con.execute(alter)
            con.commit()
        except Exception:
            if con.is_pg:
                con.raw.rollback()
    con.execute(f"""CREATE TABLE IF NOT EXISTS payments (
        id {id_type}, bill_id INTEGER NOT NULL, pay_date TEXT, amount REAL NOT NULL,
        mode TEXT, note TEXT, recorded_by TEXT, created_at TEXT, final_settlement INTEGER DEFAULT 0,
        tds_amount REAL DEFAULT 0, paid_by TEXT, received_under TEXT, is_not_approved_cash INTEGER DEFAULT 0)""")
    con.execute(f"""CREATE TABLE IF NOT EXISTS audit_log (
        id {id_type}, at TEXT NOT NULL, username TEXT NOT NULL,
        action TEXT NOT NULL, detail TEXT)""")
    if not con.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", b"admin123", salt.encode(), 100000).hex()
        con.execute("INSERT INTO users (username, pass_hash, salt, role) VALUES (?,?,?,?)",
                    ("admin", h, salt, "admin"))
    con.commit()
    con.close()


def log_action(con, username, action, detail=""):
    con.execute("INSERT INTO audit_log (at, username, action, detail) VALUES (?,?,?,?)",
                (now_ist().strftime("%Y-%m-%d %H:%M"), username, action, detail))


def tds_by_bill(con):
    """Total TDS deducted by clients per bill, from the payments table.

    TDS is tax the client withheld, not money received: it reduces the
    balance due but never counts towards amount_paid."""
    return {r["bill_id"]: (r["t"] or 0) for r in con.execute(
        "SELECT bill_id, COALESCE(SUM(tds_amount),0) AS t FROM payments GROUP BY bill_id").fetchall()}


# Bills still open for payment: sent and awaiting money. An Overdue bill
# is a Sent bill gone past its due date, so it stays outstanding too.
OPEN_STATUSES = ("Sent", "Part-paid", "Overdue")


def counts_toward_billing(bill):
    """A bill counts toward billed / outstanding / paid only once it has
    been sent: any status except Draft, for both Final and pro forma
    bills. A Draft bill counts nowhere until its status becomes Sent."""
    return (bill["status"] or "") != "Draft"


def is_not_approved(bill):
    """A bill marked 'not approved': GST was charged on the bill but the
    client paid in cash without GST. Counting (Narayan, 15 Dec 2026):
    a marked bill counts in Billed and Not approved only — never in
    Paid or Outstanding, even before it is settled, so it is not
    double counted."""
    try:
        return bool(bill["not_approved"])
    except Exception:
        return False


def not_approved_total(bills):
    """Total of marked Not approved bills (Drafts excluded).

    Marked bills are kept out of Paid and Outstanding (see
    billing_totals and _balance_due), so this total never
    double-counts them."""
    return sum(b["total"] for b in bills
               if counts_toward_billing(b) and is_not_approved(b))


def row_class(bill):
    """Yellow row for not-approved bills, everywhere bills are listed."""
    return " class='not-approved'" if is_not_approved(bill) else ""


def not_approved_badge(bill):
    return (' <span class="badge b-notapproved">Not approved</span>'
            if is_not_approved(bill) else "")


def cash_by_bill(con):
    """Cash counted as Paid per bill, from the payments table.

    This is the money-received figure behind every Paid total and tab:
    TDS lives in payments.tds_amount and is never counted here, and
    neither is not-approved cash (GST charged, paid in cash without
    GST) — that cash is recorded in payment history and settles the
    bill, but Narayan does not want it in the Paid figures. Such
    payments carry is_not_approved_cash=1 and are also kept out of
    bills.amount_paid, so _cash_received stays consistent."""
    return {r["bill_id"]: (r["t"] or 0) for r in con.execute(
        "SELECT bill_id, COALESCE(SUM(CASE WHEN COALESCE(is_not_approved_cash,0)=0 "
        "THEN amount ELSE 0 END),0) AS t FROM payments GROUP BY bill_id").fetchall()}


def is_not_approved_cash(payment):
    try:
        return bool(payment["is_not_approved_cash"])
    except Exception:
        return False


def _cash_received(bill, cash):
    """Cash received on one bill.

    Normally identical to SUM(payments.amount) for the bill — /bill-payment
    updates amount_paid in the same step as it records the payment row.
    Bills recorded before payment history tracking existed can carry a
    higher amount_paid with no payment rows; that cash was still received,
    so the bill's own amount_paid wins when it is higher."""
    return max(bill["amount_paid"] or 0, cash.get(bill["id"], 0))


def billing_totals(bills, cash, tds):
    """Billed / paid / outstanding for a list of bill rows, by status.

    - Billed: totals of every bill that is not a Draft (Sent, Part-paid,
      Paid, Overdue, Settled, Balance billed), Final and pro forma alike.
    - Paid: cash actually received on those bills (never TDS, never
      bill totals).
    - Outstanding: total - cash - TDS on bills still open for payment
      (Sent, Part-paid, Overdue). Paid, Settled and Balance billed
      bills contribute zero.
    - Settled / written off: the remainder on Settled and Balance billed
      bills, shown separately and never outstanding."""
    counted = [b for b in bills if counts_toward_billing(b)]
    billed = sum(b["total"] for b in counted)
    # Not approved bills count in Billed and Not approved only:
    # never Paid, Outstanding or Settled/write-off (15 Dec 2026).
    paid = sum(_cash_received(b, cash) for b in counted
               if not is_not_approved(b))
    tds_total = sum(tds.get(b["id"], 0) for b in counted)
    writeoff = sum(b["total"] - _cash_received(b, cash) - tds.get(b["id"], 0)
                   for b in counted if b["status"] in ("Settled", "Balance billed")
                   and not is_not_approved(b))
    outstanding = sum(b["total"] - _cash_received(b, cash) - tds.get(b["id"], 0)
                      for b in counted if b["status"] in OPEN_STATUSES
                      and not is_not_approved(b))
    return {"billed": billed, "paid": paid, "tds": tds_total,
            "writeoff": writeoff, "outstanding": outstanding}


def _balance_due(bill, cash, tds):
    """Balance still due on one bill: total - cash - TDS while the bill
    is open for payment (Sent, Part-paid, Overdue); zero once the bill
    is Paid, Settled or Balance billed, so those bills never add to
    Remaining."""
    if (bill["status"] or "") not in OPEN_STATUSES or is_not_approved(bill):
        return 0
    return (bill["total"] or 0) - _cash_received(bill, cash) - tds.get(bill["id"], 0)


def _outstanding_bills(bills, cash, tds):
    """Bills with money still due: sent and open, balance above zero.
    Drafts never count; Paid, Settled and Balance billed bills
    contribute zero."""
    return [b for b in bills if counts_toward_billing(b)
            and (b["status"] or "") in OPEN_STATUSES
            and _balance_due(b, cash, tds) > 0]


def _paid_remaining_tabs(view, paid_total, remaining_total, url_for):
    """Two tabs switching between the Paid and Remaining views of a
    bill list. `url_for` takes a view name and returns its URL. The
    tab labels carry both totals, so the split is visible on either
    tab; the active tab is highlighted. When view is "", neither tab
    is active (the full unfiltered list is shown)."""
    def tab(name, label, total):
        cls = "tab active" if view == name else "tab"
        return (f"<a class='{cls}' href='{esc(url_for(name))}'>"
                f"{label} &#8377;{total:,.2f}</a>")
    return ("<div class='tabs'>"
            f"{tab('remaining', 'Remaining', remaining_total)}"
            f"{tab('paid', 'Paid', paid_total)}</div>")


def check_pw(username, password):
    con = db()
    row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    con.close()
    if not row:
        return None
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), row["salt"].encode(), 100000).hex()
    return row["role"] if h == row["pass_hash"] else None


def current_period(cycle, today=None):
    d = today or date.today()
    if cycle == "Monthly":
        return f"{d.year}-{d.month:02d}"
    if cycle == "Quarterly":
        return f"{d.year}-Q{(d.month - 1) // 3 + 1}"
    if cycle == "Yearly":
        return str(d.year)
    return ""


def fiscal_year(dstr):
    """Indian fiscal year for a YYYY-MM-DD date, e.g. 2026-04-01 -> '2026-27'."""
    try:
        y, m = int(dstr[:4]), int(dstr[5:7])
    except Exception:
        return ""
    if m >= 4:
        return f"{y}-{str(y + 1)[-2:]}"
    return f"{y - 1}-{str(y)[-2:]}"


MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # uploads: one proforma PDF, max 5 MB


def _spaced(label):
    """Regex for a label the PDF extracts letter-spaced, e.g. 'D AT E' for DATE."""
    return r"\s*".join(re.escape(ch) if ch != " " else r"\s+" for ch in label)


_MONTHS = ("January", "February", "March", "April", "May", "June", "July",
           "August", "September", "October", "November", "December")


def _parse_money(s):
    return float(s.replace(",", "").strip())


def _norm_name(s):
    """Uppercase, letters/digits only, for matching a billed name against clients."""
    return re.sub(r"[^A-Z0-9]+", " ", (s or "").upper()).strip()


# First word of an address line (as a whole word, not a prefix) — a line
# starting with one of these is the start of the address, not the company
# name. A line with a digit in it is also an address line.
_ADDR_WORDS = ("PLOT", "SHOP", "OFFICE", "FLAT", "ROOM", "FLOOR", "BUILDING",
               "WAREHOUSE", "GODOWN", "GALA", "UNIT", "NEAR", "OPP", "SECTOR",
               "ROAD", "STREET", "MARG", "NAGAR", "ESTATE", "COMPLEX", "TOWER",
               "PREMISES", "WING", "SURVEY", "GAT", "CTS")


def _billed_name(region):
    """The company name from the billed-to block: the lines before the
    address starts. The name can wrap over two lines (e.g. 'AEY PEE
    ROADWAYS PRIVATE' / 'LIMITED'), so keep taking lines until one looks
    like an address line. Returns None when nothing looks like a name."""
    parts = []
    for ln in (region or "").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if re.search(r"\d", ln):
            break
        if ln.upper().split()[0] in _ADDR_WORDS:
            break
        parts.append(ln)
    name = " ".join(parts).strip(" ,")
    return name or None


def find_client(con, gstin, name_block):
    """Match a billed party to an existing client: GSTIN first, then name.
    Same rule as the client import (one client per GSTIN, one per name).
    Returns the client row or None."""
    clients = con.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
    if gstin:
        g = (gstin or "").strip().upper()
        for c in clients:
            if (c["gstin"] or "").strip().upper() == g:
                return c
    if name_block:
        norm_block = _norm_name(name_block)
        # OCR of a scanned bill can drop the spaces in a company name
        # ("PALZCARGOLOGISTICSPRIVATELIMITED"), so also match with all
        # spaces removed.
        nospace_block = norm_block.replace(" ", "")
        best = None
        for c in clients:
            n = _norm_name(c["name"])
            if n and (n in norm_block or norm_block.startswith(n)
                      or n.replace(" ", "") in nospace_block):
                if best is None or len(n) > len(_norm_name(best["name"])):
                    best = c
        return best
    return None


def _heading_from_matter(matter):
    if not matter:
        return ""
    low = matter.lower()
    if "audit" in low:
        return "Audit fees"
    if "profession" in low:
        return "Professional fees"
    return matter


def _parse_proforma_text(text):
    """Extract proforma fields from invoice text (the PDF text layer).

    The patterns tolerate OCR spacing quirks — dropped spaces
    ("4December2026", "CGST@9%", "BILLEDTO") and labels/values on
    separate lines — while matching the unscanned format as before."""
    out = {"invoice_no": None, "bill_date": None, "fy": None, "issuer": None,
           "billed_block": None, "billed_name": None, "billed_gstin": None, "matter": None, "sac": None,
           "amount": None, "gst_percent": None, "total_payable": None, "warnings": [], "ocr": False}
    m = re.search(r"(PI/[A-Z]+/\d{4}-\d{2}/\d+)", text)
    if m:
        out["invoice_no"] = m.group(1)
    m = re.search(r"(\d{1,2})\s*(" + "|".join(_MONTHS) + r")\s*(\d{4})", text)
    if m:
        try:
            out["bill_date"] = date(int(m.group(3)), _MONTHS.index(m.group(2)) + 1,
                                    int(m.group(1))).isoformat()
        except ValueError:
            pass
    m = re.search(_spaced("FINANCIAL YEAR") + r".{0,80}?(\d{4}-\d{2})", text, re.S)
    if m:
        out["fy"] = m.group(1)
    m = re.search(_spaced("FROM") + r"[ \t]*\n(?:[ \t]*" + _spaced("BILLED TO") + r"[ \t]*\n)?[ \t]*(.+)", text)
    if m:
        issuer = m.group(1).strip()
        # OCR can drop the space: "NMRAssociates" -> "NMR Associates".
        issuer = re.sub(r"([A-Z]{2,})(Associates)\b", r"\1 \2", issuer)
        out["issuer"] = issuer
    bto = re.search(_spaced("BILLED TO") + r"[ \t]*\n", text)
    mat = re.search(_spaced("MATTER") + r"[ \t]*\n", text)
    if bto:
        end = mat.start() if mat and mat.start() > bto.end() else len(text)
        region = text[bto.end():end]
        # In OCR text the FROM column interleaves with the BILLED TO
        # column, so the issuer's name can sit at the top of this
        # region; drop it (and a stray FROM label) before taking the
        # billed name.
        region_lines = region.splitlines()
        while region_lines:
            first = region_lines[0].strip()
            if not first or first.upper() == "FROM" or (
                    out["issuer"] and _norm_name(first).replace(" ", "")
                    == _norm_name(out["issuer"]).replace(" ", "")):
                region_lines.pop(0)
            else:
                break
        region = "\n".join(region_lines)
        out["billed_name"] = _billed_name(region)
        # The billed party's GSTIN sits inside this region (as "GSTIN:" or
        # "GSTIN/PAN:"). The issuer's GSTIN is elsewhere (FROM block or
        # footer), so only look here.
        gm = re.search(r"GSTIN(?:/PAN)?:\s*([0-9A-Z]{15})", region)
        if gm:
            out["billed_gstin"] = gm.group(1)
            region = region[:gm.start()] + region[gm.end():]
        region = re.sub(r"State Name:[^\n]*", "", region)
        out["billed_block"] = " ".join(region.split()) or None
    if mat:
        # The matter is the first line after MATTER that is not one of
        # the neighbouring column labels (FINANCIAL YEAR / SAC CODE)
        # or their values, which OCR interleaves on scanned bills.
        for ln in text[mat.end():].splitlines()[:8]:
            ln = ln.strip()
            if not ln:
                continue
            if re.fullmatch(r"FINANCIAL\s*YEAR|SAC\s*CODE|\d{4}-\d{2}|\d{6}", ln, re.I):
                continue
            out["matter"] = ln
            break
    svc = re.search(r"DESCRIPTION\s*OF\s*SERVICES", text)
    sac_m = re.search(r"(\d{6})\s+([\d,]+\.\d{2})", text[svc.end():] if svc else text)
    if sac_m:
        out["sac"] = sac_m.group(1)
        out["amount"] = _parse_money(sac_m.group(2))
    m = re.search(r"Subtotal\s+([\d,]+\.\d{2})", text)
    if m and out["amount"] is None:
        out["amount"] = _parse_money(m.group(1))
    has_gst = bool(re.search(r"[CS]GST\s*@", text)) or bool(re.search(r"IGST\s*@", text))
    out["gst_percent"] = 18 if has_gst else 0
    m = re.search(r"Total Payable\s+Rs\.\s*([\d,]+\.\d{2})", text)
    if m:
        out["total_payable"] = _parse_money(m.group(1))
    return out


def parse_proforma_pdf(data):
    """Parse one of the firm's own proforma invoice PDFs.

    Returns a dict of fields (missing values are None) plus a 'warnings' list.
    Never raises on bad input: an unreadable file returns an empty result
    with a warning explaining why. Scanned, image-only PDFs (no text
    layer) are NOT read automatically (14 Dec 2026: OCR crashed the
    live site on Render free and Narayan chose to fill scanned bills
    himself) — they return empty fields and the upload form asks him
    to fill in the amount and details."""
    out = {"invoice_no": None, "bill_date": None, "fy": None, "issuer": None,
           "billed_block": None, "billed_name": None, "billed_gstin": None, "matter": None, "sac": None,
           "amount": None, "gst_percent": None, "total_payable": None, "warnings": [], "ocr": False}
    if PdfReader is None:
        out["warnings"].append("PDF reading is not available on this server yet.")
        return out
    try:
        reader = PdfReader(io.BytesIO(data))
        text = "\n".join((pg.extract_text() or "") for pg in reader.pages)
    except Exception:
        text = ""
    if text.strip():
        parsed = _parse_proforma_text(text)
        if parsed["invoice_no"] is not None or parsed["amount"] is not None:
            return parsed
        out = parsed
    if not text.strip():
        out["warnings"].append("No text could be read from this PDF — it may be a scanned image.")
    return out


def client_name_from_filename(filename):
    """Guess a client name from an uploaded file's name, e.g.
    'PALZ_CARGO_LOGISTICS_PRIVATE_LIMITED_17_ggr4.pdf' ->
    'Palz Cargo Logistics Private Limited'. The trailing _NN_xxxx
    suffix chat apps add to uploads is stripped. Returns '' when the
    name is too generic to be a company (bill.pdf, scan.pdf, ...)."""
    name = re.sub(r"\.pdf$", "", filename or "", flags=re.I)
    name = re.sub(r"_\d+_[A-Za-z0-9]+$", "", name)
    name = re.sub(r"_\d+$", "", name)
    name = re.sub(r"[\s_\-]+", " ", name).strip(" .")
    if not name or name.lower() in ("bill", "invoice", "scan", "document",
                                     "proforma", "proforma invoice",
                                     "tax invoice", "receipt"):
        return ""
    return name.title()


def add_bill_form_html(clients, firms, vals=None):
    """The Add Bill form. With vals (parsed from an uploaded PDF) the fields
    are pre-filled; without vals they are blank, as on the Bills page."""
    v = vals or {}

    def txt(name, default=""):
        return esc(v.get(name, default))

    opts = "".join(
        f"<option value='{r['id']}' data-fee='{r['fee']}'{' selected' if str(v.get('client_id')) == str(r['id']) else ''}>{esc(r['name'])}</option>"
        for r in clients)
    new_client_inputs = ""
    if v.get("new_client_name"):
        # The billed company is not in the tracker yet: offer to add it
        # automatically when this bill is saved. Staff can still pick an
        # existing client from the dropdown instead, and can correct the
        # name here before saving.
        _nc_label = "New client — " + v["new_client_name"]
        if v.get("new_client_gstin"):
            _nc_label += " (" + v["new_client_gstin"] + ")"
        opts = f"<option value='__new__' selected>{esc(_nc_label)}</option>" + opts
        new_client_inputs = (f"""<label style="display:block">New client name (will be added when you save this bill): """
                             f"""<input name="new_client_name" value="{esc(v['new_client_name'])}"></label>"""
                             f"""<input type="hidden" name="new_client_gstin" value="{esc(v.get('new_client_gstin', ''))}">""")
    elif v.get("client_unmatched"):
        opts = "<option value='' selected>-- select client --</option>" + opts
    firm_opts = "".join(f"<option>{esc(r['issued_by'])}</option>" for r in firms)
    kind_opts = "".join(f"<option{' selected' if v.get('bill_kind', 'Final') == k else ''}>{k}</option>"
                        for k in ("Final", "Pro forma"))
    status_opts = "".join(f"<option{' selected' if v.get('status', 'Sent') == s else ''}>{s}</option>"
                          for s in STATUSES)
    return f"""<form method="post" action="/bills"><p>
<select name="client_id" id="bill_client" required onchange="var o=this.options[this.selectedIndex];var a=document.getElementById('bill_amount');if(o&&o.dataset.fee&&parseFloat(o.dataset.fee)>0)a.value=o.dataset.fee">{opts}</select>
{new_client_inputs}
<select name="bill_kind">{kind_opts}</select>
<input name="period_label" placeholder="Period e.g. 2026-10" required value="{txt('period_label')}">
<input name="heading" placeholder="Heading e.g. Professional fees — Oct 2026" value="{txt('heading')}">
<input name="bill_date" type="date" required value="{txt('bill_date')}">
<input name="due_date" type="date" value="{txt('due_date')}">
<input name="amount" id="bill_amount" type="number" step="0.01" placeholder="Amount (ex-GST)" required value="{txt('amount')}">
<label class="check-row"><input type="checkbox" name="remember_fee"> Save this amount as this client’s usual fee for future bills</label>
<input name="gst_percent" type="number" step="0.01" value="{txt('gst_percent', '18')}" placeholder="GST %">
<select name="status">{status_opts}</select>
<input name="issued_by" list="firms" placeholder="Issued by (firm name)" value="{txt('issued_by')}">
<datalist id="firms">{firm_opts}</datalist>
<input name="notes" placeholder="Notes (service, etc.)" value="{txt('notes')}">
<label class="check-row"><input type="checkbox" name="not_approved" value="1"{' checked' if v.get('not_approved') else ''}> Not approved (GST charged, but paid in cash without GST)</label>
<button>Add bill</button></p></form>"""


def firm_code(issued_by):
    if not issued_by:
        return ""
    words = [w for w in re.split(r"[^A-Za-z0-9]+", issued_by) if w and w.lower() not in ("and", "the", "&")]
    if not words:
        return ""
    if len(words) == 1:
        return words[0][:4].upper()
    return "".join(w[0] for w in words)[:4].upper()


def next_bill_no(con, kind="Final", issued_by=""):
    year = date.today().year
    prefix = "PF" if kind == "Pro forma" else "BILL"
    code = firm_code(issued_by)
    pat = f"{prefix}-{code}-{year}-%" if code else f"{prefix}-{year}-%"
    row = con.execute("SELECT bill_no FROM bills WHERE bill_no LIKE ? ORDER BY id DESC LIMIT 1", (pat,)).fetchone()
    try:
        n = int(row["bill_no"].rsplit("-", 1)[1]) + 1 if row else 1
    except Exception:
        n = 1
    return f"{prefix}-{code}-{year}-{n:04d}" if code else f"{prefix}-{year}-{n:04d}"


def esc(x):
    return html.escape("" if x is None else str(x))


def now_ist():
    from datetime import datetime, timezone
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(timezone.utc).astimezone(ZoneInfo("Asia/Kolkata"))
    except Exception:
        from datetime import timedelta
        return datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)


def fmt_ts(ts):
    if not ts:
        return "-"
    try:
        from datetime import datetime
        return datetime.strptime(ts, "%Y-%m-%d %H:%M").strftime("%d %b %Y, %I:%M %p")
    except Exception:
        return str(ts)


def badge(status):
    cls = {"Draft": "b-draft", "Sent": "b-sent", "Paid": "b-paid", "Settled": "b-paid", "Balance billed": "b-sent",
           "Part-paid": "b-part", "Overdue": "b-over"}.get(status, "b-draft")
    return f'<span class="badge {cls}">{esc(status)}</span>'


def page(title, user, body):
    if not user:
        return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} - Narayan Bijur Bill Tracker</title><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet"><style>
body{{font-family:Inter,system-ui,-apple-system,Segoe UI,Arial,sans-serif;background:#f7f4ee;color:#1f1b16;margin:0}}
.wrap{{max-width:460px;margin:64px auto;padding:0 16px}}
.card{{background:#fdfbf7;border:1px solid rgba(31,27,22,.1);border-radius:16px;padding:32px;box-shadow:0 1px 2px rgba(31,27,22,.05)}}
h1{{color:#1f1b16;font-size:26px;font-weight:500;margin:0 0 4px}} h1::after{{content:"";display:block;width:32px;height:2px;background:#1e3a5f;margin-top:12px}} h2{{font-size:18px;font-weight:500;margin:0 0 16px;color:#5e554a}}
input{{width:100%;padding:10px 12px;margin:8px 0;border:1px solid rgba(31,27,22,.16);border-radius:8px;box-sizing:border-box;background:#fff;color:#1f1b16}}
input:focus{{outline:none;border-color:#1e3a5f;box-shadow:0 0 0 3px rgba(30,58,95,.15)}}
button{{background:#1e3a5f;color:#fff;border:0;padding:12px 18px;border-radius:8px;cursor:pointer;font-weight:600;width:100%;transition:background-color .15s ease}}
button:hover{{background:#16304d}} :focus-visible{{outline:2px solid #1e3a5f;outline-offset:2px}} .red{{color:#dc2626}} .muted{{color:#7b7266;font-size:14px}}
</style></head><body><div class="wrap"><div class="card"><h1>Narayan Bijur Bill Tracker</h1>
<p class="muted">Bills, clients and outstanding amounts — in one place.</p><h2>{esc(title)}</h2>{body}</div></div></body></html>"""
    nav = f"""<aside>
<div class="brand">Narayan Bijur<br><span>Bill Tracker</span></div>
<a href="/dashboard">Dashboard</a><a href="/clients">Clients</a><a href="/import-clients">Import clients</a><a href="/bills">Bills</a><a href="/outstanding">Outstanding</a>
<a href="/not-billed">Not billed yet</a><a href="/export.csv">Export CSV</a><a href="/export.xlsx">Export Excel</a>
<a href="/users">Users</a><a href="/activity">Activity — who did what</a>{'<a href="/yoy-payments">Year-on-Year Payments</a><a href="/change-password">Change password</a>' if user[1] == 'admin' else ''}
<a href="/logout">Logout ({esc(user[0])})</a></aside>"""
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} - Narayan Bijur Bill Tracker</title><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet"><style>
*{{box-sizing:border-box}} body{{font-family:Inter,system-ui,-apple-system,Segoe UI,Arial,sans-serif;background:#f7f4ee;color:#1f1b16;margin:0}} a{{color:#1e3a5f}} :focus-visible{{outline:2px solid #1e3a5f;outline-offset:2px}}
.layout{{display:flex;min-height:100vh}} aside{{width:240px;background:#201b16;color:#ece5d8;padding:20px 16px;flex-shrink:0;position:sticky;top:0;height:100vh}}
.brand{{font-size:20px;font-weight:600;margin:0 0 24px;padding:0 12px;line-height:1.2}} .brand span{{font-size:13px;font-weight:400;color:#b3a893}} aside a{{display:flex;align-items:center;height:36px;color:#cfc6b8;text-decoration:none;padding:0 12px;border-radius:8px;margin:2px 0}}
aside a:hover{{background:#2e2822;color:#f5efe4}} main{{flex:1;padding:24px 32px;max-width:1280px}}
h1{{font-size:24px;font-weight:500;margin:0 0 16px}} h1::after{{content:"";display:block;width:32px;height:2px;background:#1e3a5f;margin-top:12px}} .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:16px}}
.kpi{{background:#fdfbf7;border:1px solid rgba(31,27,22,.1);border-radius:16px;padding:20px 24px}} .kpi b{{font-family:"IBM Plex Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:28px;font-weight:500;display:block;margin-top:8px;font-variant-numeric:tabular-nums}} .kpi b.acc{{color:#1e3a5f}} .kpi b.purple{{color:#7c3aed}} .kpi b.green{{color:#059669}} .kpi b.red{{color:#dc2626}}
.kpi span{{color:#7b7266;font-size:13px}} .kpi b.yellow{{color:#a16207}} .kpi-notapproved{{background:#fef9c3;border-color:#eab308}} .card{{background:#fdfbf7;border:1px solid rgba(31,27,22,.1);border-radius:16px;padding:24px;margin-bottom:16px;box-shadow:0 1px 2px rgba(31,27,22,.04)}}
table{{border-collapse:collapse;width:100%;font-size:14px}} th{{text-align:left;color:#7b7266;font-size:12px;font-weight:500;padding:12px 8px;border-bottom:1px solid rgba(31,27,22,.1)}}
td{{padding:12px 8px;border-bottom:1px solid #f0ebe0}} tr:hover td{{background:#f5f1e8}} tr.not-approved td{{background:#fef08a}} tr.not-approved:hover td{{background:#fde047}} .card.not-approved{{background:#fef9c3;border-color:#eab308}} .amt{{text-align:right;font-family:"IBM Plex Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}}
input,select,textarea{{padding:10px 12px;margin:4px;border:1px solid rgba(31,27,22,.16);border-radius:8px;font-size:14px;background:#fff;color:#1f1b16}}
input:focus,select:focus,textarea:focus{{outline:none;border-color:#1e3a5f;box-shadow:0 0 0 3px rgba(30,58,95,.15)}}
button{{background:#1e3a5f;transition:background-color .15s ease;color:#fff;border:0;padding:10px 16px;border-radius:8px;cursor:pointer;font-weight:600;text-decoration:none;display:inline-block}}
button:hover{{background:#16304d}} .check-row{{display:flex;align-items:flex-start;gap:12px;margin:18px 0;padding:14px 16px;border:1px solid rgba(31,27,22,.16);border-radius:10px;background:#fff;line-height:1.5;cursor:pointer;font-size:15px}} .check-row input[type=checkbox]{{width:24px;height:24px;flex:none;margin:1px 0 0;padding:0;accent-color:#1e3a5f}} .linklike{{background:none;color:#1e3a5f;padding:4px 0;font-weight:600;text-decoration:underline}} .linklike:hover{{background:none;color:#16304d}} .btn{{background:#efe9df;transition:background-color .15s ease;color:#1f1b16;border:1px solid rgba(31,27,22,.14);padding:10px 16px;border-radius:8px;cursor:pointer;font-weight:600;text-decoration:none;display:inline-block}} .btn:hover{{background:#e7dfd0}} .badge{{padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600;white-space:nowrap}}
.b-draft{{background:#ece7db;color:#5e554a}} .b-sent{{background:#dbe4ee;color:#1e3a5f}} .b-paid{{background:#dcf0e3;color:#166534}}
.b-part{{background:#f7ead2;color:#92400e}} .b-over{{background:#fbe3e1;color:#b91c1c}} .b-notapproved{{background:#facc15;color:#713f12}}
.topbar{{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}}
.topbar form input{{width:260px}}
@media print{{aside,.topbar,.btn,button{{display:none!important}} main{{padding:0}} .card{{box-shadow:none;border:0}}}}
.invoice-head{{display:flex;justify-content:space-between;align-items:flex-start}}
.invoice-head h2{{font-size:24px;font-weight:500;margin:0}} .invoice-meta{{text-align:right;color:#7b7266}}
.totals{{width:320px;margin-left:auto;border-top:1px solid rgba(31,27,22,.16)}} .totals td{{border:0;padding:8px}}
.chart{{display:flex;align-items:stretch;gap:16px;height:160px;padding-top:16px;border-bottom:1px solid rgba(31,27,22,.1)}}
.kpi a{{color:inherit;text-decoration:underline}} .tabs{{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}} .tab{{padding:10px 16px;border:1px solid rgba(31,27,22,.16);border-radius:8px;background:#fdfbf7;color:#5e554a;text-decoration:none;font-weight:600;transition:background-color .15s ease,color .15s ease}} .tab.active{{background:#1e3a5f;color:#fff;border-color:transparent}}
.bar{{width:100%;max-width:56px;background:#ddd5c5;border-radius:4px 4px 0 0;min-height:4px}} .bar-now{{background:#1e3a5f}}
.bar-wrap{{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;gap:8px;text-align:center;font-family:"IBM Plex Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:12px;color:#7b7266}}
.warn{{background:#faf3e0;border:1px solid #e8d9ac;padding:12px;border-radius:10px}} .red{{color:#dc2626}} .green{{color:#16a34a}} .muted{{color:#7b7266}}
@media(max-width:1024px){{main{{padding:24px 20px}} .kpis{{grid-template-columns:1fr 1fr}}}} @media(max-width:760px){{.layout{{flex-direction:column}} aside{{width:100%;height:auto;position:static}} .kpis{{grid-template-columns:1fr}}}}
</style></head><body><div class="layout">{nav}<main><div class="topbar"><div><a class="btn" href="/clients">+ New client</a>
<a class="btn" href="/bills">+ New bill</a></div>
<form method="get" action="/bills"><input name="search" placeholder="Search"></form></div>
<h1>{esc(title)}</h1>{body}</main></div></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return SESSIONS.get(part[8:])
        return None

    def send_html(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, loc):
        self.send_response(303)
        self.send_header("Location", loc)
        self.end_headers()

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}

    def do_GET(self):
        u = self.user()
        path = urllib.parse.urlparse(self.path).path
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if path == "/login":
            return self.send_html(page("Login", None, """
<form method="post" action="/login"><p>Username <input name="username" required>
Password <input type="password" name="password" required></p>
<button>Login</button></form>"""))
        if not u:
            return self.redirect("/login")
        if path in ("/", "/dashboard"):
            return self.dashboard(u)
        if path == "/clients":
            return self.clients_page(u)
        if path.startswith("/clients/") and path.rsplit("/", 1)[-1].isdigit():
            return self.client_detail_page(u, int(path.rsplit("/", 1)[-1]))
        if path == "/bills":
            return self.bills_page(u, qs)
        if path == "/outstanding":
            return self.outstanding_page(u, qs)
        if path == "/not-billed":
            return self.not_billed_page(u)
        if path == "/yoy-payments":
            if u[1] != "admin":
                return self.send_html(page("Year-on-Year Payments", u, "<p>Only an admin can see year-on-year payments.</p>"), 403)
            return self.yoy_payments_page(u, qs)
        if path == "/users":
            return self.users_page(u)
        if path == "/activity":
            con = db()
            rows = con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
            con.close()
            if u[1] != "admin":
                rows = [r for r in rows if r["username"] == u[0]]
            tr = "".join(f"<tr><td>{fmt_ts(r['at'])}</td><td><b>{esc(r['username'])}</b></td>"
                         f"<td>{esc(r['action'])}</td><td>{esc(r['detail'])}</td></tr>" for r in rows)
            return self.send_html(page("Activity — who did what", u, f"""<div class="card">
<p class="muted">Every entry, payment, status change and password change is recorded here with the staff member who did it and the time.</p>
<table><tr><th>When</th><th>Staff</th><th>Action</th><th>Detail</th></tr>{tr}</table></div>"""))
        if path.startswith("/edit-client/") and path.rsplit("/", 1)[-1].isdigit():
            return self.edit_client_page(u, int(path.rsplit("/", 1)[-1]))
        if path == "/import-clients":
            if u[1] != "admin":
                return self.send_html(page("Import clients", u, "<p>Only an admin can import clients.</p>"), 403)
            return self.send_html(page("Import clients", u, """<div class="card">
<p class="muted">Paste one client per line, comma-separated. Only the name is required — cycle and fee can be left blank and set later (see Clients &rarr; Edit, or the “Save this amount as usual fee” box on a bill).</p>
<p><b>Columns:</b> name, GSTIN, contact, phone, email, office, cycle, fee<br>
<span class="muted">Example: Acme Pvt Ltd, 27ABCDE1234F1Z5, Rahul, 9876543210, rahul@acme.com, Office 1, Monthly, 10000</span></p>
<form method="post" action="/import-clients"><p><textarea name="csv_text" rows="12" style="width:100%" placeholder="Acme Pvt Ltd, 27ABCDE1234F1Z5, Rahul, 9876543210, rahul@acme.com, Office 1"></textarea></p>
<button>Import clients</button></form></div>"""))
        if path.startswith("/edit-bill/") and path.rsplit("/", 1)[-1].isdigit():
            return self.edit_bill_page(u, int(path.rsplit("/", 1)[-1]))
        if path == "/change-password":
            if u[1] != "admin":
                return self.send_html(page("Change password", u, "<p>Only an admin can change passwords. Ask your admin to set a new password for you on the Users page.</p>"), 403)
            return self.send_html(page("Change password", u, """
<form method="post" action="/change-password">
<p>Current password <input type="password" name="current" required></p>
<p>New password <input type="password" id="npw1" name="new" required></p>
<p>Confirm new password <input type="password" id="npw2" name="confirm" required></p>
<label class="check-row"><input type="checkbox" onclick="var a=document.getElementById('npw1'),b=document.getElementById('npw2');a.type=b.type=this.checked?'text':'password'"> Show password</label>
<button type="button" onclick="navigator.clipboard.writeText(document.getElementById('npw1').value);this.textContent='Copied!'">Copy password</button>
<button>Change password</button></form>
<p class="muted">Use this on your first login too: log in with the temporary
password your admin gave you, then set your own here.</p>"""))
        if path == "/logout":
            SESSIONS.pop(self.headers.get("Cookie", "").split("session=")[-1].split(";")[0], None)
            return self.redirect("/login")
        if path == "/export.csv":
            if u[1] != "admin" and u[0].lower() != "backup":
                return self.send_html(page("Export", u, "<p>Only an admin or the Backup user can export.</p>"), 403)
            return self.export_csv()
        if path == "/export.xlsx":
            if u[1] != "admin" and u[0].lower() != "backup":
                return self.send_html(page("Export", u, "<p>Only an admin or the Backup user can export.</p>"), 403)
            return self.export_xlsx()
        if path.startswith("/bills/") and path[7:].isdigit():
            return self.bill_detail_page(u, int(path[7:]))
        return self.send_html(page("Not found", u, "<p>Page not found.</p>"), 404)

    def dashboard(self, u):
        con = db()
        bills = con.execute("SELECT * FROM bills").fetchall()
        clients = con.execute("SELECT COUNT(*) c FROM clients WHERE active=1").fetchone()["c"]
        recent = con.execute("""SELECT b.*, c.name AS cname FROM bills b
            JOIN clients c ON c.id=b.client_id ORDER BY b.id DESC LIMIT 5""").fetchall()
        _tds = tds_by_bill(con)
        _cash = cash_by_bill(con)
        con.close()
        _money = [b for b in bills if counts_toward_billing(b)]
        _tot = billing_totals(bills, _cash, _tds)
        billed, paid, outstanding = _tot["billed"], _tot["paid"], _tot["outstanding"]
        draft_total = sum(b["total"] for b in bills if (b["status"] or "") == "Draft")
        overdue = [b for b in bills if b["status"] == "Overdue"
                   and not is_not_approved(b)]
        from collections import defaultdict
        from datetime import date as _d
        by_period = defaultdict(float)
        for b in _money:
            by_period[b["period_label"]] += b["total"]
        con2 = db()
        top = con2.execute("""SELECT c.name AS n, SUM(b.total) AS t FROM bills b
            JOIN clients c ON c.id=b.client_id WHERE b.status <> 'Draft' GROUP BY c.name ORDER BY t DESC LIMIT 5""").fetchall()
        con2.close()
        periods = sorted(by_period)[-6:]
        mx = max(by_period.values()) if by_period else 1
        bars = "".join(f"<div class='bar-wrap'><div class='bar{' bar-now' if pp == periods[-1] else ''}' style='height:{by_period[pp]/mx*100:.0f}%'></div>{esc(pp)}<br>&#8377;{by_period[pp]:,.0f}</div>" for pp in periods)
        top_tr = "".join(f"<tr><td>{esc(r['n'])}</td><td class='amt'>&#8377;{r['t']:,.2f}</td></tr>" for r in top)
        by_fy = defaultdict(float)
        for b in _money:
            by_fy[fiscal_year(b["bill_date"])] += b["total"]
        fy_tr = "".join(f"<tr><td>{esc(k or '(no date)')}</td><td class='amt'>&#8377;{v:,.2f}</td></tr>" for k, v in sorted(by_fy.items(), reverse=True) if k)
        today = _d.today().isoformat()
        aging = {"0-30 days": 0, "31-60 days": 0, "60+ days": 0}
        for b in _money:
            if b["status"] in ("Paid", "Settled", "Balance billed") or is_not_approved(b) or not b["due_date"] or b["due_date"] >= today:
                continue
            days = (_d.fromisoformat(today) - _d.fromisoformat(b["due_date"])).days
            k = "0-30 days" if days <= 30 else "31-60 days" if days <= 60 else "60+ days"
            aging[k] += (b["total"] - _cash_received(b, _cash) - _tds.get(b["id"], 0))
        aging_tr = "".join(f"<tr><td>{k}</td><td class='amt'>&#8377;{v:,.2f}</td></tr>" for k, v in aging.items())
        tr = "".join(f"<tr{row_class(r)}><td><a href='/bills/{r['id']}'>{esc(r['bill_no'])}</a></td><td><a href='/clients/{r['client_id']}'>{esc(r['cname'])}</a></td>"
                     f"<td>{esc(r['period_label'])}</td><td class='amt'>&#8377;{r['total']:,.2f}</td>"
                     f"<td>{badge(r['status'])}{not_approved_badge(r)}</td></tr>" for r in recent)
        if u[1] != "admin":
            bills = [b for b in bills if b["created_by"] == u[0]]
            recent = [r for r in recent if r["created_by"] == u[0]]
            from collections import Counter as _C
            sc = _C(b["status"] for b in bills)
            str_ = "".join(f"<tr><td>{esc(k)}</td><td>{v}</td></tr>" for k, v in sorted(sc.items()))
            str_recent = "".join(f"<tr{row_class(r)}><td><a href='/bills/{r['id']}'>{esc(r['bill_no'])}</a></td><td>{esc(r['cname'])}</td><td>{esc(r['period_label'])}</td><td>{badge(r['status'])}{not_approved_badge(r)}</td></tr>" for r in recent)
            _mine = [b for b in bills if counts_toward_billing(b)]
            _my_out = billing_totals(_mine, _cash, _tds)["outstanding"]
            con3 = db()
            _my_overdue = con3.execute("""SELECT b.*, c.name AS cname FROM bills b
                JOIN clients c ON c.id=b.client_id WHERE b.status='Overdue' AND COALESCE(b.not_approved,0)=0 AND b.created_by=? ORDER BY b.due_date""", (u[0],)).fetchall()
            con3.close()
            _overdue_rows = "".join(f"<tr{row_class(b)}><td><a href='/bills/{b['id']}'>{esc(b['bill_no'])}</a></td><td>{esc(b['cname'])}</td><td>{esc(b['period_label'])}</td><td class='amt'>&#8377;{(b['total'] - _cash_received(b, _cash) - _tds.get(b['id'], 0)):,.2f}</td></tr>" for b in _my_overdue)
            self.send_html(page("Dashboard", u, f"""<div class="kpis">
<div class="kpi"><span>My bills</span><b>{len(_mine)}</b></div>
<div class="kpi"><span>My closed bills</span><b>{sum(1 for b in _mine if b["status"] in ("Paid", "Settled"))}</b></div>
<div class="kpi"><span>My outstanding</span><b class="red"><a href="/outstanding">&#8377;{_my_out:,.2f}</a></b></div>
<div class="kpi kpi-notapproved"><span>My not approved</span><b class="yellow"><a href="/bills?not_approved=1">&#8377;{not_approved_total(bills):,.2f}</a></b></div></div>
<p class="muted">Your bills only — firm totals are shown to admin only.</p>
<div class="card"><b>My overdue bills: <span class="red">{len(_my_overdue)}</span></b>
<table><tr><th>Bill</th><th>Client</th><th>Period</th><th style="text-align:right">Balance due</th></tr>{_overdue_rows if _overdue_rows else '<tr><td colspan="4" class="muted">Nothing overdue.</td></tr>'}</table></div>
<div class="card"><b>Bills by status</b>
<table><tr><th>Status</th><th>Count</th></tr>{str_}</table></div>
<div class="card"><b>Recent bills</b>
<table><tr><th>Bill</th><th>Client</th><th>Period</th><th>Status</th></tr>{str_recent}</table></div>"""))
            return
        _del_con = db()
        _dels = _del_con.execute("SELECT * FROM audit_log WHERE action LIKE 'DELETED%%' ORDER BY id DESC LIMIT 10").fetchall()
        _del_con.close()
        _del_html = ""
        if _dels:
            _del_rows = "".join(f"<tr><td>{fmt_ts(r['at'])}</td><td><b>{esc(r['username'])}</b></td><td>{esc(r['action'])}</td><td>{esc(r['detail'])}</td></tr>" for r in _dels)
            _del_html = f"<div class='card' style='border:3px solid #c0392b;background:#fde8e8'><b style='color:#8b1a1a'>⚠ DELETION ALERTS - staff deleted these. Check Activity log.</b><table><tr><th>When</th><th>Staff</th><th>Action</th><th>Detail</th></tr>{_del_rows}</table></div>"
        body = _del_html + f"""<div class="kpis">
<div class="kpi"><span>Active clients</span><b>{clients}</b></div>
<div class="kpi"><span>Number of bills</span><b>{len(_money)}</b></div>
<div class="kpi"><span>Closed bills</span><b>{sum(1 for b in _money if b["status"] in ("Paid", "Settled"))}</b></div>
<div class="kpi"><span>Total billed</span><b class="purple">&#8377;{billed:,.2f}</b></div>
<div class="kpi"><span>Paid</span><b class="green">&#8377;{paid:,.2f}</b></div>
<div class="kpi"><span>Outstanding</span><b class="red"><a href="/outstanding">&#8377;{outstanding:,.2f}</a></b></div>
<div class="kpi kpi-notapproved"><span>Not approved</span><b class="yellow"><a href="/bills?not_approved=1">&#8377;{not_approved_total(bills):,.2f}</a></b></div></div>
<p class="muted">Not approved = GST was charged on the bill but the client paid in cash without GST. Those bills are shown in yellow everywhere and count in Billed and Not approved only — never in Paid or Outstanding, so they are not double counted.</p>
<p class="muted">Draft bills (not counted above): &#8377;{draft_total:,.2f} — a bill counts toward billed and outstanding from the day it is Sent, Final or pro forma.</p>
<div class="card"><b>Overdue bills: <span class="red">{len(overdue)}</span></b> &nbsp;|&nbsp;
Check <a href="/not-billed">Not billed yet</a> before month-end so no company is missed.</div>
<div class="card"><b>Billed by period</b><div class="chart">{bars}</div></div>
<div class="card"><b>Top clients by billed amount</b>
<table><tr><th>Client</th><th style="text-align:right">Billed</th></tr>{top_tr}</table></div>
<div class="card"><b>Overdue ageing (unpaid, past due date)</b>
<table><tr><th>Age</th><th style="text-align:right">Outstanding</th></tr>{aging_tr}</table></div>
<div class="card"><b>Billed by fiscal year</b>
<table><tr><th>Fiscal year</th><th style="text-align:right">Billed</th></tr>{fy_tr}</table></div>
<div class="card"><b>Year-on-year payments</b> — money actually received each financial year, per company and for the whole firm, so you can see at a glance whether the firm is growing. <a href="/yoy-payments">Open the year-on-year tracker</a> (admin only).</div>
<div class="card"><b>Billed by firm name</b>
<table><tr><th>Firm</th><th style="text-align:right">Billed</th></tr>{"".join(f"<tr><td>{esc(k or '(not set)')}</td><td class='amt'>&#8377;{v:,.2f}</td></tr>" for k, v in sorted(((lambda d: d)(__import__('collections').defaultdict(float, {kk: sum(b['total'] for b in _money if (b['issued_by'] or '') == kk) for kk in {bb['issued_by'] or '' for bb in _money}}))).items(), key=lambda x: -x[1]))}</table></div>
<div class="card"><b>Recent bills</b>
<table><tr><th>Bill</th><th>Client</th><th>Period</th><th style="text-align:right">Total</th><th>Status</th></tr>{tr}</table></div>"""
        self.send_html(page("Dashboard", u, body))

    def outstanding_page(self, u, qs):
        """Bills with money still due, with Paid / Remaining tabs.

        Admin sees every outstanding bill; staff see only their own.
        A bill is outstanding while it is Sent, Part-paid or Overdue
        with a balance above zero (total - cash - TDS). Drafts never
        count; Paid, Settled and Balance billed bills contribute zero
        to Remaining, and TDS never counts as money received."""
        view = qs.get("view", ["remaining"])[0]
        if view not in ("paid", "remaining"):
            view = "remaining"
        con = db()
        rows = con.execute("""SELECT b.*, c.name AS cname FROM bills b
            JOIN clients c ON c.id=b.client_id ORDER BY b.due_date, b.id""").fetchall()
        _cash = cash_by_bill(con)
        _tds = tds_by_bill(con)
        con.close()
        if u[1] != "admin":
            rows = [r for r in rows if r["created_by"] == u[0]]
        base = _outstanding_bills(rows, _cash, _tds)
        paid_total = sum(_cash_received(b, _cash) for b in base)
        remaining_total = sum(_balance_due(b, _cash, _tds) for b in base)
        if view == "paid":
            shown = [b for b in base if _cash_received(b, _cash) > 0]
            summary = f"Total cash received on these bills: &#8377;{paid_total:,.2f}"
            empty = "No payments received on outstanding bills yet."
        else:
            shown = base
            summary = f"Total still due on these bills: &#8377;{remaining_total:,.2f}"
            empty = "Nothing outstanding."
        tr = "".join(
            f"<tr{row_class(r)}><td><a href='/bills/{r['id']}'>{esc(r['bill_no'])}</a></td>"
            f"<td><a href='/clients/{r['client_id']}'>{esc(r['cname'])}</a></td>"
            f"<td>{esc(r['period_label'])}</td><td>{esc(r['bill_kind'] or 'Final')}</td>"
            f"{'<td class=\'amt\'>&#8377;' + format(r['total'], ',.2f') + '</td>' if u[1] == 'admin' else ''}"
            f"<td class='amt'>&#8377;{_cash_received(r, _cash):,.2f}</td>"
            f"<td class='amt'>&#8377;{_tds.get(r['id'], 0):,.2f}</td>"
            f"<td class='amt'><b>&#8377;{_balance_due(r, _cash, _tds):,.2f}</b></td>"
            f"<td>{esc(r['due_date'])}</td><td>{badge(r['status'])}{not_approved_badge(r)}</td></tr>"
            for r in shown)
        tabs = _paid_remaining_tabs(
            view, paid_total, remaining_total,
            lambda name: f"/outstanding?view={name}")
        body = f"""{tabs}<p><b>{summary}</b> <span class="muted">({len(shown)} bill(s))</span></p>
<table><tr><th>Bill no.</th><th>Client</th><th>Period</th><th>Kind</th>{"<th style=\"text-align:right\">Total</th>" if u[1] == "admin" else ""}<th style="text-align:right">Paid</th><th style="text-align:right">TDS</th><th style="text-align:right">Balance due</th><th>Due date</th><th>Status</th></tr>{tr if tr else f'<tr><td colspan="10" class="muted">{empty}</td></tr>'}</table>
<p class="muted">Draft bills never count here — a bill counts from the day it is Sent, Final or pro forma. TDS deducted by a client reduces the balance due but never counts as money received.</p>"""
        self.send_html(page("Outstanding", u, body))

    def yoy_payments_page(self, u, qs):
        """Admin-only year-on-year payments tracker.

        Payments are grouped by the financial year (April-March) of the
        date the payment was received, using the payments table, so part
        payments count too. Payments on pro forma bills are not counted
        here; the Dashboard's Paid figure does include them once the bill
        is Sent. Older bills whose amount_paid is
        higher than their tracked payment rows (recorded before payment
        history tracking existed) have the difference counted in the
        financial year of the bill, and that is noted on the page.
        """
        from collections import defaultdict
        con = db()
        clients = {r["id"]: r["name"] for r in con.execute("SELECT id, name FROM clients").fetchall()}
        rows = con.execute("""SELECT p.amount AS amt, p.pay_date AS pay_date,
            b.bill_date AS bill_date, c.id AS cid
            FROM payments p JOIN bills b ON b.id=p.bill_id
            JOIN clients c ON c.id=b.client_id
            WHERE (b.bill_kind IS NULL OR b.bill_kind <> 'Pro forma')
            AND COALESCE(p.is_not_approved_cash,0)=0""").fetchall()
        bills = con.execute("""SELECT b.id, b.client_id, b.bill_date, b.amount_paid,
            COALESCE(SUM(CASE WHEN COALESCE(p.is_not_approved_cash,0)=0 THEN p.amount ELSE 0 END), 0) AS tracked
            FROM bills b LEFT JOIN payments p ON p.bill_id=b.id
            WHERE b.bill_kind IS NULL OR b.bill_kind <> 'Pro forma'
            GROUP BY b.id, b.client_id, b.bill_date, b.amount_paid""").fetchall()
        con.close()
        per_client = defaultdict(lambda: defaultdict(float))
        legacy = False
        for r in rows:
            fy = fiscal_year(r["pay_date"] or "") or fiscal_year(r["bill_date"] or "")
            if fy:
                per_client[r["cid"]][fy] += r["amt"] or 0
        for b in bills:
            diff = (b["amount_paid"] or 0) - (b["tracked"] or 0)
            if diff > 0.01:
                fy = fiscal_year(b["bill_date"] or "")
                if fy:
                    per_client[b["client_id"]][fy] += diff
                    legacy = True
        if not per_client:
            return self.send_html(page("Year-on-Year Payments", u, """<div class="card">
<p><b>No payments recorded yet.</b> Record a payment on a bill and it will show here, grouped by financial year (April–March), per company and for the whole firm.</p></div>"""))
        fys = sorted({fy for d in per_client.values() for fy in d})
        firm = {fy: sum(d.get(fy, 0) for d in per_client.values()) for fy in fys}

        def growth_rows(vals):
            out, prev = [], None
            for fy in fys:
                v = vals.get(fy, 0)
                if prev is None:
                    out.append((fy, v, None))
                elif prev > 0:
                    out.append((fy, v, (v - prev) / prev * 100))
                else:
                    out.append((fy, v, None))
                prev = v
            return out

        def bars(vals):
            mx = max(vals.values()) if vals else 1
            if mx <= 0:
                mx = 1
            return "".join(
                f"<div class='bar-wrap'><div class='bar{' bar-now' if fy == fys[-1] else ''}' style='height:{vals.get(fy, 0) / mx * 100:.0f}%'></div>"
                f"FY {esc(fy)}<br>&#8377;{vals.get(fy, 0):,.0f}</div>" for fy in fys)

        def fy_table(vals):
            tr = ""
            for fy, v, g in growth_rows(vals):
                if g is None:
                    chg = "<span class='muted'>—</span>"
                else:
                    cls = "green" if g >= 0 else "red"
                    chg = f"<span class='{cls}'>{g:+.1f}%</span>"
                tr += f"<tr><td>FY {esc(fy)}</td><td class='amt'>&#8377;{v:,.2f}</td><td class='amt'>{chg}</td></tr>"
            return (f"<table><tr><th>Financial year</th><th style='text-align:right'>Payments received</th>"
                    f"<th style='text-align:right'>Change vs previous year</th></tr>{tr}</table>")

        firm_total = sum(firm.values())
        latest, previous = fys[-1], fys[-2] if len(fys) > 1 else None
        if previous and firm.get(previous, 0) > 0:
            g = (firm[latest] - firm[previous]) / firm[previous] * 100
            headline = (f"Total received in FY {esc(latest)} so far: <b>&#8377;{firm[latest]:,.2f}</b> — "
                        f"<span class='{'green' if g >= 0 else 'red'}'>{g:+.1f}% vs FY {esc(previous)}</span>. "
                        f"All years together: <b>&#8377;{firm_total:,.2f}</b>.")
        else:
            headline = f"Total received in FY {esc(latest)} so far: <b>&#8377;{firm[latest]:,.2f}</b>. All years together: <b>&#8377;{firm_total:,.2f}</b>."

        totals = {cid: sum(d.values()) for cid, d in per_client.items()}
        sel_raw = qs.get("client", [""])[0]
        sel = int(sel_raw) if sel_raw.isdigit() and int(sel_raw) in per_client else max(totals, key=totals.get)
        opts = "".join(
            f"<option value='{cid}' {'selected' if cid == sel else ''}>{esc(clients.get(cid, ''))} (&#8377;{totals[cid]:,.0f})</option>"
            for cid in sorted(totals, key=totals.get, reverse=True))
        sum_tr = ""
        for cid in sorted(totals, key=totals.get, reverse=True):
            cells = "".join(f"<td class='amt'>&#8377;{per_client[cid].get(fy, 0):,.0f}</td>" for fy in fys)
            sum_tr += (f"<tr><td><a href='/yoy-payments?client={cid}'>{esc(clients.get(cid, ''))}</a></td>{cells}"
                       f"<td class='amt'><b>&#8377;{totals[cid]:,.0f}</b></td></tr>")
        sum_head = "".join(f"<th style='text-align:right'>FY {esc(fy)}</th>" for fy in fys)
        note = ("<p class='muted'>Payments are grouped by the date the payment was received, financial year April–March. "
                "Part payments are included; payments on pro forma bills are not counted. "
                "A company with no payment in a year shows &#8377;0 for that year.</p>")
        if legacy:
            note += ("<p class='muted'>Some older payments were recorded before payment history tracking existed — "
                     "those are counted in the financial year of the bill.</p>")
        body = f"""<div class="card"><b>Whole firm — payments received per financial year</b>
<p>{headline}</p><div class="chart">{bars(firm)}</div>{fy_table(firm)}</div>
<div class="card"><b>Per company</b>
<form method="get" action="/yoy-payments"><select name="client" onchange="this.form.submit()">{opts}</select></form>
<div class="chart">{bars(per_client[sel])}</div>{fy_table(per_client[sel])}</div>
<div class="card"><b>All companies — payments by financial year</b>
<table><tr><th>Company</th>{sum_head}<th style="text-align:right">Total</th></tr>{sum_tr}</table>
{note}
<p class="muted">Admin only — staff cannot see this page, its data, or a link to it.</p></div>"""
        self.send_html(page("Year-on-Year Payments", u, body))

    def clients_page(self, u):
        con = db()
        rows = con.execute("SELECT * FROM clients ORDER BY name").fetchall()
        con.close()
        tr = "".join(f"<tr><td><a href='/clients/{r['id']}'>{esc(r['name'])}</a></td><td>{esc(r['gstin'])}</td>"
                     f"<td>{esc(r['office'])}</td><td>{esc(r['cycle'])}</td>"
                     f"{'<td>&#8377;' + format(r['fee'], ',.2f') + '</td>' if u[1] == 'admin' else ''}<td>{'Yes' if r['active'] else 'No'}</td>"
                     f"{'<td>' + fmt_ts(r['created_at']) + '</td>' if u[1] == 'admin' else ''}"
                     f"<td>{'<a href=\'/edit-client/' + str(r['id']) + '\'>Edit</a>' if u[1] == 'admin' or r['created_by'] == u[0] else ''}</td></tr>"
                     for r in rows)
        body = f"""<form method="post" action="/clients"><p>
<input name="name" placeholder="Company / client name" required>
<input name="gstin" placeholder="GSTIN (optional)">
<input name="contact" placeholder="Contact person">
<input name="phone" placeholder="Phone">
<input name="email" placeholder="Email">
<input name="office" placeholder="Office (e.g. Office 1)">
<select name="cycle">{''.join(f'<option>{c}</option>' for c in CYCLES)}</select>
<input name="fee" type="number" step="0.01" placeholder="Usual fee">
<button>Add client</button></p></form>
<table><tr><th>Client</th><th>GSTIN</th><th>Office</th><th>Cycle</th>{'<th>Fee</th>' if u[1] == 'admin' else ''}<th>Active</th>{'<th>Added</th>' if u[1] == 'admin' else ''}<th></th></tr>{tr}</table><p class="muted">Cycle and fee are optional when a client is added. Set them later with Edit, or tick “Save this amount as usual fee” when you make the client’s first bill — from then on that amount is pre-filled for new bills.</p>"""
        self.send_html(page("Clients", u, body))

    def bills_page(self, u, qs):
        con = db()
        clients = con.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
        status = qs.get("status", [""])[0]
        sql = """SELECT b.*, c.name AS cname FROM bills b JOIN clients c ON c.id=b.client_id"""
        args = []
        if status:
            sql += " WHERE b.status=?"; args.append(status)
        rows = con.execute(sql + " ORDER BY b.id DESC", args).fetchall()
        if u[1] != "admin":
            rows = [r for r in rows if r["created_by"] == u[0]]
            firms = con.execute("SELECT DISTINCT issued_by FROM bills WHERE issued_by<>'' AND issued_by IS NOT NULL AND created_by=? ORDER BY issued_by", (u[0],)).fetchall()
        else:
            firms = con.execute("SELECT DISTINCT issued_by FROM bills WHERE issued_by<>'' AND issued_by IS NOT NULL ORDER BY issued_by").fetchall()
        _cash = cash_by_bill(con)
        _tds = tds_by_bill(con)
        con.close()
        firm_opts = "".join(f"<option>{esc(r['issued_by'])}</option>" for r in firms)
        firm_filter = qs.get("firm", [""])[0]
        if firm_filter:
            rows = [r for r in rows if (r["issued_by"] or "") == firm_filter]
        kind_filter = qs.get("kind", [""])[0]
        if kind_filter:
            rows = [r for r in rows if (r["bill_kind"] or "Final") == kind_filter]
        fy_filter = qs.get("fy", [""])[0]
        if fy_filter:
            rows = [r for r in rows if fiscal_year(r["bill_date"]) == fy_filter]
        if qs.get("not_approved", [""])[0] == "1":
            rows = [r for r in rows if is_not_approved(r)]
        search = qs.get("search", [""])[0].lower()
        if search:
            rows = [r for r in rows if search in r["bill_no"].lower() or search in r["cname"].lower() or search in (r["heading"] or "").lower()]
        fy_opts = "".join(f"<option {'selected' if f == fy_filter else ''}>{f}</option>" for f in sorted({fiscal_year(r["bill_date"]) for r in rows if fiscal_year(r["bill_date"])}, reverse=True))
        # Quick bill groups (24 Dec 2026): All bills / Billed but not
        # yet paid / Part-paid / Completed / Outstanding / Not
        # approved. Billed but not yet paid = Sent / Overdue with no
        # cash and no TDS recorded at all. Completed = Paid + Settled
        # (the Closed bills definition). Outstanding = Sent /
        # Part-paid / Overdue bills with a balance still due.
        bill_group = qs.get("bill_group", [""])[0]
        if bill_group not in ("unpaid", "part-paid", "completed",
                              "outstanding", "not-approved"):
            bill_group = ""
        if bill_group == "unpaid":
            rows = [r for r in rows if r["status"] in ("Sent", "Overdue")
                    and _cash_received(r, _cash) <= 0
                    and _tds.get(r["id"], 0) <= 0]
        elif bill_group == "part-paid":
            rows = [r for r in rows if r["status"] == "Part-paid"]
        elif bill_group == "completed":
            rows = [r for r in rows if r["status"] in ("Paid", "Settled")]
        elif bill_group == "outstanding":
            rows = [r for r in rows if r["status"] in OPEN_STATUSES
                    and _balance_due(r, _cash, _tds) > 0]
        elif bill_group == "not-approved":
            rows = [r for r in rows if is_not_approved(r)]
        # Paid / Remaining tabs: same bills as listed above, Drafts
        # never counted. The Paid tab lists bills with cash received;
        # the Remaining tab lists bills with a balance still due.
        view = qs.get("view", [""])[0]
        if view not in ("paid", "remaining"):
            view = ""
        _counted = [r for r in rows if counts_toward_billing(r)]
        _paid_total = sum(_cash_received(r, _cash) for r in _counted
                          if not is_not_approved(r))
        _remaining_total = sum(_balance_due(r, _cash, _tds) for r in _counted)
        if view == "paid":
            rows = [r for r in _counted if _cash_received(r, _cash) > 0
                    and not is_not_approved(r)]
        elif view == "remaining":
            rows = [r for r in _counted if _balance_due(r, _cash, _tds) > 0]

        def _amt_cells(r):
            if not view:
                return ""
            return (f"<td class='amt'>&#8377;{_cash_received(r, _cash):,.2f}</td>"
                    f"<td class='amt'>&#8377;{_tds.get(r['id'], 0):,.2f}</td>"
                    f"<td class='amt'>&#8377;{_balance_due(r, _cash, _tds):,.2f}</td>")

        tr = "".join(f"<tr{row_class(r)}><td><a href='/bills/{r['id']}'>{esc(r['bill_no'])}</a></td><td><a href='/clients/{r['client_id']}'>{esc(r['cname'])}</a></td>"
                     f"<td>{esc(r['bill_kind'] or 'Final')}</td><td>{esc(r['heading'] or '')}</td><td>{esc(r['period_label'])}</td><td>{fiscal_year(r['bill_date'])}</td><td>{esc(r['bill_date'])}</td>"
                     f"{'<td class=\'amt\'>&#8377;' + format(r['total'], ',.2f') + '</td>' if u[1] == 'admin' else ''}{_amt_cells(r)}<td>{badge(r['status'])}{not_approved_badge(r)}</td><td>{esc(r['created_by'])}</td><td>{esc(r['issued_by'] or '')}</td>{'<td>' + fmt_ts(r['created_at']) + '</td>' if u[1] == 'admin' else ''}<td><a href='/edit-bill/{r['id']}'>Edit</a></td></tr>" for r in rows)
        filt = "".join(f"<option value='{s}' {'selected' if s == status else ''}>{s or 'All statuses'}</option>" for s in [""] + STATUSES)

        def _group_url(name):
            params = {}
            for k in ("search", "firm", "fy", "kind"):
                v = qs.get(k, [""])[0]
                if v:
                    params[k] = v
            if name:
                params["bill_group"] = name
            return "/bills" + ("?" + urllib.parse.urlencode(params)
                               if params else "")

        group_tabs_html = "<div class='tabs'>" + "".join(
            f"<a class='tab{' active' if bill_group == name else ''}' "
            f"href='{_group_url(name)}'>{label}</a>"
            for name, label in (("", "All bills"),
                                ("unpaid", "Billed but not yet paid"),
                                ("part-paid", "Part-paid bills"),
                                ("completed", "Completed bills"),
                                ("outstanding", "Outstanding bills"),
                                ("not-approved", "Not approved bills"))
        ) + "</div>"

        def _bill_tab_url(name):
            params = {}
            for k in ("search", "status", "firm", "fy", "kind", "not_approved", "bill_group"):
                v = qs.get(k, [""])[0]
                if v:
                    params[k] = v
            params["view"] = name
            return "/bills?" + urllib.parse.urlencode(params)

        tabs_html = _paid_remaining_tabs(view, _paid_total, _remaining_total, _bill_tab_url)
        if view == "paid":
            summary_html = (f"<p><b>Total cash received on these bills: &#8377;{_paid_total:,.2f}</b> "
                            f"<span class='muted'>({len(rows)} bill(s))</span></p>")
        elif view == "remaining":
            summary_html = (f"<p><b>Total still due on these bills: &#8377;{_remaining_total:,.2f}</b> "
                            f"<span class='muted'>({len(rows)} bill(s))</span></p>")
        else:
            summary_html = ""
        upload_form = """<form method="post" action="/upload-bill" enctype="multipart/form-data"><p><input type="file" name="bill_pdf" accept=".pdf,application/pdf" required> <button>Upload a bill PDF</button> <span class="muted">Upload a bill PDF — ours or any other — and the bill form will be filled in as far as it can be read, for you to check and complete.</span></p></form>"""
        body = upload_form + add_bill_form_html(clients, firms) + group_tabs_html + f"""<form method="get">{'<input type="hidden" name="bill_group" value="' + bill_group + '">' if bill_group else ''}<input name="search" placeholder="Search bill, client or heading" value="{esc(qs.get("search", [""])[0])}">
<select name="status" onchange="this.form.submit()">{filt}</select>
<select name="firm" onchange="this.form.submit()"><option value="">All firms</option>{firm_opts}</select>
<select name="fy" onchange="this.form.submit()"><option value="">All fiscal years</option>{fy_opts}</select>
<select name="kind" onchange="this.form.submit()"><option value="">All kinds</option><option {'selected' if qs.get("kind", [""])[0] == 'Final' else ''}>Final</option><option {'selected' if qs.get("kind", [""])[0] == 'Pro forma' else ''}>Pro forma</option></select>
<select name="not_approved" onchange="this.form.submit()"><option value="">All bills</option><option value="1" {'selected' if qs.get("not_approved", [""])[0] == '1' else ''}>Not approved only</option></select> <button>Search</button></form>
{tabs_html}
{summary_html}
<table><tr><th>Bill no.</th><th>Client</th><th>Kind</th><th>Heading</th><th>Period</th><th>Fiscal year</th><th>Date</th>{"<th style=\"text-align:right\">Total</th>" if u[1] == "admin" else ""}{"<th style='text-align:right'>Paid</th><th style='text-align:right'>TDS</th><th style='text-align:right'>Balance due</th>" if view else ""}<th>Status</th><th>Created by</th><th>Issued by</th>{"<th>Put in</th>" if u[1] == "admin" else ""}<th></th></tr>{tr}</table>
<p>To change a bill's status, use the form below: bill number + new status.</p>
<form method="post" action="/bill-status"><p><input name="bill_no" placeholder="Bill no. e.g. BILL-2026-0001" required>
<select name="status">{''.join(f'<option>{s}</option>' for s in STATUSES)}</select>
<button>Update status</button></p></form>"""
        self.send_html(page("Bills", u, body))

    def handle_upload_bill(self, u):
        """POST /upload-bill: read one bill PDF and show the Add Bill form
        pre-filled from it. Any readable PDF is accepted — our own
        proformas are parsed in full; other bills (including scanned,
        image-only PDFs with no text layer) open the form pre-filled as
        far as possible, with the client name guessed from the file
        name, for the user to complete. Only non-PDF files and files
        over 5 MB are rejected. The file is never stored. Saving still
        goes through the normal POST /bills, so its duplicate check,
        numbering and totals logic apply untouched."""
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("multipart/form-data"):
            return self.send_html(page("Upload a bill PDF", u,
                "<p class='red'>That upload was not sent as a file. Go back and choose a PDF file.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length > MAX_UPLOAD_BYTES:
            self.rfile.read(length)
            return self.send_html(page("Upload a bill PDF", u,
                "<p class='red'>That file is over 5 MB. Upload a smaller PDF.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
        raw = self.rfile.read(length)
        msg = email.message_from_bytes(
            b"Content-Type: " + ctype.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw,
            policy=email_policy.default)
        filename = None
        data = None
        for part in msg.iter_parts():
            fn = part.get_filename()
            if fn:
                filename = fn
                data = part.get_payload(decode=True)
                break
        if not filename or data is None:
            return self.send_html(page("Upload a bill PDF", u,
                "<p class='red'>No file was chosen. Go back and choose a proforma invoice PDF.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
        if len(data) > MAX_UPLOAD_BYTES:
            return self.send_html(page("Upload a bill PDF", u,
                "<p class='red'>That file is over 5 MB. Upload a smaller PDF.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
        if not filename.lower().endswith(".pdf") or data[:5] != b"%PDF-":
            return self.send_html(page("Upload a bill PDF", u,
                "<p class='red'>Only PDF files can be uploaded.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
        parsed = parse_proforma_pdf(data)
        # A bill that is not one of our proformas (or a scanned,
        # image-only PDF) is never rejected: the form opens pre-filled
        # as far as possible and the user completes the rest.
        unread = parsed["invoice_no"] is None and parsed["amount"] is None
        con = db()
        clients = con.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
        if u[1] != "admin":
            firms = con.execute("SELECT DISTINCT issued_by FROM bills WHERE issued_by<>'' AND issued_by IS NOT NULL AND created_by=? ORDER BY issued_by", (u[0],)).fetchall()
        else:
            firms = con.execute("SELECT DISTINCT issued_by FROM bills WHERE issued_by<>'' AND issued_by IS NOT NULL ORDER BY issued_by").fetchall()
        warnings = list(parsed["warnings"])
        matched = find_client(con, parsed["billed_gstin"], parsed["billed_block"])
        client_id = matched["id"] if matched else None
        new_client_note = ""
        new_client_name = ""
        new_client_gstin = ""
        if client_id is None and parsed["billed_name"] and " " not in parsed["billed_name"]:
            # OCR dropped the spaces in the company name; if the file
            # name spells the same name with spaces, prefer that.
            guessed = client_name_from_filename(filename)
            if guessed and (_norm_name(guessed).replace(" ", "")
                            == _norm_name(parsed["billed_name"]).replace(" ", "")):
                parsed["billed_name"] = guessed
        if client_id is None and not parsed["billed_name"]:
            # Nothing readable in the PDF: guess the client from the
            # file name and match that against the tracker.
            guessed = client_name_from_filename(filename)
            if guessed:
                matched = find_client(con, None, guessed)
                if matched:
                    client_id = matched["id"]
                else:
                    parsed["billed_name"] = guessed
        if client_id is None:
            if parsed["billed_name"]:
                # Not in the tracker yet: offer to add the company
                # automatically when the bill is saved (below, in POST /bills).
                new_client_name = parsed["billed_name"]
                new_client_gstin = parsed["billed_gstin"] or ""
                _nc_desc = new_client_name + (" (" + new_client_gstin + ")" if new_client_gstin else " (no GSTIN)")
                new_client_note = (f"<p><b>New client — {esc(_nc_desc)}</b> is not in the tracker yet. "
                                   "It will be added automatically when you save this bill. "
                                   "Pick an existing client from the dropdown instead if this is the wrong company, "
                                   "or correct the name below.</p>")
            else:
                warnings.append("The billed client could not be matched to the tracker — pick the client below, or add the client first.")
        con.close()
        today = now_ist().date()
        if unread:
            warnings = ["Fill the details yourself for this bill."]
        bill_date = parsed["bill_date"] or today.isoformat()
        try:
            due_date = (date.fromisoformat(bill_date) + timedelta(days=30)).isoformat()
        except ValueError:
            due_date = ""
        if not parsed["bill_date"] and not unread:
            warnings.append("Bill date was not found on the invoice — today's date is filled in; change it below if needed.")
        period = parsed["fy"] or fiscal_year(bill_date)
        if not parsed["fy"] and not unread:
            warnings.append("Financial year was not found on the invoice — check the period below.")
        if parsed["amount"] is None and not unread:
            warnings.append("Amount was not found on the invoice — fill it in below.")
        if parsed["amount"] is not None and parsed["total_payable"] is not None:
            computed = round(parsed["amount"] * (1 + (parsed["gst_percent"] or 0) / 100), 2)
            if abs(computed - parsed["total_payable"]) > 0.01:
                warnings.append(f"Total on the invoice (Rs {parsed['total_payable']:,.2f}) does not match amount + GST (Rs {computed:,.2f}) — check the amount and GST % below.")
        vals = {
            "client_id": client_id or "",
            "client_unmatched": client_id is None and not new_client_name,
            "new_client_name": new_client_name,
            "new_client_gstin": new_client_gstin,
            "bill_kind": "Pro forma" if parsed["invoice_no"] else "Final",
            "period_label": period,
            "heading": _heading_from_matter(parsed["matter"]),
            "bill_date": bill_date,
            "due_date": due_date,
            "amount": ("%.2f" % parsed["amount"]) if parsed["amount"] is not None else "",
            "gst_percent": parsed["gst_percent"] if parsed["gst_percent"] is not None else 18,
            "status": "Sent",
            "issued_by": parsed["issuer"] or "",
            "notes": ("SAC " + parsed["sac"]) if parsed["sac"] else "",
        }
        if parsed["invoice_no"]:
            ref = "<p>Parsed from proforma <b>" + esc(parsed["invoice_no"]) + "</b>"
            if parsed["issuer"]:
                ref += " — " + esc(parsed["issuer"])
            ref += ". Check every field below, then save. The bill number is generated when you save.</p>"
        else:
            ref = ("<p>Uploaded <b>" + esc(filename) + "</b>. Check every field below, "
                   "fill in anything missing, then save. The bill number is generated when you save.</p>")
        warn_html = "".join(f"<p class='red'>{esc(w)}</p>" for w in warnings)
        body = ref + new_client_note + warn_html + add_bill_form_html(clients, firms, vals) + "<p><a href='/bills'>Back to Bills</a></p>"
        return self.send_html(page("Add bill from uploaded PDF", u, body))

    def not_billed_page(self, u):
        con = db()
        clients = con.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
        missing = []
        for c in clients:
            if c["cycle"] == "One-time":
                continue
            p = current_period(c["cycle"])
            hit = con.execute("SELECT 1 FROM bills WHERE client_id=? AND period_label=?",
                              (c["id"], p)).fetchone()
            if not hit:
                missing.append((c, p))
        con.close()
        if not missing:
            body = "<p><b>Nothing missing.</b> Every active client has a bill for the current period.</p>"
        else:
            tr = "".join(f"<tr><td>{esc(c['name'])}</td><td>{esc(c['office'])}</td>"
                         f"<td>{esc(c['cycle'])}</td><td>{esc(p)}</td></tr>" for c, p in missing)
            body = f"""<div class="card warn">These <b>{len(missing)}</b> clients have
<b>no bill for the current period</b>. This is the list to clear before month-end.</div>
<table><tr><th>Client</th><th>Office</th><th>Cycle</th><th>Period missing</th></tr>{tr}</table>"""
        self.send_html(page("Not billed yet", u, body))

    def bill_detail_page(self, u, bill_id):
        con = db()
        r = con.execute("""SELECT b.*, c.name AS cname, c.gstin AS cgstin, c.contact AS ccontact,
            c.email AS cemail, c.office AS coffice FROM bills b
            JOIN clients c ON c.id=b.client_id WHERE b.id=?""", (bill_id,)).fetchone()
        _pays = con.execute("SELECT * FROM payments WHERE bill_id=? ORDER BY id", (bill_id,)).fetchall() if r else []
        _firm_names = [x["issued_by"] for x in con.execute(
            "SELECT DISTINCT issued_by FROM bills WHERE issued_by<>'' AND issued_by IS NOT NULL ORDER BY issued_by").fetchall()]
        con.close()
        _ru_names = list(RECEIVED_UNDER_NAMES)
        for _n in _firm_names:
            if _n not in _ru_names and _n not in RECEIVED_UNDER_EXCLUDED:
                _ru_names.append(_n)
        _ru_opts = '<option value="">Same name as billed (leave blank)</option>' + "".join(
            f'<option value="{esc(_n)}">{esc(_n)}</option>' for _n in _ru_names)
        if not r:
            return self.send_html(page("Bill not found", u, "<p>No such bill.</p>"), 404)
        if u[1] != "admin" and r["created_by"] != u[0]:
            return self.send_html(page("Bill", u, "<p>You can only see bills you put in.</p>"), 403)
        paid = r["amount_paid"] or 0
        _na_cash = sum(py["amount"] for py in _pays if is_not_approved_cash(py))
        paid_display = paid + _na_cash
        tds = sum((py["tds_amount"] or 0) for py in _pays)
        balance = r["total"] - paid_display - tds
        _pay_rows = "".join(f"<tr><td>{esc(py['pay_date']) or '-'}</td><td class='amt'>&#8377;{py['amount']:,.2f}</td>"
            f"<td class='amt'>&#8377;{(py['tds_amount'] or 0):,.2f}</td>"
            f"<td>{esc(py['mode']) or ''}</td><td>{('Paid by: ' + esc(py['paid_by'])) if py['paid_by'] else ''}</td><td>{('Received under: ' + esc(py['received_under'])) if ('received_under' in py.keys() and py['received_under']) else ''}</td><td>{esc(py['note']) or ''}</td><td>{esc(py['recorded_by']) or ''}</td>"
            f"<td>{'Not approved cash — not in Paid total' if is_not_approved_cash(py) else ('Final settlement' if py['final_settlement'] else '')}</td></tr>" for py in _pays)
        _pay_sum = sum(py["amount"] for py in _pays if not is_not_approved_cash(py))
        if paid > _pay_sum + 0.01:
            _pay_rows += f"<tr><td>-</td><td class='amt'>&#8377;{paid - _pay_sum:,.2f}</td><td class='amt'>&#8377;0.00</td><td colspan='5' class='muted'>Earlier payments (before payment history tracking)</td></tr>"
        _gst_rate = r["gst_percent"] or 0
        _pay_table = f"""<div class="card"><b>Payment history</b>
<table><tr><th>Date</th><th style="text-align:right">Amount</th><th style="text-align:right">TDS</th><th>Mode</th><th>Paid by</th><th>Received under</th><th>Note</th><th>Recorded by</th><th></th></tr>{_pay_rows if _pay_rows else '<tr><td colspan="9" class="muted">No payments recorded yet.</td></tr>'}</table>
<p class="muted">GST portion of a payment (at { _gst_rate:.0f}%): amount x {_gst_rate:.0f} / (100 + {_gst_rate:.0f}). For a part payment, that is the part-bill GST for that payment. TDS is tax the client deducted — it is not money received.</p></div>"""
        _cash_settle_form = ""
        if is_not_approved(r) and r["status"] not in ("Settled", "Paid", "Balance billed"):
            _cash_settle_form = f"""<form method="post" action="/bill-cash-settle"><input type="hidden" name="bill_id" value="{bill_id}">
<label style="display:block">Cash amount received (₹)<br><input name="cash_amount" type="number" step="0.01" min="0" placeholder="Cash amount received" required></label>
<button>Mark settled — cash payment</button>
<p class="muted">Records this cash amount as a payment and marks the bill Settled. The unpaid GST balance is written off — it will not show as outstanding. The bill stays marked Not approved (yellow), and this cash amount is not counted in the Paid totals.</p></form>"""
        _remove_na_form = ""
        if is_not_approved(r):
            _remove_na_form = (f'<form method="post" action="/bill-not-approved">'
                f'<input type="hidden" name="bill_id" value="{bill_id}">'
                f'<input type="hidden" name="not_approved" value="0">'
                f'<button class="linklike">Remove not approved mark</button></form>')
        if u[1] != "admin":
            self.send_html(page(f"Invoice {r['bill_no']}", u, f"""<div class="card{' not-approved' if is_not_approved(r) else ''}"><div class="invoice-head"><div>
<h2>Invoice {esc(r['bill_no'])}</h2><p><b>{esc(r['heading'] or '')}</b></p><p class="muted">Period: {esc(r['period_label'])} | Fiscal year: {fiscal_year(r['bill_date'])} | Kind: {esc(r['bill_kind'] or 'Final')}</p>
{'<p class="muted"><b>PRO FORMA BILL</b> — not a final tax invoice. Convert it to a final bill when the amount is agreed.</p>' if (r['bill_kind'] or '') == 'Pro forma' else ''}
{'<p class="muted"><b>Settled</b> — paid &#8377;' + format(paid_display, ',.2f') + ', balance &#8377;' + format(balance, ',.2f') + ' accepted as final settlement, not outstanding.</p>' if r['status'] == 'Settled' else ''}</div>
<div class="invoice-meta"><div>{badge(r['status'])}{not_approved_badge(r)}</div><div>Bill date: {esc(r['bill_date'])}</div>
<div>Due date: {esc(r['due_date']) or '-'}</div><div>Put in: {fmt_ts(r['created_at'])}</div></div></div>
<p><b>Issued by:</b> {esc(r['issued_by'] or '')}<br><b>Bill to:</b> {esc(r['cname'])}<br>{esc(r['cgstin'])}<br>{esc(r['ccontact'])} {esc(r['cemail'])}<br>Office: {esc(r['coffice'])}</p>
<table><tr><th>Description</th><th style="text-align:right">Amount</th></tr>
<tr><td>Professional services — {esc(r['period_label'])}<br><span class="muted">{esc(r['notes'])}</span></td>
<td class="amt">&#8377;{r['amount']:,.2f}</td></tr></table>
<table class="totals"><tr><td>Subtotal</td><td class="amt">&#8377;{r['amount']:,.2f}</td></tr>
<tr><td>GST ({r['gst_percent']:.0f}%)</td><td class="amt">&#8377;{r['total'] - r['amount']:,.2f}</td></tr>
<tr><td><b>Total</b></td><td class="amt"><b>&#8377;{r['total']:,.2f}</b></td></tr>
<tr><td>Paid{' (incl. not approved cash, not in Paid totals)' if _na_cash else ''}</td><td class="amt">&#8377;{paid_display:,.2f}</td></tr>
<tr><td>TDS deducted</td><td class="amt">&#8377;{tds:,.2f}</td></tr>
<tr><td><b>Balance due</b></td><td class="amt"><b>&#8377;{balance if r['status'] != 'Settled' else 0:,.2f}</b></td></tr>
{'<tr><td>Settled / written off</td><td class="amt">&#8377;' + format(balance, ',.2f') + '</td></tr>' if r['status'] == 'Settled' else ''}</table>
{_pay_table}
<p><button onclick="window.print()">Print / Save as PDF</button></p>
{_remove_na_form}
{_cash_settle_form}
{'<form method="post" action="/delete-bill" onsubmit="return confirm(\'Delete this bill? This cannot be undone.\')"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><button>Delete bill</button></form>'}
{'<form method="post" action="/convert-final"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><button>Convert to final bill</button></form>' if (r['bill_kind'] or '') == 'Pro forma' else ''}
{'<p class="muted">Balance billed separately as bill id ' + str(r['balance_bill_id']) + ' — this bill\'s remaining balance is tracked there, not here.</p>' if r['balance_bill_id'] else ''}
{'<form method="post" action="/raise-balance-bill"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><p><input name="bill_date" type="date" value="' + now_ist().strftime("%Y-%m-%d") + '" required> <button>Raise separate bill for balance</button></p><p class="muted">Creates a new bill for this bill\'s remaining balance (same client, same GST %). This bill then becomes “Balance billed” so the balance is not counted twice. Use this only when the part payment is NOT a final settlement — if it is, tick final settlement on the payment instead.</p></form>' if r['status'] == 'Part-paid' else ''}
<p class="muted">This bill only — no totals across clients are shown on the Dashboard.</p></div>
<div class="card"><b>Record payment</b>
<form method="post" action="/bill-payment"><input type="hidden" name="bill_id" value="{bill_id}">
<label style="display:block">Amount received (₹)<br><input name="amount" type="number" step="0.01" placeholder="Amount received" required></label>
<label style="display:block">TDS deducted by client (₹)<br><input name="tds_amount" type="number" step="0.01" min="0" value="0" placeholder="TDS deducted by client"></label>
<input name="pay_date" type="date">
<select name="mode"><option>Bank transfer</option><option>Cheque</option><option>UPI</option><option>Other</option></select>
<label style="display:block">Paid by (if a different person/company paid)<br><input name="paid_by" placeholder="Name of person/company who actually paid"></label>
<label style="display:block">Received under (if payment received in another name, e.g. billed under Narayan, received under Dinesh)<br><select name="received_under">{_ru_opts}</select></label>
<input name="note" placeholder="Note (e.g. cheque no., UTR)">
<label class="check-row"><input type="checkbox" name="final_settlement" value="1"> This payment is the final settlement — close this bill even if a balance remains</label>
<label class="check-row"><input type="checkbox" name="not_approved_cash" value="1"> Not approved — cash payment, settle this bill (GST charged, but paid in cash without GST)</label>
<button>Record payment</button></form>
<p class="muted">TDS deducted by the client is tax they withheld, not money received — it reduces the balance due but does not count as paid. Recording the full balance (received + TDS) marks the bill Paid; a part payment marks it Part-paid.</p></div>"""))
            return
        body = f"""<div class="card{' not-approved' if is_not_approved(r) else ''}"><div class="invoice-head"><div>
<h2>Invoice {esc(r['bill_no'])}</h2><p><b>{esc(r['heading'] or '')}</b></p><p class="muted">Period: {esc(r['period_label'])} | Fiscal year: {fiscal_year(r['bill_date'])} | Kind: {esc(r['bill_kind'] or 'Final')}</p>
{'<p class="muted"><b>PRO FORMA BILL</b> — not a final tax invoice. Convert it to a final bill when the amount is agreed.</p>' if (r['bill_kind'] or '') == 'Pro forma' else ''}
{'<p class="muted"><b>Settled</b> — paid &#8377;' + format(paid_display, ',.2f') + ', balance &#8377;' + format(balance, ',.2f') + ' accepted as final settlement, not outstanding.</p>' if r['status'] == 'Settled' else ''}</div>
<div class="invoice-meta"><div>{badge(r['status'])}{not_approved_badge(r)}</div><div>Bill date: {esc(r['bill_date'])}</div>
<div>Due date: {esc(r['due_date']) or '-'}</div><div>Put in: {fmt_ts(r['created_at'])}</div></div></div>
<p><b>Issued by:</b> {esc(r['issued_by'] or '')}<br><b>Bill to:</b> {esc(r['cname'])}<br>{esc(r['cgstin'])}<br>{esc(r['ccontact'])} {esc(r['cemail'])}<br>Office: {esc(r['coffice'])}</p>
<table><tr><th>Description</th><th style="text-align:right">Amount</th></tr>
<tr><td>Professional services — {esc(r['period_label'])}<br><span class="muted">{esc(r['notes'])}</span></td>
<td class="amt">&#8377;{r['amount']:,.2f}</td></tr></table>
<table class="totals"><tr><td>Subtotal</td><td class="amt">&#8377;{r['amount']:,.2f}</td></tr>
<tr><td>GST ({r['gst_percent']:.0f}%)</td><td class="amt">&#8377;{r['total'] - r['amount']:,.2f}</td></tr>
<tr><td><b>Total</b></td><td class="amt"><b>&#8377;{r['total']:,.2f}</b></td></tr>
<tr><td>Paid{' (incl. not approved cash, not in Paid totals)' if _na_cash else ''}</td><td class="amt">&#8377;{paid_display:,.2f}</td></tr>
<tr><td>TDS deducted</td><td class="amt">&#8377;{tds:,.2f}</td></tr>
<tr><td><b>Balance due</b></td><td class="amt"><b>&#8377;{balance if r['status'] != 'Settled' else 0:,.2f}</b></td></tr>
{'<tr><td>Settled / written off</td><td class="amt">&#8377;' + format(balance, ',.2f') + '</td></tr>' if r['status'] == 'Settled' else ''}</table>
{_pay_table}
<p><button onclick="window.print()">Print / Save as PDF</button></p>
{_remove_na_form}
{_cash_settle_form}
{'<form method="post" action="/delete-bill" onsubmit="return confirm(\'Delete this bill? Its payment history is also removed. This cannot be undone.\')"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><button>Delete bill (admin only)</button></form>' if u[1] == 'admin' else ''}
{'<form method="post" action="/convert-final"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><button>Convert to final bill</button></form>' if (r['bill_kind'] or '') == 'Pro forma' else ''}
{'<p class="muted">Balance billed separately as bill id ' + str(r['balance_bill_id']) + ' — this bill\'s remaining balance is tracked there, not here.</p>' if r['balance_bill_id'] else ''}
{'<form method="post" action="/raise-balance-bill"><input type="hidden" name="bill_id" value="' + str(bill_id) + '"><p><input name="bill_date" type="date" value="' + now_ist().strftime("%Y-%m-%d") + '" required> <button>Raise separate bill for balance</button></p><p class="muted">Creates a new bill for this bill\'s remaining balance (same client, same GST %). This bill then becomes “Balance billed” so the balance is not counted twice. Use this only when the part payment is NOT a final settlement — if it is, tick final settlement on the payment instead.</p></form>' if r['status'] == 'Part-paid' else ''}</div>
<div class="card"><b>Record payment</b>
<form method="post" action="/bill-payment"><input type="hidden" name="bill_id" value="{bill_id}">
<label style="display:block">Amount received (₹)<br><input name="amount" type="number" step="0.01" placeholder="Amount received" required></label>
<label style="display:block">TDS deducted by client (₹)<br><input name="tds_amount" type="number" step="0.01" min="0" value="0" placeholder="TDS deducted by client"></label>
<input name="pay_date" type="date">
<select name="mode"><option>Bank transfer</option><option>Cheque</option><option>UPI</option><option>Other</option></select>
<label style="display:block">Paid by (if a different person/company paid)<br><input name="paid_by" placeholder="Name of person/company who actually paid"></label>
<label style="display:block">Received under (if payment received in another name, e.g. billed under Narayan, received under Dinesh)<br><select name="received_under">{_ru_opts}</select></label>
<input name="note" placeholder="Note (e.g. cheque no., UTR)">
<label class="check-row"><input type="checkbox" name="final_settlement" value="1"> This payment is the final settlement — close this bill even if a balance remains</label>
<label class="check-row"><input type="checkbox" name="not_approved_cash" value="1"> Not approved — cash payment, settle this bill (GST charged, but paid in cash without GST)</label>
<button>Record payment</button></form>
<p class="muted">TDS deducted by the client is tax they withheld, not money received — it reduces the balance due but does not count as paid. Recording the full balance (received + TDS) marks the bill Paid; a part payment marks it Part-paid.</p></div>"""
        self.send_html(page(f"Invoice {r['bill_no']}", u, body))

    def client_detail_page(self, u, cid):
        con = db()
        c = con.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
        if not c:
            con.close()
            return self.send_html(page("Client not found", u, "<p>No such client.</p>"), 404)
        if u[1] != "admin":
            bills = con.execute("""SELECT * FROM bills WHERE client_id=? AND created_by=? ORDER BY id DESC""", (cid, u[0])).fetchall()
        else:
            bills = con.execute("""SELECT * FROM bills WHERE client_id=? ORDER BY id DESC""", (cid,)).fetchall()
        _tds = tds_by_bill(con)
        _cash = cash_by_bill(con)
        con.close()
        _tot = billing_totals(bills, _cash, _tds)
        billed, paid, tds = _tot["billed"], _tot["paid"], _tot["tds"]
        settled_writeoff, outstanding = _tot["writeoff"], _tot["outstanding"]
        draft_total = sum(b["total"] for b in bills if (b["status"] or "") == "Draft")
        tr = "".join(f"<tr{row_class(b)}><td><a href='/bills/{b['id']}'>{esc(b['bill_no'])}</a></td><td>{esc(b['heading'] or '')}</td><td>{esc(b['period_label'])}</td><td>{fiscal_year(b['bill_date'])}</td>"
                     f"<td>{esc(b['bill_date'])}</td><td class='amt'>&#8377;{b['total']:,.2f}</td>"
                     f"<td class='amt'>&#8377;{(b['amount_paid'] or 0):,.2f}</td><td>{badge(b['status'])}{not_approved_badge(b)}</td>"
                     f"<td>{esc(b['issued_by'] or '')}</td><td>{fmt_ts(b['created_at'])}</td></tr>" for b in bills)
        scope = "Your bills for this client only." if u[1] != "admin" else "All bills for this client."
        edit = f"<a href='/edit-client/{cid}'>Edit client</a>" if u[1] == "admin" or c["created_by"] == u[0] else ""
        delete = ("<form method=\"post\" action=\"/delete-client\" onsubmit=\"return confirm('Delete this client? This cannot be undone.');\">"
                  f"<input type=\"hidden\" name=\"client_id\" value=\"{cid}\"><button>Delete client</button></form>") if u[1] == "admin" or c["created_by"] == u[0] else ""
        body = f"""<div class="card"><h2>{esc(c['name'])}</h2>
<p>{esc(c['gstin'])}<br>{esc(c['contact'])} {esc(c['phone'])} {esc(c['email'])}<br>Office: {esc(c['office'])} | Cycle: {esc(c['cycle'])} | Usual fee: &#8377;{c['fee']:,.2f}</p>
<p>{edit}</p>{delete}</div>
<div class="card"><b>Bills for this client</b> <span class="muted">{scope}</span>
<table><tr><th>Bill</th><th>Heading</th><th>Period</th><th>Fiscal year</th><th>Date</th><th style="text-align:right">Total</th><th style="text-align:right">Paid</th><th>Status</th><th>Issued by</th><th>Put in</th></tr>{tr}</table>
<table class="totals"><tr><td><b>Total for this client</b></td><td class="amt"><b>&#8377;{billed:,.2f}</b></td></tr>
<tr><td>Paid</td><td class="amt">&#8377;{paid:,.2f}</td></tr>
<tr><td>TDS deducted</td><td class="amt">&#8377;{tds:,.2f}</td></tr>
<tr><td>Settled / written off for this client</td><td class="amt">&#8377;{settled_writeoff:,.2f}</td></tr>
<tr><td><b>Outstanding for this client</b></td><td class="amt"><b>&#8377;{outstanding:,.2f}</b></td></tr>
<tr><td>Draft bills for this client (not in totals above)</td><td class="amt">&#8377;{draft_total:,.2f}</td></tr></table>
<p class="muted">This is money for this one client only — the Dashboard never totals across all clients for staff.</p></div>"""
        self.send_html(page(c["name"], u, body))

    def edit_client_page(self, u, cid):
        con = db()
        r = con.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
        con.close()
        if not r:
            return self.send_html(page("Client not found", u, "<p>No such client.</p>"), 404)
        if u[1] != "admin" and r["created_by"] != u[0]:
            return self.send_html(page("Edit client", u, "<p>You can only edit clients you put in.</p>"), 403)
        opts = "".join(f"<option {'selected' if c == r['cycle'] else ''}>{c}</option>" for c in CYCLES)
        body = f"""<form method="post" action="/client-edit"><input type="hidden" name="id" value="{cid}"><p>
<input name="name" value="{esc(r['name'])}" required>
<input name="gstin" value="{esc(r['gstin'])}" placeholder="GSTIN">
<input name="contact" value="{esc(r['contact'])}" placeholder="Contact person">
<input name="phone" value="{esc(r['phone'])}" placeholder="Phone">
<input name="email" value="{esc(r['email'])}" placeholder="Email">
<input name="office" value="{esc(r['office'])}" placeholder="Office">
<select name="cycle">{opts}</select>
<input name="fee" type="number" step="0.01" value="{r['fee']}" placeholder="Usual fee">
<button>Save client</button></p></form>
<p class="muted">Set the billing cycle and usual fee here the first time, and the fee will be pre-filled on future bills for this client.</p>"""
        self.send_html(page("Edit client", u, body))

    def edit_bill_page(self, u, bid):
        con = db()
        r = con.execute("""SELECT b.*, c.name AS cname FROM bills b JOIN clients c ON c.id=b.client_id WHERE b.id=?""", (bid,)).fetchone()
        con.close()
        if not r:
            return self.send_html(page("Bill not found", u, "<p>No such bill.</p>"), 404)
        if u[1] != "admin" and r["created_by"] != u[0]:
            return self.send_html(page("Edit bill", u, "<p>You can only edit bills you put in.</p>"), 403)
        opts = "".join(f"<option {'selected' if st == r['status'] else ''}>{st}</option>" for st in STATUSES)
        body = f"""<form method="post" action="/bill-edit"><input type="hidden" name="id" value="{bid}"><p>
Bill: <b>{esc(r['bill_no'])}</b> — {esc(r['cname'])}<br>
<input name="heading" value="{esc(r['heading'] or '')}" placeholder="Heading">
<input name="period_label" value="{esc(r['period_label'])}" required>
<input name="bill_date" type="date" value="{esc(r['bill_date'])}" required>
<input name="due_date" type="date" value="{esc(r['due_date']) or ''}">
<input name="amount" type="number" step="0.01" value="{r['amount']}" required>
<input name="gst_percent" type="number" step="0.01" value="{r['gst_percent']}">
<select name="status">{opts}</select>
<select name="bill_kind"><option {'selected' if (r['bill_kind'] or 'Final') == 'Final' else ''}>Final</option><option {'selected' if r['bill_kind'] == 'Pro forma' else ''}>Pro forma</option></select>
{f'<input name="created_by" value="{esc(r["created_by"] or "")}" placeholder="Created by (admin: reassign to another username)">' if u[1] == 'admin' else ''}
<input name="issued_by" value="{esc(r['issued_by'] or '')}" placeholder="Issued by (firm name)">
<input name="notes" value="{esc(r['notes'])}" placeholder="Notes">
<label class="check-row"><input type="checkbox" name="not_approved" value="1"{' checked' if is_not_approved(r) else ''}> Not approved (GST charged, but paid in cash without GST)</label>
<button>Save bill</button></p></form>
<p class="muted">Changing the amount recalculates the total with the GST % above.</p>"""
        self.send_html(page("Edit bill", u, body))

    def users_page(self, u):
        if u[1] != "admin":
            return self.send_html(page("Users", u, "<p>Only an admin can manage users.</p>"), 403)
        con = db()
        rows = con.execute("SELECT username, role FROM users ORDER BY username").fetchall()
        con.close()
        def _row(r):
            uname = esc(r['username'])
            if r['username'] == u[0]:
                actions = "<span class='muted'>This is you — use Change password for your own password, and you cannot remove yourself.</span>"
            else:
                actions = (f"<form method='post' action='/reset-password' style='display:inline'>"
                           f"<input type='hidden' name='username' value='{uname}'>"
                           f"<input name='password' type='password' placeholder='New password' required> "
                           f"<input name='confirm' type='password' placeholder='Type again' required> "
                           f"<button>Change password</button></form> "
                           f"<form method='post' action='/delete-user' style='display:inline' onsubmit=\"return confirm('Remove {uname}? Their bills, clients and activity stay in the tracker under their name — only their login stops working.')\">"
                           f"<input type='hidden' name='username' value='{uname}'>"
                           f"<button>Remove</button></form>")
            return f"<tr><td>{uname}</td><td>{esc(r['role'])}</td><td>{actions}</td></tr>"
        tr = "".join(_row(r) for r in rows)
        body = f"""<form method="post" action="/users"><p>
<input name="username" placeholder="New staff username" required>
<input name="password" id="pw1" type="password" placeholder="Password" required>
<input name="confirm" id="pw2" type="password" placeholder="Type password again" required>
<label class="check-row"><input type="checkbox" onclick="var a=document.getElementById('pw1'),b=document.getElementById('pw2');a.type=b.type=this.checked?'text':'password'"> Show password</label>
<button type="button" onclick="navigator.clipboard.writeText(document.getElementById('pw1').value);this.textContent='Copied!'">Copy password</button>
<select name="role"><option>staff</option><option>admin</option></select>
<button>Add user</button></p></form>
<table><tr><th>Username</th><th>Role</th><th>Actions</th></tr>{tr}</table>
<form method="post" action="/reassign"><p><b>Reassign entries (e.g. when staff leaves):</b><br>
<input name="from_user" placeholder="From username" required>
<input name="to_user" placeholder="To username" required>
<button>Reassign all bills and clients</button></p></form>
<p><b>Removing a staff member only stops their login.</b> Their bills, clients and activity stay in the tracker under their name, so nothing they put in is lost when they leave.</p>
<p>Give each staff member their own username with a password you set here.
Staff cannot change their own password — only an admin can, from this page.</p>"""
        self.send_html(page("Users", u, body))

    def export_csv(self):
        import csv, io
        con = db()
        rows = con.execute("""SELECT b.bill_no, c.name, b.period_label, b.bill_date,
            b.due_date, b.amount, b.gst_percent, b.total, b.status, b.notes, b.issued_by, b.heading, b.bill_date, b.not_approved
            FROM bills b JOIN clients c ON c.id=b.client_id ORDER BY b.id""").fetchall()
        con.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Bill no", "Client", "Period", "Fiscal year", "Date", "Due", "Amount", "GST %", "Total", "Status", "Notes", "Issued by", "Heading", "Not approved"])
        rows = [dict(r, _fy=fiscal_year(r["bill_date"]),
                     _na="Yes" if is_not_approved(r) else "") for r in rows]
        cols = ["bill_no", "name", "period_label", "_fy", "bill_date", "due_date",
                "amount", "gst_percent", "total", "status", "notes", "issued_by", "heading", "_na"]
        w.writerows([[r[c] for c in cols] for r in rows])
        data = buf.getvalue().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Disposition", "attachment; filename=bills.csv")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def export_xlsx(self):
        import io
        try:
            import openpyxl
        except ImportError:
            return self.send_html(page("Export Excel", self.user(), "<p>Excel export is not available on this server.</p>"), 500)
        con = db()
        wb = openpyxl.Workbook()
        def sheet(name, headers, rows, cols):
            ws = wb.active if name == "Bills" else wb.create_sheet(name)
            if name == "Bills":
                ws.title = name
            ws.append(headers)
            for r in rows:
                ws.append([r[c] for c in cols])
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = 18
        bills = con.execute("""SELECT b.id, b.bill_no, c.name, b.period_label, b.bill_date, b.due_date,
            b.amount, b.gst_percent, b.total, b.amount_paid, b.status, b.notes, b.created_by, b.issued_by, b.heading, b.not_approved
            FROM bills b JOIN clients c ON c.id=b.client_id ORDER BY b.id""").fetchall()
        clients = con.execute("SELECT * FROM clients ORDER BY name").fetchall()
        activity = con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500").fetchall()
        pays = con.execute("""SELECT b.bill_no, c.name, p.pay_date, p.amount, p.tds_amount, p.mode, p.paid_by, p.received_under, p.note, p.recorded_by, p.final_settlement, p.is_not_approved_cash
            FROM payments p JOIN bills b ON b.id=p.bill_id JOIN clients c ON c.id=b.client_id ORDER BY p.id""").fetchall()
        _cash = cash_by_bill(con)
        _tds = tds_by_bill(con)
        con.close()
        bills = [dict(b, _fy=fiscal_year(b["bill_date"]),
                      _na="Yes" if is_not_approved(b) else "") for b in bills]
        sheet("Bills", ["Bill no", "Client", "Period", "Fiscal year", "Date", "Due", "Amount", "GST %", "Total", "Paid", "Status", "Notes", "Created by", "Issued by", "Heading", "Not approved"],
              bills, ["bill_no", "name", "period_label", "_fy", "bill_date", "due_date", "amount", "gst_percent", "total", "amount_paid", "status", "notes", "created_by", "issued_by", "heading", "_na"])
        _tot = billing_totals(bills, _cash, _tds)
        _draft = sum(b["total"] for b in bills if (b["status"] or "") == "Draft")
        sheet("Summary", ["Figure", "Amount"], [
            {"f": "Billed (bills Sent, Final and pro forma)", "a": _tot["billed"]},
            {"f": "Cash received", "a": _tot["paid"]},
            {"f": "TDS deducted by clients", "a": _tot["tds"]},
            {"f": "Settled / written off", "a": _tot["writeoff"]},
            {"f": "Outstanding", "a": _tot["outstanding"]},
            {"f": "Draft bills (not counted above)", "a": _draft},
            {"f": "Not approved (GST charged, paid in cash without GST)", "a": not_approved_total(bills)},
        ], ["f", "a"])
        pays = [dict(p, _na_cash="Yes — not in Paid totals" if is_not_approved_cash(p) else "") for p in pays]
        sheet("Payments", ["Bill no", "Client", "Date", "Amount", "TDS", "Mode", "Paid by", "Received under", "Note", "Recorded by", "Final settlement", "Not approved cash"],
              pays, ["bill_no", "name", "pay_date", "amount", "tds_amount", "mode", "paid_by", "received_under", "note", "recorded_by", "final_settlement", "_na_cash"])
        sheet("Clients", ["Client", "GSTIN", "Contact", "Phone", "Email", "Office", "Cycle", "Fee", "Active", "Created by"],
              clients, ["name", "gstin", "contact", "phone", "email", "office", "cycle", "fee", "active", "created_by"])
        sheet("Activity", ["When", "Staff", "Action", "Detail"],
              activity, ["at", "username", "action", "detail"])
        buf = io.BytesIO()
        wb.save(buf)
        data = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        self.send_header("Content-Disposition", "attachment; filename=bill-tracker.xlsx")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        u = self.user()
        path = urllib.parse.urlparse(self.path).path
        if path == "/upload-bill":
            # Multipart body: read it here, not with form(), which only
            # understands url-encoded bodies.
            if not u:
                return self.redirect("/login")
            return self.handle_upload_bill(u)
        f = self.form()
        if path == "/login":
            role = check_pw(f.get("username", ""), f.get("password", ""))
            if not role:
                return self.send_html(page("Login", None, "<p class='red'>Wrong username or password.</p>"), 401)
            token = secrets.token_hex(24)
            SESSIONS[token] = (f["username"], role)
            self.send_response(303)
            self.send_header("Set-Cookie", f"session={token}; HttpOnly; Path=/; SameSite=Lax")
            self.send_header("Location", "/dashboard")
            self.end_headers()
            return
        if not u:
            return self.redirect("/login")
        if path == "/activity":
            con = db()
            rows = con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
            con.close()
            if u[1] != "admin":
                rows = [r for r in rows if r["username"] == u[0]]
            tr = "".join(f"<tr><td>{fmt_ts(r['at'])}</td><td><b>{esc(r['username'])}</b></td>"
                         f"<td>{esc(r['action'])}</td><td>{esc(r['detail'])}</td></tr>" for r in rows)
            return self.send_html(page("Activity — who did what", u, f"""<div class="card">
<p class="muted">Every entry, payment, status change and password change is recorded here with the staff member who did it and the time.</p>
<table><tr><th>When</th><th>Staff</th><th>Action</th><th>Detail</th></tr>{tr}</table></div>"""))
        if path.startswith("/edit-client/") and path.rsplit("/", 1)[-1].isdigit():
            return self.edit_client_page(u, int(path.rsplit("/", 1)[-1]))
        if path == "/change-password":
            if u[1] != "admin":
                return self.send_html(page("Change password", u, "<p>Only an admin can change passwords.</p>"), 403)
            if check_pw(u[0], f.get("current", "")) is None:
                return self.send_html(page("Change password", u, "<p class='red'>Current password is wrong.</p>"), 401)
            if f.get("new", "") != f.get("confirm", "") or len(f.get("new", "")) < 8:
                return self.send_html(page("Change password", u, "<p class='red'>New passwords do not match, or are shorter than 8 characters.</p>"), 400)
            con = db()
            salt = secrets.token_hex(16)
            h = hashlib.pbkdf2_hmac("sha256", f["new"].encode(), salt.encode(), 100000).hex()
            con.execute("UPDATE users SET pass_hash=?, salt=? WHERE username=?", (h, salt, u[0]))
            log_action(con, u[0], "Changed password", "")
            con.commit(); con.close()
            return self.send_html(page("Password changed", u, "<p><b>Password changed.</b> Use your new password next time you log in. <a href='/dashboard'>Back to Dashboard</a></p>"))
        if path == "/bill-payment":
            con = db()
            if u[1] != "admin":
                _own = con.execute("SELECT created_by FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                if not _own or _own["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Record payment", u, "<p>You can only record payments on bills you put in.</p>"), 403)
            r = con.execute("SELECT total, amount_paid FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
            if r:
                try:
                    amt = float(f.get("amount") or 0)
                    tds = float(f.get("tds_amount") or 0)
                except ValueError:
                    con.close()
                    return self.send_html(page("Record payment", u, "<p class='red'>The amount received and the TDS must be numbers.</p>"), 400)
                tds_so_far = con.execute("SELECT COALESCE(SUM(tds_amount),0) AS t FROM payments WHERE bill_id=?", (int(f["bill_id"]),)).fetchone()["t"] or 0
                remaining = r["total"] - (r["amount_paid"] or 0) - tds_so_far
                if amt <= 0 or tds < 0 or amt + tds > remaining + 0.01:
                    con.close()
                    return self.send_html(page("Record payment", u, f"<p class='red'>Amount received plus TDS (Rs {amt + tds:,.2f}) is more than the balance due on this bill (Rs {remaining:,.2f}). Check the figures and try again — nothing was recorded.</p>"), 400)
                new_paid = (r["amount_paid"] or 0) + amt
                new_tds = tds_so_far + tds
                _na_cash = bool(f.get("not_approved_cash"))
                if f.get("final_settlement") or _na_cash:
                    status = "Settled"
                else:
                    status = "Paid" if new_paid + new_tds >= r["total"] - 0.01 else "Part-paid"
                if _na_cash:
                    # Not-approved cash settles the bill but is kept out
                    # of amount_paid so it never enters Paid totals/tabs.
                    con.execute("UPDATE bills SET status=?, not_approved=1 WHERE id=?", (status, int(f["bill_id"])))
                else:
                    con.execute("UPDATE bills SET amount_paid=?, status=? WHERE id=?", (new_paid, status, int(f["bill_id"])))
                _paid_by = (f.get("paid_by") or "").strip()
                _received_under = (f.get("received_under") or "").strip()
                con.execute("""INSERT INTO payments (bill_id, pay_date, amount, mode, note, recorded_by, created_at, final_settlement, tds_amount, paid_by, received_under, is_not_approved_cash)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (int(f["bill_id"]), f.get("pay_date") or now_ist().strftime("%Y-%m-%d"), amt,
                     "Cash" if _na_cash else f.get("mode", ""),
                     ((f.get("note", "") + " — ") if f.get("note") else "") + "Not approved — cash payment, GST not paid" if _na_cash else f.get("note", ""),
                     u[0], now_ist().strftime("%Y-%m-%d %H:%M"),
                     1 if (f.get("final_settlement") or _na_cash) else 0, tds, _paid_by, _received_under,
                     1 if _na_cash else 0))
                log_action(con, u[0], "Recorded payment", f"Bill id {f['bill_id']}: Rs {amt:,.2f} received" + (" (not approved — cash payment, GST not paid)" if _na_cash else "") + (f" (paid by {_paid_by})" if _paid_by else "") + (f" (received under {_received_under})" if _received_under else "") + (f" + Rs {tds:,.2f} TDS deducted" if tds else "") + f" -> {status}" + (" (final settlement, balance Rs " + format(r["total"] - new_paid - new_tds, ",.2f") + " accepted)" if status == "Settled" else ""))
                con.commit()
            con.close()
            return self.redirect(f"/bills/{f['bill_id']}")
        con = db()
        try:
            if path == "/reset-password" and u[1] == "admin":
                if f.get("password") != f.get("confirm", "") or len(f.get("password", "")) < 8:
                    con.close()
                    return self.send_html(page("Error", u, "<p>New passwords do not match, or are shorter than 8 characters.</p>"), 400)
                salt = secrets.token_hex(16)
                h = hashlib.pbkdf2_hmac("sha256", f["password"].encode(), salt.encode(), 100000).hex()
                con.execute("UPDATE users SET pass_hash=?, salt=? WHERE username=?", (h, salt, f["username"]))
                log_action(con, u[0], "Changed user password", f["username"])
                con.commit(); con.close()
                return self.redirect("/users")
            if path == "/delete-user" and u[1] == "admin":
                target = f["username"]
                if target == u[0]:
                    con.close()
                    return self.send_html(page("Error", u, "<p>You cannot remove your own login.</p>"), 400)
                row = con.execute("SELECT role FROM users WHERE username=?", (target,)).fetchone()
                if not row:
                    con.close()
                    return self.send_html(page("Error", u, "<p>No such user.</p>"), 404)
                if row["role"] == "admin" and con.execute("SELECT COUNT(*) c FROM users WHERE role='admin'").fetchone()["c"] <= 1:
                    con.close()
                    return self.send_html(page("Error", u, "<p>Cannot remove the only admin.</p>"), 400)
                # Only the login is removed. Bills, clients and activity keep
                # created_by / username as plain text, so nothing they put in is deleted.
                con.execute("DELETE FROM users WHERE username=?", (target,))
                log_action(con, u[0], "Removed user", target)
                con.commit(); con.close()
                for tok in [t for t, v in list(SESSIONS.items()) if v[0] == target]:
                    SESSIONS.pop(tok, None)
                return self.redirect("/users")
            if path == "/raise-balance-bill":
                bill = con.execute("SELECT * FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                if not bill:
                    con.close()
                    return self.send_html(page("Balance bill", u, "<p>No such bill.</p>"), 404)
                if u[1] != "admin" and bill["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Balance bill", u, "<p>You can only raise a balance bill for bills you put in.</p>"), 403)
                if bill["status"] == "Settled":
                    con.close()
                    return self.send_html(page("Balance bill", u, "<p>This bill is already settled — there is no balance to bill separately.</p>"), 400)
                _tds_total = con.execute("SELECT COALESCE(SUM(tds_amount),0) AS t FROM payments WHERE bill_id=?", (bill["id"],)).fetchone()["t"] or 0
                balance = round(bill["total"] - (bill["amount_paid"] or 0) - _tds_total, 2)
                if balance <= 0:
                    con.close()
                    return self.send_html(page("Balance bill", u, "<p>There is no balance left on this bill.</p>"), 400)
                gst = bill["gst_percent"] or 0
                gst_amt = round(balance * gst / (100 + gst), 2) if gst else 0
                amt = round(balance - gst_amt, 2)
                new_no = next_bill_no(con, bill["bill_kind"] or "Final", bill["issued_by"] or "")
                cur = con.execute("""INSERT INTO bills (bill_no, client_id, period_label, bill_date, due_date,
                    amount, gst_percent, total, status, notes, created_by, issued_by, created_at, bill_kind, heading, not_approved)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (new_no, bill["client_id"], bill["period_label"], f.get("bill_date") or now_ist().strftime("%Y-%m-%d"),
                     bill["due_date"], amt, gst, balance, "Draft",
                     f"Balance bill for {bill['bill_no']} (part payment Rs {bill['amount_paid']:,.2f} received" + (f", TDS Rs {_tds_total:,.2f} deducted" if _tds_total else "") + f", balance Rs {balance:,.2f})",
                     u[0], bill["issued_by"] or "", now_ist().strftime("%Y-%m-%d %H:%M"), bill["bill_kind"] or "Final",
                     (("Balance — " + bill["heading"]) if bill["heading"] else "Balance bill"),
                     1 if is_not_approved(bill) else 0))
                new_id = cur.lastrowid if hasattr(cur, "lastrowid") else con.execute("SELECT id FROM bills WHERE bill_no=?", (new_no,)).fetchone()["id"]
                con.execute("UPDATE bills SET status='Balance billed', balance_bill_id=? WHERE id=?", (new_id, bill["id"]))
                log_action(con, u[0], "Raised balance bill", f"{bill['bill_no']} -> {new_no} for balance Rs {balance:,.2f}")
                con.commit(); con.close()
                return self.redirect(f"/bills/{new_id}")
            if path == "/bill-not-approved":
                _b = con.execute("SELECT * FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                if not _b:
                    con.close()
                    return self.send_html(page("Bill not found", u, "<p>No such bill.</p>"), 404)
                if u[1] != "admin" and _b["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Not approved", u, "<p>You can only mark bills you put in.</p>"), 403)
                _na = 1 if f.get("not_approved") == "1" else 0
                con.execute("UPDATE bills SET not_approved=? WHERE id=?", (_na, int(f["bill_id"])))
                log_action(con, u[0], "Marked bill not approved" if _na else "Removed not approved mark", _b["bill_no"])
                con.commit(); con.close()
                return self.redirect(f"/bills/{f['bill_id']}")
            if path == "/bill-cash-settle":
                _b = con.execute("SELECT * FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                if not _b:
                    con.close()
                    return self.send_html(page("Bill not found", u, "<p>No such bill.</p>"), 404)
                if u[1] != "admin" and _b["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Cash settlement", u, "<p>You can only settle bills you put in.</p>"), 403)
                if not is_not_approved(_b):
                    con.close()
                    return self.send_html(page("Cash settlement", u, f"<p class='red'>This bill is not marked Not approved. Tick 'Not approved — cash payment, settle this bill' in Record payment below instead.</p><p><a href='/bills/{f['bill_id']}'>Back to bill</a></p>"), 400)
                if _b["status"] in ("Settled", "Paid", "Balance billed"):
                    con.close()
                    return self.send_html(page("Cash settlement", u, f"<p class='red'>This bill is already {_b['status']} — it cannot be settled again.</p><p><a href='/bills/{f['bill_id']}'>Back to bill</a></p>"), 400)
                try:
                    cash = float(f.get("cash_amount") or 0)
                except ValueError:
                    con.close()
                    return self.send_html(page("Cash settlement", u, "<p class='red'>The cash amount must be a number.</p>"), 400)
                _tds_total = con.execute("SELECT COALESCE(SUM(tds_amount),0) AS t FROM payments WHERE bill_id=?", (_b["id"],)).fetchone()["t"] or 0
                _na_so_far = con.execute("SELECT COALESCE(SUM(amount),0) AS t FROM payments WHERE bill_id=? AND COALESCE(is_not_approved_cash,0)=1", (_b["id"],)).fetchone()["t"] or 0
                _remaining = _b["total"] - (_b["amount_paid"] or 0) - _tds_total - _na_so_far
                if cash <= 0 or cash > round(_remaining, 2) + 0.001:
                    con.close()
                    return self.send_html(page("Cash settlement", u, f"<p class='red'>Cash amount (Rs {cash:,.2f}) must be more than zero and not more than the balance due on this bill (Rs {_remaining:,.2f}). Nothing was recorded.</p><p><a href='/bills/{f['bill_id']}'>Back to bill</a></p>"), 400)
                # Cash is recorded in payment history but kept out of
                # amount_paid so it never enters Paid totals/tabs.
                con.execute("UPDATE bills SET status='Settled', not_approved=1 WHERE id=?", (_b["id"],))
                con.execute("""INSERT INTO payments (bill_id, pay_date, amount, mode, note, recorded_by, created_at, final_settlement, tds_amount, paid_by, received_under, is_not_approved_cash)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (_b["id"], now_ist().strftime("%Y-%m-%d"), cash, "Cash",
                     "Not approved — cash payment, GST not paid", u[0],
                     now_ist().strftime("%Y-%m-%d %H:%M"), 1, 0, "", "", 1))
                log_action(con, u[0], "Settled not approved bill — cash payment",
                           f"{_b['bill_no']}: Rs {cash:,.2f} cash received, balance Rs {_remaining - cash:,.2f} (GST not paid) written off -> Settled")
                con.commit(); con.close()
                return self.redirect(f"/bills/{f['bill_id']}")
            if path == "/delete-bill":
                _b = con.execute("SELECT * FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                if not _b:
                    con.close()
                    return self.send_html(page("Bill not found", u, "<p>No such bill.</p>"), 404)
                if u[1] != "admin" and _b["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Delete bill", u, "<p>You can only delete bills you put in.</p>"), 403)
                if u[1] != "admin":
                    _np = con.execute("SELECT COUNT(*) c FROM payments WHERE bill_id=?", (int(f["bill_id"]),)).fetchone()["c"]
                    if _np:
                        con.close()
                        return self.send_html(page("Delete bill", u, f"<p>This bill has payment(s) recorded — ask the admin to delete it.</p><p><a href='/bills/{f['bill_id']}'>Back to bill</a></p>"), 400)
                con.execute("DELETE FROM payments WHERE bill_id=?", (int(f["bill_id"]),))
                con.execute("DELETE FROM bills WHERE id=?", (int(f["bill_id"]),))
                _cl = con.execute("SELECT name FROM clients WHERE id=?", (_b["client_id"],)).fetchone()
                log_action(con, u[0], "DELETED bill - NOTIFY ADMIN",
                           f"{_b['bill_no']} | Client: {_cl['name'] if _cl else ''} | Rs {_b['total']:,.2f} | Period: {_b['period_label']} | Status was: {_b['status']} | Deleted by {u[0]}")
                con.commit(); con.close()
                return self.redirect("/bills")
            if path == "/delete-client":
                _c = con.execute("SELECT * FROM clients WHERE id=?", (int(f["client_id"]),)).fetchone()
                if not _c:
                    con.close()
                    return self.send_html(page("Client not found", u, "<p>No such client.</p>"), 404)
                if u[1] != "admin" and _c["created_by"] != u[0]:
                    con.close()
                    return self.send_html(page("Delete client", u, "<p>You can only delete clients you put in.</p>"), 403)
                _nb = con.execute("SELECT COUNT(*) c FROM bills WHERE client_id=?", (int(f["client_id"]),)).fetchone()["c"]
                if _nb:
                    con.close()
                    return self.send_html(page("Delete client", u, f"<p><b>{esc(_c['name'])}</b> has {_nb} bill(s) — move or delete those bills first.</p><p><a href='/clients/{f['client_id']}'>Back to client</a></p>"), 400)
                con.execute("DELETE FROM clients WHERE id=?", (int(f["client_id"]),))
                log_action(con, u[0], "DELETED client - NOTIFY ADMIN", f"{_c['name']} | Deleted by {u[0]}")
                con.commit(); con.close()
                return self.redirect("/clients")
            if path == "/reassign" and u[1] == "admin":
                _from, _to = f["from_user"], f["to_user"]
                if _from == _to:
                    con.close()
                    return self.send_html(page("Reassign", u, "<p>From and To are the same user.</p>"), 400)
                if not con.execute("SELECT 1 FROM users WHERE username=?", (_to,)).fetchone():
                    con.close()
                    return self.send_html(page("Reassign", u, "<p>To user does not exist.</p>"), 400)
                _nb = con.execute("UPDATE bills SET created_by=? WHERE created_by=?", (_to, _from)).rowcount
                _nc = con.execute("UPDATE clients SET created_by=? WHERE created_by=?", (_to, _from)).rowcount
                log_action(con, u[0], "Reassigned entries", f"{_from} -> {_to}: {_nb} bills, {_nc} clients")
                con.commit(); con.close()
                return self.send_html(page("Reassigned", u, f"<p><b>{_nb} bills and {_nc} clients</b> moved from {_from} to {_to}. The moved entries now belong to {_to} for staff-scope purposes; their history and amounts are unchanged.</p><p><a href='/users'>Back to Users</a></p>"))
            if path == "/convert-final":
                if u[1] != "admin":
                    _own = con.execute("SELECT created_by FROM bills WHERE id=?", (int(f["bill_id"]),)).fetchone()
                    if not _own or _own["created_by"] != u[0]:
                        con.close()
                        return self.send_html(page("Convert bill", u, "<p>You can only convert bills you put in.</p>"), 403)
                con.execute("UPDATE bills SET bill_kind='Final' WHERE id=?", (int(f["bill_id"]),))
                log_action(con, u[0], "Converted pro forma to final", f"Bill id {f['bill_id']}")
                con.commit(); con.close()
                return self.redirect(f"/bills/{f['bill_id']}")
            if path == "/bill-edit":
                if u[1] != "admin":
                    _own = con.execute("SELECT created_by FROM bills WHERE id=?", (int(f["id"]),)).fetchone()
                    if not _own or _own["created_by"] != u[0]:
                        con.close()
                        return self.send_html(page("Edit bill", u, "<p>You can only edit bills you put in.</p>"), 403)
                amt = float(f["amount"]); gst = float(f.get("gst_percent") or 18)
                con.execute("""UPDATE bills SET period_label=?, bill_date=?, due_date=?, amount=?, gst_percent=?,
                    total=?, status=?, notes=?, issued_by=?, bill_kind=?, heading=?, not_approved=? WHERE id=?""",
                    (f["period_label"], f["bill_date"], f.get("due_date") or None, amt, gst,
                     round(amt * (1 + gst / 100), 2), f.get("status", "Sent"), f.get("notes", ""),
                     f.get("issued_by", ""), f.get("bill_kind", "Final"), f.get("heading", ""),
                     1 if f.get("not_approved") else 0, int(f["id"])))
                if u[1] == "admin" and f.get("created_by"):
                    con.execute("UPDATE bills SET created_by=? WHERE id=?", (f["created_by"], int(f["id"])))
                log_action(con, u[0], "Edited bill", f"Bill id {f['id']}")
                con.commit(); con.close()
                return self.redirect("/bills")
            if path == "/client-edit":
                if u[1] != "admin":
                    _own = con.execute("SELECT created_by FROM clients WHERE id=?", (int(f["id"]),)).fetchone()
                    if not _own or _own["created_by"] != u[0]:
                        con.close()
                        return self.send_html(page("Edit client", u, "<p>You can only edit clients you put in.</p>"), 403)
                con.execute("""UPDATE clients SET name=?, gstin=?, contact=?, phone=?, email=?, office=?, cycle=?, fee=?
                    WHERE id=?""",
                    (f["name"], f.get("gstin", ""), f.get("contact", ""), f.get("phone", ""),
                     f.get("email", ""), f.get("office", ""), f.get("cycle", "Monthly"),
                     float(f.get("fee") or 0), int(f["id"])))
                log_action(con, u[0], "Updated client", f["name"] + " (cycle/fee set)")
                con.commit(); con.close()
                return self.redirect("/clients")
            if path == "/import-clients":
                if u[1] != "admin":
                    con.close()
                    return self.send_html(page("Import clients", u, "<p>Only an admin can import clients.</p>"), 403)
                import csv as _csv, io as _io
                added = skipped = 0
                existing = {(r["name"].lower()) for r in con.execute("SELECT name FROM clients").fetchall()}
                existing_gstin = {(r["gstin"]) for r in con.execute("SELECT gstin FROM clients WHERE gstin<>''").fetchall()}
                for row in _csv.reader(_io.StringIO(f.get("csv_text", ""))):
                    if not row or not row[0].strip():
                        continue
                    vals = [c.strip() for c in row] + [""] * 8
                    name, gstin = vals[0], vals[1]
                    if name.lower() in existing or (gstin and gstin in existing_gstin):
                        skipped += 1; continue
                    cycle = vals[6] if vals[6] in CYCLES else "Monthly"
                    try: fee = float(vals[7]) if vals[7] else 0
                    except ValueError: fee = 0
                    con.execute("""INSERT INTO clients (name, gstin, contact, phone, email, office, cycle, fee, created_by, created_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?)""",
                        (name, gstin, vals[2], vals[3], vals[4], vals[5], cycle, fee, u[0], now_ist().strftime("%Y-%m-%d %H:%M")))
                    existing.add(name.lower())
                    if gstin: existing_gstin.add(gstin)
                    added += 1
                log_action(con, u[0], "Imported clients", f"{added} added, {skipped} skipped (already present)")
                con.commit(); con.close()
                return self.send_html(page("Import clients", u, f"<p><b>{added} clients added, {skipped} skipped</b> (already present). Cycle and fee were left as given, or Monthly / 0 where blank — set them later on Clients &rarr; Edit, or via a first bill.</p><p><a href='/clients'>Back to Clients</a></p>"))
            if path == "/clients":
                con.execute("""INSERT INTO clients (name, gstin, contact, phone, email, office, cycle, fee, created_by, created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (f["name"], f.get("gstin", ""), f.get("contact", ""), f.get("phone", ""),
                     f.get("email", ""), f.get("office", ""), f.get("cycle", "Monthly"),
                     float(f.get("fee") or 0), u[0], now_ist().strftime("%Y-%m-%d %H:%M")))
                log_action(con, u[0], "Added client", f["name"])
            elif path == "/bills":
                if f.get("client_id") == "__new__":
                    # The uploaded bill's company is not in the tracker yet:
                    # add it now that the bill is being saved — never on
                    # upload alone. Re-check the match first, in case the
                    # client was added between the upload and this save.
                    _nc_name = (f.get("new_client_name") or "").strip()
                    _nc_gstin = (f.get("new_client_gstin") or "").strip().upper()
                    if not _nc_name:
                        con.close()
                        return self.send_html(page("Add bill", u, "<p class='red'>The new client name is missing — upload the bill again, or pick an existing client.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
                    _existing = find_client(con, _nc_gstin or None, _nc_name)
                    if _existing is not None:
                        f["client_id"] = str(_existing["id"])
                    else:
                        con.execute("""INSERT INTO clients (name, gstin, contact, phone, email, office, cycle, fee, created_by, created_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                            (_nc_name, _nc_gstin, "", "", "", "", "Monthly", 0, u[0], now_ist().strftime("%Y-%m-%d %H:%M")))
                        _created = find_client(con, _nc_gstin or None, _nc_name)
                        if _created is None:
                            con.close()
                            return self.send_html(page("Add bill", u, "<p class='red'>The new client could not be added — try again.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
                        f["client_id"] = str(_created["id"])
                        log_action(con, u[0], "Added client", _nc_name + " (from uploaded bill)")
                _dup = con.execute("""SELECT bill_no FROM bills WHERE client_id=? AND period_label=? AND bill_kind=? AND COALESCE(heading,'')=?
                    """, (int(f["client_id"]), f["period_label"], f.get("bill_kind", "Final"), f.get("heading", ""))).fetchone()
                if _dup:
                    con.close()
                    return self.send_html(page("Duplicate bill", u, f"<p>A bill already exists for this client, period, kind and heading: <b>{esc(_dup['bill_no'])}</b>. Change the heading or period, or edit that bill instead.</p><p><a href='/bills'>Back to Bills</a></p>"), 400)
                amt = float(f["amount"]); gst = float(f.get("gst_percent") or 18)
                con.execute("""INSERT INTO bills (bill_no, client_id, period_label, bill_date, due_date,
                    amount, gst_percent, total, status, notes, created_by, issued_by, created_at, bill_kind, heading, not_approved)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (next_bill_no(con, f.get("bill_kind", "Final"), f.get("issued_by", "")), int(f["client_id"]), f["period_label"], f["bill_date"],
                     f.get("due_date") or None, amt, gst, round(amt * (1 + gst / 100), 2),
                     f.get("status", "Sent"), f.get("notes", ""), u[0], f.get("issued_by", ""),
                     now_ist().strftime("%Y-%m-%d %H:%M"), f.get("bill_kind", "Final"), f.get("heading", ""),
                     1 if f.get("not_approved") else 0))
                if f.get("remember_fee"):
                    con.execute("UPDATE clients SET fee=? WHERE id=?", (amt, int(f["client_id"])))
                log_action(con, u[0], "Added bill", f"{f['period_label']} for client id {f['client_id']}")
            elif path == "/bill-status":
                if u[1] != "admin":
                    _own = con.execute("SELECT created_by FROM bills WHERE bill_no=?", (f["bill_no"],)).fetchone()
                    if not _own or _own["created_by"] != u[0]:
                        con.close()
                        return self.send_html(page("Bill status", u, "<p>You can only change bills you put in.</p>"), 403)
                con.execute("UPDATE bills SET status=? WHERE bill_no=?", (f["status"], f["bill_no"]))
                log_action(con, u[0], "Changed bill status", f"{f['bill_no']} -> {f['status']}")
            elif path == "/users" and u[1] == "admin":
                if f.get("password") != f.get("confirm", ""):
                    con.close()
                    return self.send_html(page("Error", u, "<p>Passwords do not match. Go back and type the password again.</p>"), 400)
                salt = secrets.token_hex(16)
                h = hashlib.pbkdf2_hmac("sha256", f["password"].encode(), salt.encode(), 100000).hex()
                con.execute("INSERT INTO users (username, pass_hash, salt, role) VALUES (?,?,?,?)",
                            (f["username"], h, salt, f.get("role", "staff")))
                log_action(con, u[0], "Added user", f["username"] + " (" + f.get("role", "staff") + ")")
            con.commit()
        except INTEGRITY_ERRORS:
            con.close()
            return self.send_html(page("Error", u, "<p>That username or bill already exists. Go back and try again.</p>"), 400)
        con.close()
        self.redirect("/clients" if path == "/clients" else "/users" if path == "/users" else "/bills")


if __name__ == "__main__":
    init_db()
    print(f"Bill Tracker running on http://0.0.0.0:{PORT}  (open http://localhost:{PORT} on this computer)")
    print("First login: admin / admin123  — change it on the Users page.")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
