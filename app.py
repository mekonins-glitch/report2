"""Daily station report: managers enter figures, head office gets the weekly report.

Run:  streamlit run app.py
"""
import hashlib
import hmac
import io
import os
import re
import sqlite3
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

STATIONS = ["Modjo E", "Koka", "Bote", "Meki", "Batu"]
# Starting accounts, created only the first time the app runs. After that, manage
# users inside the app (log in as admin) and change these passwords there.
# username: (full name, station, password). Station None = admin (Head Office).
USERS = {
    "modjo": ("Modjo E Manager", "Modjo E", "modjo123"),
    "koka":  ("Koka Manager", "Koka", "koka123"),
    "bote":  ("Bote Manager", "Bote", "bote123"),
    "meki":  ("Meki Manager", "Meki", "meki123"),
    "batu":  ("Batu Manager", "Batu", "batu123"),
    "admin": ("Head Office", None, "admin123"),
}

DB = Path(__file__).with_name("station_reports.db")
TODAY = datetime.now(timezone(timedelta(hours=3))).date()  # East Africa Time

# name -> (label, type, required)
FIELDS = {
    "entry_flow": ("Entry: traffic flow", int, True),
    "entry_manual": ("Entry: manual", int, True),
    "exit_flow": ("Exit: traffic flow", int, True),
    "exit_manual": ("Exit: manual", int, True),
    "rev_system": ("Revenue: system", float, True),
    "rev_manual": ("Revenue: manual", float, True),
    "paper_entry": ("Entry paper used", int, True),
    "paper_exit": ("Exit paper used", int, True),
    "gen_fuel": ("Generator fuel filled (L)", float, False),
    "hour_meter": ("Generator hour meter reading", float, False),
    "service_fuel": ("Service fuel filled (L)", float, False),
    "odometer": ("Odometer at fill (km)", int, False),
}

# Totals from the "Dec 21 - Dec 27, 2026" sheet, used as "Last Week" until daily data exists.
# Check Bote revenue. Fill hour_meter / odometer with the latest readings (None = unknown).
BASELINE_WEEK = date(2026, 12, 21)
BASELINE = {
    #          entry  exit   revenue   hour_meter odometer
    "Modjo E": (5021, 4109, 707820, None, None),
    "Koka":    (1993, 1566, 233840, None, None),
    "Bote":    (1221, 2292, 533390, None, None),
    "Meki":    (3632, 3498, 698590, None, None),
    "Batu":    (17878, 20274, 7287020, None, None),
}


# ---------- storage ----------
def connect():
    con = sqlite3.connect(DB, timeout=30)
    cols = ", ".join(f"{k} {'INTEGER' if t is int else 'REAL'}" for k, (_, t, _) in FIELDS.items())
    con.execute(f"CREATE TABLE IF NOT EXISTS daily (station TEXT, day TEXT, {cols}, "
                "manager TEXT, remarks TEXT, saved_at TEXT, locked INTEGER NOT NULL DEFAULT 1, "
                "PRIMARY KEY (station, day))")
    # databases made by the earlier version have no lock column yet
    if "locked" not in [c[1] for c in con.execute("PRAGMA table_info(daily)")]:
        with con:
            con.execute("ALTER TABLE daily ADD COLUMN locked INTEGER NOT NULL DEFAULT 1")
    return con


def load() -> pd.DataFrame:
    with closing(connect()) as con:
        df = pd.read_sql("SELECT * FROM daily", con)
    df["day"] = pd.to_datetime(df["day"]).dt.date
    for k in FIELDS:
        df[k] = pd.to_numeric(df[k])
    return df


def save(row: dict, is_admin: bool) -> bool:
    """Save and close a report. A manager cannot overwrite a closed one."""
    row = {**row, "locked": 1}
    cols = ", ".join(row)
    marks = ", ".join("?" * len(row))
    updates = ", ".join(f"{c} = excluded.{c}" for c in row if c not in ("station", "day"))
    guard = "" if is_admin else " WHERE daily.locked = 0"
    with closing(connect()) as con, con:
        cur = con.execute(f"INSERT INTO daily ({cols}) VALUES ({marks}) "
                          f"ON CONFLICT (station, day) DO UPDATE SET {updates}{guard}",
                          list(row.values()))
        return cur.rowcount == 1


def set_locked(keys: list, locked: bool):
    """keys is a list of (station, day) pairs."""
    with closing(connect()) as con, con:
        con.executemany("UPDATE daily SET locked = ? WHERE station = ? AND day = ?",
                        [(int(locked), s, d.isoformat()) for s, d in keys])


# ---------- users ----------
def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def users_db():
    con = connect()
    con.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, name TEXT, "
                "station TEXT, salt BLOB, pw BLOB, active INTEGER NOT NULL DEFAULT 1)")
    if not con.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        with con:
            for username, (name, station, password) in USERS.items():
                salt = os.urandom(16)
                con.execute("INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?, ?, 1)",
                            (username, name, station, salt, hash_password(password, salt)))
    return con


def get_user(username: str):
    with closing(users_db()) as con:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def list_users() -> pd.DataFrame:
    with closing(users_db()) as con:
        return pd.read_sql("SELECT username, name, station, active FROM users ORDER BY username", con)


def check_password(user, password: str) -> bool:
    return bool(user and user["active"]
                and hmac.compare_digest(hash_password(password, user["salt"]), user["pw"]))


def add_user(username: str, name: str, station, password: str):
    """Returns an error message, or None if the user was added."""
    if not re.fullmatch(r"[a-z0-9_.-]{3,20}", username):
        return "Username: 3 to 20 letters, numbers, dot, dash or underscore."
    if not name.strip():
        return "Please enter the full name."
    if len(password) < 6:
        return "Password must be at least 6 characters."
    salt = os.urandom(16)
    try:
        with closing(users_db()) as con, con:
            con.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, 1)",
                        (username, name.strip(), station, salt, hash_password(password, salt)))
    except sqlite3.IntegrityError:
        return "That username is already taken."


def update_user(username: str, name: str, station, active: bool, password: str = ""):
    """Returns an error message, or None if saved. A blank password keeps the old one."""
    if not name.strip():
        return "Please enter the full name."
    if password and len(password) < 6:
        return "Password must be at least 6 characters."
    try:
        with closing(users_db()) as con, con:
            con.execute("UPDATE users SET name = ?, station = ?, active = ? WHERE username = ?",
                        (name.strip(), station, int(active), username))
            if password:
                salt = os.urandom(16)
                con.execute("UPDATE users SET salt = ?, pw = ? WHERE username = ?",
                            (salt, hash_password(password, salt), username))
            if not con.execute("SELECT 1 FROM users WHERE station IS NULL AND active = 1").fetchone():
                raise ValueError("There must be at least one active admin.")
    except ValueError as e:
        return str(e)


# ---------- report ----------
def weekly_report(df: pd.DataFrame, start: date) -> dict:
    end, prev = start + timedelta(6), start - timedelta(7)
    sections = {k: [] for k in ["Entry", "Exit", "Revenue", "Paper", "Generator", "Service fuel"]}

    for s in STATIONS:
        d = df[df.station == s]
        week = d[(d.day >= start) & (d.day <= end)]
        last = d[(d.day >= prev) & (d.day < start)]
        base = BASELINE[s]

        def total(frame, *cols):
            values = frame[list(cols)].stack()
            return values.sum() if len(values) else None

        def previous(i, *cols):
            if len(last):
                return total(last, *cols)
            return base[i] if prev == BASELINE_WEEK else None

        def reading(col, i):
            before = d[d.day < start][col].max()
            before = base[i] if pd.isna(before) else before
            now = week[col].max()
            return before, None if pd.isna(now) else now

        for name, a, b, i in [("Entry", "entry_flow", "entry_manual", 0),
                              ("Exit", "exit_flow", "exit_manual", 1),
                              ("Revenue", "rev_system", "rev_manual", 2)]:
            sections[name].append({
                "Station": s,
                "System" if name == "Revenue" else "Traffic flow": total(week, a),
                "Manual": total(week, b),
                "This week": total(week, a, b),
                "Last week": previous(i, a, b),
            })
        sections["Paper"].append({"Station": s, "Entry paper": total(week, "paper_entry"),
                                  "Exit paper": total(week, "paper_exit")})
        h0, h1 = reading("hour_meter", 3)
        sections["Generator"].append({
            "Station": s, "Fuel (L)": total(week, "gen_fuel"),
            "Last week hour meter": h0, "This week hour meter": h1,
            "Working hours": None if h0 is None or h1 is None else h1 - h0})
        o0, o1 = reading("odometer", 4)
        fills = week.service_fuel
        sections["Service fuel"].append({
            "Station": s, "Litres": total(week, "service_fuel"),
            "Frequency": int((fills > 0).sum()) if fills.notna().any() else None,
            "Last week odometer": o0, "This week odometer": o1})

    out = {}
    for name, rows in sections.items():
        t = pd.DataFrame(rows).set_index("Station")
        t = t.apply(pd.to_numeric)
        summed = t.sum(min_count=1)
        for c in t.columns:
            if "meter reading" in c or "hour meter" in c or "odometer" in c:
                summed[c] = None  # adding readings together means nothing
        t.loc["Total"] = summed
        if "Last week" in t:
            t["Growth %"] = (t["This week"] / t["Last week"].where(t["Last week"] != 0) - 1) * 100
        out[name] = t.round(2)
    return out


def submission_status(df: pd.DataFrame, start: date) -> pd.DataFrame:
    locks = {(r.station, r.day): r.locked for r in df.itertuples()}
    marks = {1: "🔒 Closed", 0: "✏️ Open", None: "❌ Missing"}
    days = [start + timedelta(i) for i in range(7)]
    return pd.DataFrame(
        [[marks[locks.get((s, d))] for d in days] for s in STATIONS],
        index=STATIONS, columns=[d.strftime("%a %d-%b") for d in days])


def to_excel(tables: dict, status: pd.DataFrame, daily: pd.DataFrame) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as xl:
        for name, t in tables.items():
            t.to_excel(xl, sheet_name=name)
        status.apply(lambda c: c.str.split(" ", n=1).str[1]).to_excel(xl, sheet_name="Who reported")
        daily.assign(locked=daily.locked.map({1: "Closed", 0: "Open"})).rename(
            columns={"locked": "status"}).sort_values(["day", "station"]).to_excel(xl, sheet_name="Daily data", index=False)
        for ws in xl.book.worksheets:
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = 20
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.value.startswith("="):
                        cell.data_type = "s"  # typed text must never run as a formula
    return buf.getvalue()


# ---------- pages ----------
def log_out():
    st.session_state.pop("username", None)
    st.session_state.pop("stamp", None)
    st.rerun()


def login():
    if "username" not in st.session_state:
        with st.form("login"):
            username = st.text_input("Username").strip().lower()
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Log in"):
                user = get_user(username)
                if check_password(user, password):
                    st.session_state.username = username
                    st.session_state.stamp = user["pw"].hex()
                    st.rerun()
                st.error("Wrong username or password.")
        st.stop()
    user = get_user(st.session_state.username)
    # disabling an account or resetting its password ends its open sessions
    if not user or not user["active"] or user["pw"].hex() != st.session_state.get("stamp"):
        log_out()
    st.sidebar.write(f"Logged in: **{user['name']}**")
    if st.sidebar.button("Log out"):
        log_out()
    with st.sidebar.expander("Change my password"):
        with st.form("my-password", clear_on_submit=True):
            old = st.text_input("Current password", type="password")
            new = st.text_input("New password", type="password")
            again = st.text_input("Repeat new password", type="password")
            if st.form_submit_button("Change"):
                if not check_password(user, old):
                    st.error("Current password is wrong.")
                elif not new or new != again:
                    st.error("The new passwords do not match.")
                else:
                    error = update_user(user["username"], user["name"], user["station"], True, new)
                    if error:
                        st.error(error)
                    else:
                        st.session_state.stamp = get_user(user["username"])["pw"].hex()
                        st.success("Password changed.")
    return user


def users_page(me: str):
    st.header("User management")
    if "flash" in st.session_state:
        st.success(st.session_state.pop("flash"))
    users = list_users()
    st.dataframe(users.assign(station=users.station.fillna("Head Office (admin)"),
                              active=users.active.map({1: "Yes", 0: "Disabled"})), hide_index=True)
    roles = STATIONS + ["Head Office (admin)"]
    add_tab, edit_tab = st.tabs(["Add user", "Edit user"])

    with add_tab, st.form("add-user"):
        username = st.text_input("Username").strip().lower()
        name = st.text_input("Full name")
        role = st.selectbox("Station", roles)
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Add user", type="primary"):
            error = add_user(username, name, role if role in STATIONS else None, password)
            if error:
                st.error(error)
            else:
                st.session_state.flash = f"Added {username}."
                st.rerun()

    with edit_tab:
        chosen = st.selectbox("User", users.username.tolist())
        user = get_user(chosen)
        myself = chosen == me
        with st.form(f"edit-{chosen}"):
            name = st.text_input("Full name", user["name"], key=f"name-{chosen}")
            role = st.selectbox("Station", roles, disabled=myself, key=f"role-{chosen}",
                                index=roles.index(user["station"] or "Head Office (admin)"))
            active = st.checkbox("Active", bool(user["active"]), disabled=myself, key=f"active-{chosen}")
            password = st.text_input("New password (leave blank to keep)", type="password",
                                     disabled=myself, key=f"pw-{chosen}")
            if myself:
                st.caption("Change your own password in the sidebar.")
            if st.form_submit_button("Save user", type="primary"):
                error = update_user(chosen, name, role if role in STATIONS else None, active, password)
                if error:
                    st.error(error)
                else:
                    st.session_state.flash = f"Saved {chosen}."
                    st.rerun()


def entry_page(station: str, name: str, is_admin: bool):
    st.header(f"Daily entry: {station}")
    if "flash" in st.session_state:
        st.success(st.session_state.pop("flash"))
    day = st.date_input("Date", TODAY, max_value=TODAY)
    df = load()
    mine = df[df.station == station]
    found = mine[mine.day == day]
    old = found.iloc[0] if len(found) else None
    read_only = old is not None and old.locked == 1 and not is_admin

    # the name on a report is the manager who sent it, even if the admin corrects it
    manager = old.manager if is_admin and old is not None else name
    st.text_input("Manager", manager, disabled=True)
    if read_only:
        st.warning("🔒 This report is submitted and closed. Ask Head Office to open it for editing.")
    elif old is not None:
        st.info("Head Office edit. Saving closes the report." if is_admin
                else "✏️ Opened for editing. Submitting will close it again.")

    version = "new" if old is None else old.saved_at
    with st.form(f"entry-{station}-{day}"):
        values, cols = {}, st.columns(2)
        for n, (key, (label, kind, required)) in enumerate(FIELDS.items()):
            default = None if old is None or pd.isna(old[key]) else kind(old[key])
            values[key] = cols[n % 2].number_input(
                label + (" *" if required else ""), min_value=kind(0), value=default,
                step=kind(1), disabled=read_only, key=f"{station}-{day}-{version}-{key}")
        remarks = st.text_area("Remarks", "" if old is None else old.remarks,
                               disabled=read_only, key=f"{station}-{day}-{version}-remarks")
        submitted = st.form_submit_button("Submit report", type="primary", disabled=read_only)

    if submitted and not read_only:
        missing = [FIELDS[k][0] for k, v in values.items() if v is None and FIELDS[k][2]]
        errors = []
        for key in ("hour_meter", "odometer"):
            earlier = mine[mine.day < day][key].max()
            if values[key] is not None and values[key] < earlier:
                errors.append(f"{FIELDS[key][0]} is lower than an earlier entry ({earlier:g}).")
        if missing:
            errors.append("Please fill: " + ", ".join(missing) + " (type 0 if none).")
        if errors:
            for e in errors:
                st.error(e)
        elif save({"station": station, "day": day.isoformat(), **values,
                   "manager": manager, "remarks": remarks.strip(),
                   "saved_at": datetime.now(timezone.utc).isoformat()}, is_admin):
            st.session_state.flash = f"Submitted {station} for {day:%d %b %Y}. It is now closed."
            st.rerun()
        else:
            st.error("This report is already closed. Your changes were not saved.")


def lock_page():
    st.header("Open / close reports")
    picked = st.date_input("Any date in the week", TODAY, key="lock-date")
    start = picked - timedelta(picked.weekday())
    station = st.selectbox("Station", ["All stations"] + STATIONS)
    df = load()
    df = df[(df.day >= start) & (df.day <= start + timedelta(6))]
    if station != "All stations":
        df = df[df.station == station]
    df = df.sort_values(["day", "station"]).reset_index(drop=True)
    if df.empty:
        st.info("No submitted reports for this selection.")
        return
    keys = list(zip(df.station, df.day))

    left, right = st.columns(2)
    if left.button("Open all shown"):
        set_locked(keys, False)
        st.rerun()
    if right.button("Close all shown"):
        set_locked(keys, True)
        st.rerun()

    table = df[["station", "day", "manager", "rev_system", "rev_manual"]].copy()
    table.insert(0, "Open for edit", df.locked == 0)
    edited = st.data_editor(
        table, hide_index=True, disabled=[c for c in table.columns if c != "Open for edit"],
        key=f"locks-{start}-{station}-{''.join(map(str, df.locked))}")
    if st.button("Save changes", type="primary"):
        for locked in (True, False):
            set_locked([k for k, is_open in zip(keys, edited["Open for edit"]) if is_open != locked], locked)
        st.rerun()


def report_page():
    st.header("Weekly report")
    picked = st.date_input("Any date in the week", TODAY)
    start = picked - timedelta(picked.weekday())
    st.caption(f"Monday {start:%d %b %Y} to Sunday {start + timedelta(6):%d %b %Y}")
    df = load()

    status = submission_status(df, start)
    st.subheader("Who has reported?")
    st.dataframe(status)
    if (status == "❌ Missing").any().any():
        st.warning("Some days are missing, so totals and growth for this week are incomplete.")

    tables = weekly_report(df, start)
    for name, table in tables.items():
        st.subheader(name)
        st.dataframe(table)

    week = df[(df.day >= start) & (df.day <= start + timedelta(6))]
    st.download_button("Download Excel", to_excel(tables, status, week),
                       f"Weekly_Report_{start}.xlsx",
                       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def main():
    st.set_page_config(page_title="Station Reports", layout="wide")
    user = login()
    name, station = user["name"], user["station"]
    if station is None:  # admin
        page = st.sidebar.radio(
            "Page", ["Weekly report", "Open / close reports", "Enter for a station", "Users"])
        if page == "Weekly report":
            report_page()
        elif page == "Open / close reports":
            lock_page()
        elif page == "Users":
            users_page(user["username"])
        else:
            entry_page(st.sidebar.selectbox("Station", STATIONS), name, is_admin=True)
    else:
        entry_page(station, name, is_admin=False)


if __name__ == "__main__":
    main()