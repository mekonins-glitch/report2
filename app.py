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

import altair as alt  # installed together with Streamlit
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

# daily text notes: column name -> label
NOTES = {
    "problems": "ያጋጠሙ ችግሮች",
    "actions": "የተወሰዱ እርምጃዎች",
    "next_steps": "የቀጣይ እርምጃ",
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
    existing = [c[1] for c in con.execute("PRAGMA table_info(daily)")]
    for column in NOTES:
        if column not in existing:
            with con:
                con.execute(f"ALTER TABLE daily ADD COLUMN {column} TEXT")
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


def notes_table(df: pd.DataFrame) -> pd.DataFrame:
    """Reports that have at least one note, oldest first."""
    t = df[["day", "station", "manager", *NOTES]].fillna({k: "" for k in NOTES})
    t = t[(t[list(NOTES)] != "").any(axis=1)].sort_values(["day", "station"])
    return t.rename(columns={"day": "ቀን", "station": "ጣቢያ", "manager": "ኃላፊ", **NOTES})


def to_excel(tables: dict, status: pd.DataFrame, daily: pd.DataFrame) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as xl:
        for name, t in tables.items():
            t.to_excel(xl, sheet_name=name)
        status.apply(lambda c: c.str.split(" ", n=1).str[1]).to_excel(xl, sheet_name="Who reported")
        daily.assign(locked=daily.locked.map({1: "Closed", 0: "Open"})).rename(
            columns={"locked": "status"}).sort_values(["day", "station"]).to_excel(xl, sheet_name="Daily data", index=False)
        notes_table(daily).to_excel(xl, sheet_name="ችግሮችና እርምጃዎች", index=False)
        for ws in xl.book.worksheets:
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = 20
            for row in ws.iter_rows():
                for cell in row:
                    cell.alignment = cell.alignment.copy(wrap_text=True, vertical="top")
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
        notes = {}
        for column, label in NOTES.items():
            text = "" if old is None or pd.isna(old[column]) else old[column]
            notes[column] = st.text_area(label, text, disabled=read_only,
                                         key=f"{station}-{day}-{version}-{column}")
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
                   **{k: v.strip() for k, v in notes.items()},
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
    st.subheader("ችግሮችና እርምጃዎች")
    notes = notes_table(week)
    if notes.empty:
        st.info("በዚህ ሳምንት የተመዘገበ ችግር ወይም እርምጃ የለም።")
    else:
        st.table(notes.set_index("ቀን"))
    st.download_button("Download Excel", to_excel(tables, status, week),
                       f"Weekly_Report_{start}.xlsx",
                       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# ---------- analytics ----------
def ratio(a, b, factor=1):
    """a / b * factor, or None when there is nothing to divide by."""
    return a / b * factor if b else None


def enrich(df: pd.DataFrame) -> pd.DataFrame:
    return df.assign(entry=df.entry_flow + df.entry_manual,
                     exit=df.exit_flow + df.exit_manual,
                     revenue=df.rev_system + df.rev_manual)


def station_summary(data: pd.DataFrame, stations: list, start: date, end: date) -> pd.DataFrame:
    """One row per station for start..end. `data` holds all history of those stations."""
    days = (end - start).days + 1
    now = enrich(data[(data.day >= start) & (data.day <= end)])
    rows = {}
    for s in stations:
        d = now[now.station == s].sort_values("day")
        revenue, entry, leaving = d.revenue.sum(), d.entry.sum(), d["exit"].sum()

        meter = d.hour_meter.dropna()
        earlier = data[(data.station == s) & (data.day < start)].hour_meter.dropna()
        first = earlier.max() if len(earlier) else (meter.iloc[0] if len(meter) else None)
        hours = meter.max() - first if len(meter) else None

        # km per litre: distance from first to last fill, using the fuel added after the first
        fills = d[(d.service_fuel > 0) & d.odometer.notna()]
        km = fills.odometer.iloc[-1] - fills.odometer.iloc[0] if len(fills) > 1 else None
        litres_after_first = fills.service_fuel.iloc[1:].sum()

        rows[s] = {
            "Days reported": len(d),
            "Days reported %": ratio(len(d), days, 100),
            "Revenue": revenue,
            "Average daily revenue": ratio(revenue, len(d)),
            "Best day revenue": d.revenue.max() if len(d) else None,
            "Lowest day revenue": d.revenue.min() if len(d) else None,
            "Manual revenue": d.rev_manual.sum(),
            "Manual revenue %": ratio(d.rev_manual.sum(), revenue, 100),
            "Entry vehicles": entry,
            "Exit vehicles": leaving,
            "Exit minus entry": leaving - entry,
            "Manual traffic %": ratio((d.entry_manual + d.exit_manual).sum(), entry + leaving, 100),
            "Revenue per exit vehicle": ratio(revenue, leaving),
            "Entry vehicles per paper": ratio(d.entry_flow.sum(), d.paper_entry.sum()),
            "Exit vehicles per paper": ratio(d.exit_flow.sum(), d.paper_exit.sum()),
            "Generator fuel (L)": d.gen_fuel.sum(),
            "Generator hours": hours,
            "Fuel filled per generator hour (L)": ratio(d.gen_fuel.sum(), hours) if hours else None,
            "Service fuel (L)": d.service_fuel.sum(),
            "Km between first and last fill": km,
            "Km per litre": ratio(km, litres_after_first) if km is not None else None,
        }
    t = pd.DataFrame.from_dict(rows, orient="index").apply(pd.to_numeric)
    t.insert(3, "Revenue share %", t.Revenue / t.Revenue.sum() * 100 if t.Revenue.sum() else None)
    return t.round(2)


def unusual_days(now: pd.DataFrame, threshold: int) -> pd.DataFrame:
    """Reports far from that station's usual (median) day, or that look inconsistent."""
    found = []
    for s, d in enrich(now).groupby("station"):
        usual = {c: d[c].median() for c in ["revenue", "entry", "exit"]}
        for r in d.to_dict("records"):
            notes = []
            if len(d) >= 7:  # too few days give no reliable "usual"
                for c in usual:
                    if usual[c] and abs(r[c] / usual[c] - 1) * 100 >= threshold:
                        notes.append(f"{c} {(r[c] / usual[c] - 1) * 100:+.0f}% from usual")
            if r["exit"] > 0 and r["revenue"] == 0:
                notes.append("vehicles left but no revenue")
            if r["revenue"] > 0 and r["exit"] == 0:
                notes.append("revenue but no exit vehicles")
            if notes:
                found.append({"Date": r["day"], "Station": s, "Revenue": r["revenue"],
                              "Entry": r["entry"], "Exit": r["exit"], "What to check": "; ".join(notes),
                              "Manager": r["manager"], "Remarks": r["remarks"]})
    cols = ["Date", "Station", "Revenue", "Entry", "Exit", "What to check", "Manager", "Remarks"]
    return pd.DataFrame(found, columns=cols).sort_values(["Date", "Station"])


def missing_days(now: pd.DataFrame, stations: list, start: date, end: date) -> pd.DataFrame:
    sent = set(zip(now.station, now.day))
    days = [start + timedelta(i) for i in range((end - start).days + 1)]
    return pd.DataFrame([(d, s) for d in days for s in stations if (s, d) not in sent],
                        columns=["Date", "Station"])


def key_findings(summary, now, change, missing, unusual) -> list:
    lines = []
    total = summary.Revenue.sum()
    text = f"Total revenue is **{total:,.0f}** from **{summary['Exit vehicles'].sum():,.0f}** exit vehicles."
    if change is not None:
        text += f" Revenue is **{abs(change):.1f}% {'up' if change >= 0 else 'down'}** on the previous period."
    lines.append(text)
    active = summary[summary["Days reported"] > 0]
    if len(active) > 1 and total:
        top, low = active.Revenue.idxmax(), active.Revenue.idxmin()
        lines.append(f"**{top}** earns the most ({active.loc[top, 'Revenue share %']:.0f}% of revenue); "
                     f"**{low}** earns the least ({active.loc[low, 'Revenue share %']:.0f}%).")
    by_day = enrich(now).groupby("day").revenue.sum()
    full = now.groupby("day").station.nunique() == len(summary)  # only days everyone reported
    by_day = by_day[full]
    if len(by_day) > 1:
        lines.append(f"Highest day with all stations reported: **{by_day.idxmax():%a %d %b}** "
                     f"({by_day.max():,.0f}). Lowest: **{by_day.idxmin():%a %d %b}** ({by_day.min():,.0f}).")
    manual = ratio(summary["Manual revenue"].sum(), total, 100)
    if manual is not None:
        lines.append(f"Manual collection is **{manual:.1f}%** of revenue.")
    if len(missing):
        worst = missing.Station.value_counts()
        lines.append(f"**{len(missing)} station-days are missing**, most from **{worst.index[0]}** "
                     f"({worst.iloc[0]}). Totals are understated.")
    if len(unusual):
        lines.append(f"**{len(unusual)} reports** need checking. See the Exceptions tab.")
    return lines


# ---------- charts ----------
def pie_chart(title: str, values: dict, hole: int = 65):
    """Donut chart (hole=0 gives a full pie) with percentage labels."""
    st.markdown(f"**{title}**")
    d = pd.DataFrame({"Name": list(values), "Value": [float(v) for v in values.values()]})
    total = d.Value.sum()
    if not total:
        st.caption("Nothing to show yet.")
        return
    d["Share"] = d.Value / total
    d["Label"] = [f"{x:.0%}" if x >= 0.03 else "" for x in d.Share]  # tiny slices would overlap
    d["Order"] = range(len(d))
    base = alt.Chart(d).encode(
        theta=alt.Theta("Value:Q", stack=True),
        order=alt.Order("Order:Q"),
        color=alt.Color("Name:N", sort=list(values), title=None),
        tooltip=["Name:N", alt.Tooltip("Value:Q", format=",.0f"), alt.Tooltip("Share:Q", format=".1%")])
    st.altair_chart((base.mark_arc(innerRadius=hole, outerRadius=115)
                     + base.mark_text(radius=137, fontSize=13).encode(text="Label:N")).properties(height=300))


def ranked_chart(series: pd.Series, title: str):
    """Horizontal bars, largest first, with the value written on each."""
    d = pd.DataFrame({"Station": series.index, "Value": series.values})
    base = alt.Chart(d).encode(
        y=alt.Y("Station:N", sort="-x", title=None),
        x=alt.X("Value:Q", title=title),
        tooltip=["Station:N", alt.Tooltip("Value:Q", format=",.0f")])
    st.altair_chart(base.mark_bar() + base.mark_text(align="left", dx=4).encode(
        text=alt.Text("Value:Q", format=",.0f")))


def trend_chart(revenue: pd.Series, group: str):
    """Revenue bars with a moving-average line."""
    window = {"Day": 7, "Week": 4, "Month": 3}[group]
    name = f"{window}-{group.lower()} average"
    d = pd.DataFrame({"Period": revenue.index.astype(str), "Revenue": revenue.values,
                      "Average": revenue.rolling(window, min_periods=1).mean().values})
    base = alt.Chart(d).encode(x=alt.X("Period:O", title=None))
    bars = base.mark_bar(opacity=0.6).encode(
        y=alt.Y("Revenue:Q", title="Revenue"),
        tooltip=["Period:O", alt.Tooltip("Revenue:Q", format=",.0f")])
    line = base.mark_line(color="#d62728", point=True, strokeWidth=3).encode(
        y="Average:Q", tooltip=["Period:O", alt.Tooltip("Average:Q", format=",.0f", title=name)])
    st.altair_chart(bars + line)
    st.caption(f"Bars: revenue. Red line: {name}.")


def area_chart(by_station: pd.DataFrame):
    d = by_station.reset_index().melt("period", var_name="Station", value_name="Revenue").dropna()
    d["period"] = d.period.astype(str)
    st.altair_chart(alt.Chart(d).mark_area(opacity=0.8, point=True).encode(
        x=alt.X("period:O", title=None), y=alt.Y("Revenue:Q", stack=True), color="Station:N",
        tooltip=["period:O", "Station:N", alt.Tooltip("Revenue:Q", format=",.0f")]))


def revenue_heatmap(detail: pd.DataFrame):
    """Each station's days coloured against its own best day, so small stations still show."""
    d = detail[["day", "station", "revenue"]].copy()
    d["day"] = d.day.astype(str)
    best = d.groupby("station").revenue.transform("max")
    d["strength"] = d.revenue / best.where(best != 0) * 100
    st.altair_chart(alt.Chart(d).mark_rect().encode(
        x=alt.X("day:O", title=None), y=alt.Y("station:N", title=None),
        color=alt.Color("strength:Q", title="% of best day", scale=alt.Scale(scheme="blues")),
        tooltip=["day:O", "station:N", alt.Tooltip("revenue:Q", format=",.0f")]))


def box_chart(detail: pd.DataFrame):
    d = detail[["station", "revenue"]]
    st.altair_chart(alt.Chart(d).mark_boxplot(size=35).encode(
        x=alt.X("station:N", title=None), y=alt.Y("revenue:Q", title="Daily revenue"),
        color=alt.Color("station:N", legend=None)))


def scatter_chart(detail: pd.DataFrame):
    d = detail[["day", "station", "exit", "revenue"]].copy()
    d["day"] = d.day.astype(str)
    st.altair_chart(alt.Chart(d).mark_circle(size=80, opacity=0.7).encode(
        x=alt.X("exit:Q", title="Exit vehicles", scale=alt.Scale(zero=False)),
        y=alt.Y("revenue:Q", title="Revenue", scale=alt.Scale(zero=False)),
        color="station:N",
        tooltip=["day:O", "station:N", "exit:Q", alt.Tooltip("revenue:Q", format=",.0f")]).interactive())


def reporting_heatmap(now: pd.DataFrame, stations: list, start: date, end: date):
    sent = set(zip(now.station, now.day))
    days = [start + timedelta(i) for i in range((end - start).days + 1)]
    d = pd.DataFrame([(str(day), s, "Reported" if (s, day) in sent else "Missing")
                      for day in days for s in stations], columns=["Day", "Station", "Status"])
    st.altair_chart(alt.Chart(d).mark_rect(stroke="white").encode(
        x=alt.X("Day:O", title=None), y=alt.Y("Station:N", title=None),
        color=alt.Color("Status:N", title=None, scale=alt.Scale(
            domain=["Reported", "Missing"], range=["#2ca02c", "#e45756"])),
        tooltip=["Day:O", "Station:N", "Status:N"]))


def analysis_excel(sheets: dict) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as xl:
        for name, table in sheets.items():
            table.to_excel(xl, sheet_name=name)
        for ws in xl.book.worksheets:
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = 24
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.value.startswith("="):
                        cell.data_type = "s"  # typed text must never run as a formula
    return buf.getvalue()


def analytics_page():
    st.header("Analytics")
    a, b, c = st.columns(3)
    period = a.date_input("Period", (TODAY - timedelta(29), TODAY), max_value=TODAY)
    stations = b.multiselect("Stations", STATIONS, default=STATIONS)
    group = c.radio("Group trends by", ["Day", "Week", "Month"], horizontal=True)
    if len(period) != 2 or not stations:
        st.info("Choose a start date, an end date and at least one station.")
        return
    start, end = period
    days = (end - start).days + 1
    prev_start, prev_end = start - timedelta(days), start - timedelta(1)

    data = load()
    data = data[data.station.isin(stations)]
    now = data[(data.day >= start) & (data.day <= end)]
    before = data[(data.day >= prev_start) & (data.day <= prev_end)]
    if now.empty:
        st.info("No reports in this period yet.")
        return

    summary = station_summary(data, stations, start, end)
    earlier = station_summary(data, stations, prev_start, prev_end)
    # compare only when both periods have the same station-days, otherwise the change misleads
    comparable = set(zip(now.station, now.day)) == {
        (s, d + timedelta(days)) for s, d in zip(before.station, before.day)}

    def change(column, station=None):
        new = summary.loc[station, column] if station else summary[column].sum()
        old = earlier.loc[station, column] if station else earlier[column].sum()
        return (new / old - 1) * 100 if comparable and old else None

    def card(box, label, value, pct=None):
        box.metric(label, value, None if pct is None else f"{pct:+.1f}%")

    detail = enrich(now)
    dates = pd.to_datetime(detail.day)
    if group == "Week":
        detail["period"] = (dates - pd.to_timedelta(dates.dt.dayofweek, unit="D")).dt.date
    elif group == "Month":
        detail["period"] = dates.dt.strftime("%Y-%m")
    else:
        detail["period"] = detail.day
    trend = detail.groupby("period")[["revenue", "rev_system", "rev_manual", "entry", "exit"]].sum()
    by_station = detail.pivot_table(index="period", columns="station", values="revenue", aggfunc="sum")

    missing = missing_days(now, stations, start, end)
    threshold = st.slider("Flag a day when it differs from the station's usual by (%)", 10, 100, 30, 5)
    unusual = unusual_days(now, threshold)

    st.subheader("Key findings")
    for line in key_findings(summary, now, change("Revenue"), missing, unusual):
        st.markdown(f"- {line}")
    if not comparable:
        st.caption("No change figures: the previous period does not have matching reports.")

    overview, revenue_tab, traffic, station_tab, operations, exceptions = st.tabs(
        ["Overview", "Revenue", "Traffic", "Station detail", "Operations", "Exceptions"])

    with overview:
        boxes = st.columns(4)
        for box, column in zip(boxes, ["Revenue", "Entry vehicles", "Exit vehicles"]):
            card(box, column, f"{summary[column].sum():,.0f}", change(column))
        card(boxes[3], "Days reported", f"{ratio(len(now), days * len(stations), 100):.0f}%")
        st.subheader(f"Revenue by {group.lower()}")
        trend_chart(trend.revenue, group)
        left, right = st.columns(2)
        with left:
            pie_chart("Revenue share by station", summary.Revenue.to_dict())
        with right:
            pie_chart("System and manual revenue", {
                "System": trend.rev_system.sum(), "Manual": trend.rev_manual.sum()}, hole=0)
        st.subheader("All stations compared")
        st.dataframe(summary.T)

    with revenue_tab:
        st.subheader("Revenue by station")
        ranked_chart(summary.Revenue, "Revenue")
        st.subheader("Trend for each station (stacked area)")
        area_chart(by_station)
        st.subheader("Heatmap: strong and weak days")
        revenue_heatmap(detail)
        st.subheader("Spread of daily revenue (box plot)")
        box_chart(detail)
        st.subheader("System and manual collection")
        st.bar_chart(trend[["rev_system", "rev_manual"]].rename(
            columns={"rev_system": "System", "rev_manual": "Manual"}))
        st.subheader("Average revenue by weekday")
        weekday = detail.groupby(["station", dates.dt.dayofweek]).revenue.mean().unstack(0)
        names = ["1 Mon", "2 Tue", "3 Wed", "4 Thu", "5 Fri", "6 Sat", "7 Sun"]
        weekday = weekday.rename(index=dict(enumerate(names))).round(0)
        st.dataframe(weekday)
        st.subheader("Running total")
        st.line_chart(trend.revenue.cumsum())

    with traffic:
        st.subheader("Entry and exit vehicles")
        st.line_chart(trend[["entry", "exit"]])
        st.subheader("Traffic by station")
        st.bar_chart(summary[["Entry vehicles", "Exit vehicles"]], stack=False)
        left, right = st.columns(2)
        with left:
            pie_chart("Entry vehicles by station", summary["Entry vehicles"].to_dict())
        with right:
            pie_chart("Exit vehicles by station", summary["Exit vehicles"].to_dict())
        st.subheader("Exit vehicles against revenue (each dot is one report)")
        scatter_chart(detail)
        st.dataframe(summary[["Entry vehicles", "Exit vehicles", "Exit minus entry",
                              "Manual traffic %", "Revenue per exit vehicle"]])

    with station_tab:
        s = st.selectbox("Station", stations, key="detail-station")
        boxes = st.columns(4)
        for box, column in zip(boxes, ["Revenue", "Entry vehicles", "Exit vehicles"]):
            card(box, column, f"{summary.loc[s, column]:,.0f}", change(column, s))
        card(boxes[3], "Days reported", f"{summary.loc[s, 'Days reported %']:.0f}%")
        d = detail[detail.station == s].sort_values("day")
        if d.empty:
            st.info(f"{s} has no reports in this period.")
        else:
            per_day = d.set_index("day")
            network = detail.groupby("day").revenue.mean()
            st.subheader("Daily revenue against the average of selected stations")
            st.line_chart(pd.DataFrame({s: per_day.revenue, "Station average": network}))
            st.subheader("Daily traffic")
            st.line_chart(per_day[["entry", "exit"]])
            left, right = st.columns(2)
            with left:
                pie_chart(f"{s}: system and manual revenue",
                          {"System": d.rev_system.sum(), "Manual": d.rev_manual.sum()})
            with right:
                pie_chart(f"{s}: entry and exit vehicles",
                          {"Entry": d.entry.sum(), "Exit": d["exit"].sum()}, hole=0)
            st.subheader("Every report")
            st.dataframe(d[["day", "entry", "exit", "rev_system", "rev_manual", "revenue",
                            "paper_entry", "paper_exit", "gen_fuel", "hour_meter",
                            "service_fuel", "odometer", "manager", "remarks"]], hide_index=True)

    with operations:
        st.subheader("Paper, generator and service fuel")
        st.dataframe(summary[["Entry vehicles per paper", "Exit vehicles per paper",
                              "Generator fuel (L)", "Generator hours",
                              "Fuel filled per generator hour (L)", "Service fuel (L)",
                              "Km between first and last fill", "Km per litre"]])
        st.caption("Fuel per hour and km per litre are estimates based on fills, so they are "
                   "only meaningful over several fills.")
        st.bar_chart(summary[["Generator fuel (L)", "Service fuel (L)"]], stack=False)

    with exceptions:
        st.subheader(f"Reports to check ({len(unusual)})")
        st.dataframe(unusual, hide_index=True)
        st.subheader("Reporting calendar")
        reporting_heatmap(now, stations, start, end)
        st.subheader(f"Missing reports ({len(missing)})")
        st.dataframe(missing, hide_index=True)
        st.subheader("Manager remarks")
        st.dataframe(detail[detail.remarks.fillna("") != ""][["day", "station", "manager", "remarks"]],
                     hide_index=True)

    st.download_button(
        "Download full analysis (Excel)",
        analysis_excel({"Station summary": summary, "Trend": trend, "By station": by_station,
                        "Weekday": weekday, "To check": unusual, "Missing": missing}),
        f"Analysis_{start}_to_{end}.xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def main():
    st.set_page_config(page_title="Station Reports", layout="wide")
    user = login()
    name, station = user["name"], user["station"]
    if station is None:  # admin
        page = st.sidebar.radio(
            "Page", ["Weekly report", "Analytics", "Open / close reports", "Enter for a station", "Users"])
        if page == "Weekly report":
            report_page()
        elif page == "Analytics":
            analytics_page()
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