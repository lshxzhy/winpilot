"""Explicit --lab only. Ephemeral loopback site; no external resources or real accounts."""

from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import sqlite3
import threading

from winpilot.contract.schema import decode, uid

HTML = """<!doctype html><meta charset="utf-8"><title>WinPilot Lab</title>
<style>body{font:16px system-ui;margin:2rem}td{padding:3px 16px}textarea{width:500px}</style>
<h1>Sample data</h1><p>5 pages of 200 rows, amounts in cents.</p>
<select id="page"><option>1<option>2<option>3<option>4<option>5</select>
<textarea spellcheck="false" wrap="off" id="draft" placeholder="Sample text"></textarea>
<button id="draftBtn">Save draft</button> <button id="submitBtn">Submit</button>
<output></output><table></table>
<script>
const $ = id=>document.getElementById(id), msg=document.querySelector('output');
async function show() {
  let page=$('page').value;
  let r=await fetch('rows/'+page,{redirect:'error',cache:'no-store'}), obj=await r.json();
  let t=document.querySelector('table'); t.replaceChildren();
  for (let row of obj.rows) {
    let tr=t.insertRow();
    for(let col of ['id','label','amount','unit']) tr.insertCell().textContent=row[col];
  }
  t.dataset.page=page;
}
$('page').onchange=show; show();
for (let action of ['draft','submit']) $(action+'Btn').onclick=async()=>{
  msg.textContent='';
  try {
    let r=await fetch(action,{method:'POST',redirect:'error',
      headers:{'Content-Type':'application/json'},body:$('draft').value});
    msg.textContent=r.status===200 && (await r.json()).ok===true?'saved':'unverified';
  } catch { msg.textContent='disconnected' }
};
</script>"""


def page(number, case):
    start = (number - 1) * 200 + 1
    rows = [dict(id=n, label="Sample%04d" % n, amount=n, unit="cents") for n in range(start, start + 200)]
    snapshot = "v1"
    if case == "duplicate" and number == 2:
        rows[-1] = rows[-2].copy()
    if case == "empty" and number == 4:
        rows.clear()
    if case == "swap" and number == 3:
        rows[98]["amount"], rows[99]["amount"] = 500, 499
    if case == "mixed" and number >= 4:
        snapshot = "v2"
        if number == 5:
            rows[77]["amount"], rows[78]["amount"] = 879, 878
    if case == "repeated" and number == 3:
        return page(2, "normal")
    return dict(page=number, count=1000, pages=5, snapshot=snapshot, account="fixture", sort="id", rows=rows)


class Lab:
    def __init__(self, directory):
        self.path = directory / "winpilot-mcp.synthetic.db"
        self.sites = {}
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS attempts(book,stage)")
            db.execute("CREATE TABLE IF NOT EXISTS records(book,stage,body,PRIMARY KEY(book,stage))")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.lab = self
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def site(self, book, case):
        token = uid()
        self.sites[token] = (book, case)
        return self.origin + "/" + token + "/"

    def revoke(self, url):
        self.sites.pop(url.rstrip("/").rsplit("/", 1)[-1], None)

    def read(self, book, stage):
        with closing(sqlite3.connect(self.path)) as db:
            return [
                decode(row[0])
                for row in db.execute("SELECT body FROM records WHERE book=? AND stage=?", (book, stage))
            ]

    def close(self):
        self.sites.clear()
        self.server.shutdown()
        self.server.server_close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, obj, status=200):
        html = isinstance(obj, str)
        body = (obj if html else json.dumps(obj)).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self):
        lab = self.server.lab
        _, token, route = self.path.split("/", 2)
        book, case = lab.sites[token]
        if "http://" + self.headers.get("Host", "") != lab.origin:
            raise ValueError
        if self.command == "GET":
            if route == "":
                return self.send(HTML)
            if route in ("read/draft", "read/submit"):
                return self.send({"records": lab.read(book, route.split("/")[1])})
            if route in {f"rows/{n}" for n in range(1, 6)}:
                if case == "redirect" and route == "rows/2":
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    return self.end_headers()
                return self.send(page(int(route[-1]), case))
            raise ValueError
        if (
            route not in ("draft", "submit")
            or self.headers.get("Origin") != lab.origin
            or self.headers.get("Content-Type") != "application/json"
        ):
            raise ValueError
        size = int(self.headers["Content-Length"])
        if not 0 < size <= 256000:
            raise ValueError
        raw = self.rfile.read(size)
        obj = decode(raw)
        if obj["book"] != book or obj["stage"] != route:
            raise ValueError
        with closing(sqlite3.connect(lab.path)) as db, db:
            db.execute("INSERT INTO attempts VALUES(?,?)", (book, route))
        if route == "submit":
            if case == "fake":
                return self.send({"ok": True})
            if case == "async":
                return self.send({"ok": True}, 202)
            draft = lab.read(book, "draft")
            if len(draft) != 1 or draft[0]["rows"] != obj["rows"]:
                raise ValueError
        with closing(sqlite3.connect(lab.path)) as db, db:
            db.execute("INSERT INTO records VALUES (?,?,?)", (book, route, raw))
        if case == "drop" and route == "submit":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.send({"ok": True})

    def do_GET(self):
        try:
            self.dispatch()
        except (KeyError, ValueError, TypeError, sqlite3.IntegrityError):
            self.send({"ok": False}, 400)

    do_POST = do_GET
