"""Independent USD 1 report delivery. The local scanner has a separate entry point."""

import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from html import escape
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener
from wsgiref.simple_server import WSGIRequestHandler, make_server

AMOUNT = 100
CURRENCY = "usd"
MAX_REPORT = 2 * 1024 * 1024
RETENTION = 7 * 24 * 60 * 60
TOKEN = re.compile(r"[0-9a-f]{64}")
SESSION = re.compile(r"cs_(?:test|live)_[A-Za-z0-9_]+")
LEVELS = ("block", "high", "review", "notice", "info")
PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/shop.css": ("shop.css", "text/css; charset=utf-8"),
    "/shop.js": ("shop.js", "text/javascript; charset=utf-8"),
}
STATUS = {
    200: "OK", 400: "Bad Request", 402: "Payment Required", 403: "Forbidden",
    404: "Not Found", 409: "Conflict", 413: "Payload Too Large",
    500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
}


class ShopError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def unpack(raw):
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError):
        raise ShopError(400, "Invalid JSON / JSON 格式无效") from None
    if not isinstance(data, dict):
        raise ShopError(400, "Expected a JSON object / 需要 JSON 对象")
    return data


def review_scope(data):
    context, counts, coverage = (data.get(key) for key in ("context", "counts", "coverage"))
    facts = []
    if isinstance(context, dict):
        scenario = context.get("scenario")
        markets = context.get("markets")
        if scenario in ("distribution", "saas", "internal"):
            facts.append("Use case: " + scenario)
        if isinstance(markets, list) and 0 < len(markets) <= 50 and all(
                isinstance(market, str) and re.fullmatch(r"[A-Z]{2}", market) for market in markets):
            facts.append("Target markets: " + ", ".join(markets))
    if isinstance(counts, dict):
        for key, label in (("scanned_files", "Files scanned"), ("unclassified_files", "Unclassified files")):
            value = counts.get(key)
            if type(value) is int and value >= 0:
                facts.append(f"{label}: {value}")
    if isinstance(coverage, dict) and isinstance(coverage.get("skipped"), dict):
        skips = coverage["skipped"]
        if len(skips) <= 30 and all(len(key) <= 120 and type(count) is int and count >= 0
                                    for key, count in skips.items()):
            facts.extend(f"Skipped ({key}): {count}" for key, count in sorted(skips.items()))
    details = " · ".join(facts) or "Scope details unavailable in the supplied report"
    return f"<h2>Scan scope · 扫描范围</h2><p>{escape(details)}</p>"


def report_bytes(raw):
    data = unpack(raw)
    findings = data.get("findings")
    gate = data.get("gate")
    project, version = data.get("project"), data.get("scanner_version")
    if (type(data.get("schema_version")) is not int or data["schema_version"] != 1
            or not isinstance(project, str) or not (0 < len(project) <= 250)
            or not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version)
            or not isinstance(gate, dict) or type(gate.get("blocked")) is not bool
            or not isinstance(findings, list) or len(findings) > 20000):
        raise ShopError(400, "Unsupported IPGuard report / 不支持的 IPGuard 报告")
    rows = []
    counts = Counter()
    for item in findings:
        if not isinstance(item, dict) or item.get("severity") not in LEVELS:
            raise ShopError(400, "Invalid finding / 无效的发现项")
        values = [item.get(k) for k in ("code", "path", "evidence", "recommendation", "owner")]
        line = item.get("line")
        if not all(isinstance(x, str) and len(x) <= 1500 for x in values) or (
                line is not None and (type(line) is not int or not 1 <= line <= 10000000)):
            raise ShopError(400, "Invalid finding details / 发现项详情无效")
        code, path, evidence, recommendation, owner = values
        location = path if line is None else f"{path}:{line}"
        counts[item["severity"]] += 1
        rows.append((LEVELS.index(item["severity"]), (code, location, evidence, recommendation, owner)))
    entries = "".join(
        "<tr><td>" + "</td><td>".join(map(escape, (LEVELS[severity], *values))) + "</td></tr>"
        for severity, values in sorted(rows)
    )
    summary = " · ".join(f"{severity} {counts[severity]}" for severity in LEVELS)
    gate_text = "Blocked / 需整改" if gate["blocked"] else "Passed / 已通过扫描门槛"
    html = (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        '<title>IPGuard Release Report</title><style>'
        'body{font:16px system-ui, sans-serif;margin:2rem;color:#192c37}table{border-collapse:collapse;width:100%}'
        'td,th{border:1px solid #cad5dc;padding:8px;text-align:left;overflow-wrap:anywhere}th{background:#eaf3f2}'
        '</style><h1>IPGuard Release Report · 发布审查报告</h1>'
        f'<p>{escape(project)} · IPGuard {escape(version)} · {gate_text}</p><p>{summary}</p>'
        f'<p>Submitted report SHA-256 · <code>{sha256(raw).hexdigest()}</code></p>'
        '<p>Based on the submitted scan. Verify actual rights, exceptions, and release scope with the owners.'
        ' 按输入扫描整理，实际授权与发布范围需由负责人核实。</p>'
        f'{review_scope(data)}<h2>Remediation · 整改事项</h2>'
        '<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Evidence</th>'
        f'<th>Remediation</th><th>Owner</th></tr></thead><tbody>{entries}</tbody></table></html>'
    )
    try:
        return html.encode("utf-8")
    except UnicodeError:
        raise ShopError(400, "Invalid Unicode in report / 报告含无效字符") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class StripeCheckout:
    def __init__(self, secret_key, webhook_secret):
        if not secret_key.startswith(("sk_test_", "sk_live_")) or not webhook_secret.startswith("whsec_"):
            raise ValueError("Configure matching Stripe and webhook secrets.")
        self.secret_key = secret_key
        self.webhook_secret = webhook_secret.encode()
        self.live = secret_key.startswith("sk_live_")
        self.opener = build_opener(NoRedirect())

    def request(self, suffix="", fields=None, key=None):
        headers = {"Authorization": "Bearer " + self.secret_key}
        if key:
            headers["Idempotency-Key"] = key
        body = urlencode(fields).encode() if fields is not None else None
        try:
            request = Request("https://api.stripe.com/v1/checkout/sessions" + suffix,
                              data=body, headers=headers)
            with self.opener.open(request, timeout=15) as response:
                return unpack(response.read(128 * 1024))
        except (URLError, OSError, ShopError):
            raise ShopError(502, "Checkout unavailable. Retry this order. / 支付服务暂不可用，请重试。") from None

    def create(self, order, return_url):
        return self.request(fields={
            "mode": "payment", "payment_method_types[0]": "card",
            "line_items[0][price_data][currency]": CURRENCY,
            "line_items[0][price_data][unit_amount]": AMOUNT,
            "line_items[0][price_data][product_data][name]": "IPGuard release report",
            "line_items[0][quantity]": 1, "success_url": return_url, "cancel_url": return_url,
            "metadata[ipguard_order]": order,
        }, key="ipguard-report-" + order)

    def retrieve(self, session):
        if not SESSION.fullmatch(session):
            raise ShopError(502, "Invalid checkout session / 支付会话无效")
        return self.request("/" + session)

    def event(self, raw, signature):
        if len(signature) > 2048:
            raise ShopError(400, "Invalid Stripe signature")
        parts = [item.partition("=") for item in signature.split(",")]
        dates = [v for k, _, v in parts if k == "t" and re.fullmatch(r"[0-9]{1,12}", v)]
        if len(dates) != 1 or abs(time.time() - int(dates[0])) > 300:
            raise ShopError(400, "Stale or invalid Stripe signature")
        expected = hmac.new(self.webhook_secret, dates[0].encode() + b"." + raw, "sha256").hexdigest()
        if not any(re.fullmatch(r"[a-f0-9]{64}", v) and hmac.compare_digest(expected, v)
                   for k, _, v in parts if k == "v1"):
            raise ShopError(400, "Invalid Stripe signature")
        event = unpack(raw)
        if event.get("livemode") is not self.live:
            raise ShopError(400, "Unexpected Stripe mode")
        payload = event.get("data")
        if event.get("type") in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
            if not isinstance(payload, dict) or not isinstance(payload.get("object"), dict):
                raise ShopError(400, "Invalid Stripe event")
            return payload["object"]
        return None


class ReportShop:
    def __init__(self, database, origin, checkout=None):
        url = urlsplit(origin)
        loopback = url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost"}
        if (not url.hostname or url.username or url.password or url.path or url.query or url.fragment
                or not (url.scheme == "https" or (loopback and not getattr(checkout, "live", False)))):
            raise ValueError("Configure an HTTPS public origin without a path.")
        self.database, self.origin, self.checkout = database, origin, checkout
        self.web = Path(__file__).with_name("shop_web")
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS report_orders (
                id TEXT PRIMARY KEY, digest TEXT NOT NULL, report BLOB NOT NULL, expires INTEGER NOT NULL,
                session TEXT UNIQUE, checkout_url TEXT, paid INTEGER NOT NULL DEFAULT 0)""")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def load(self, order):
        with self.connect() as db:
            row = db.execute("SELECT * FROM report_orders WHERE id = ? AND expires > ?", (order, time.time())).fetchone()
        if row is None:
            raise ShopError(404, "Order missing or expired / 订单不存在或已过期")
        return row

    def create(self, token, raw):
        if not self.checkout:
            raise ShopError(503, "Checkout not configured / 尚未配置收款")
        report = report_bytes(raw)
        order = sha256(token.encode()).hexdigest()
        digest = sha256(raw).hexdigest()
        with self.connect() as db:
            db.execute("DELETE FROM report_orders WHERE expires <= ?", (time.time(),))
            db.execute("INSERT OR IGNORE INTO report_orders (id,digest,report,expires) VALUES (?,?,?,?)",
                       (order, digest, report, int(time.time()) + RETENTION))
        row = self.load(order)
        if row["digest"] != digest:
            raise ShopError(409, "Order belongs to a different report / 订单已绑定其他报告")
        return_url = self.origin + "/order/" + token
        if row["paid"]:
            return return_url
        if row["checkout_url"]:
            return row["checkout_url"]
        session = self.checkout.create(order, return_url)
        sid, link = session.get("id"), session.get("url")
        if (not isinstance(sid, str) or not SESSION.fullmatch(sid) or not isinstance(link, str)
                or not link.startswith("https://checkout.stripe.com/")
                or session.get("livemode") is not self.checkout.live or session.get("amount_total") != AMOUNT
                or session.get("currency") != CURRENCY):
            raise ShopError(502, "Invalid checkout response / 支付服务响应不匹配")
        with self.connect() as db:
            db.execute("UPDATE report_orders SET session=?, checkout_url=? WHERE id=? AND session IS NULL",
                       (sid, link, order))
        return self.load(order)["checkout_url"]

    def settle(self, session):
        metadata = session.get("metadata")
        order = metadata.get("ipguard_order") if isinstance(metadata, dict) else None
        if not isinstance(order, str) or not TOKEN.fullmatch(order):
            return
        if session.get("payment_status") != "paid":
            return
        with self.connect() as db:
            row = db.execute("SELECT session FROM report_orders WHERE id=? AND expires > ?",
                             (order, time.time())).fetchone()
            if row is None:
                return
            if row["session"] is None:
                raise ShopError(503, "Checkout session is being registered")
            if (session.get("id") != row["session"] or session.get("status") != "complete"
                    or session.get("mode") != "payment" or session.get("amount_total") != AMOUNT
                    or session.get("currency") != CURRENCY or session.get("livemode") is not self.checkout.live):
                raise ShopError(400, "Payment details do not match the order")
            db.execute("UPDATE report_orders SET paid=1, expires=? WHERE id=? AND paid=0",
                       (int(time.time()) + RETENTION, order))

    @staticmethod
    def body(env):
        try:
            size = int(env.get("CONTENT_LENGTH", ""))
        except ValueError:
            raise ShopError(400, "Content-Length required") from None
        if not 0 < size <= MAX_REPORT:
            raise ShopError(413, "Maximum report size is 2 MiB / 上限 2 MiB")
        return env["wsgi.input"].read(size)

    def route(self, env):
        path = env["PATH_INFO"]
        method = env["REQUEST_METHOD"]
        if method == "POST" and path == "/stripe/webhook":
            if not self.checkout:
                raise ShopError(503, "Checkout not configured")
            session = self.checkout.event(self.body(env), env.get("HTTP_STRIPE_SIGNATURE", ""))
            if session is not None:
                self.settle(session)
            return {"received": True}
        if method == "POST" and path == "/orders":
            if env.get("HTTP_ORIGIN") != self.origin:
                raise ShopError(403, "Unexpected origin")
            token = env.get("HTTP_X_REPORT_ORDER", "")
            if not TOKEN.fullmatch(token):
                raise ShopError(400, "Missing order token")
            return {"checkout": self.create(token, self.body(env))}
        order_page = re.fullmatch(r"/order/([0-9a-f]{64})", path)
        if method == "GET" and (path in PAGES or order_page):
            filename, mime = PAGES["/" if order_page else path]
            return (self.web / filename).read_bytes(), mime, []
        order_api = re.fullmatch(r"/orders/([0-9a-f]{64})(/report)?", path)
        if method == "GET" and order_api:
            order = sha256(order_api[1].encode()).hexdigest()
            row = self.load(order)
            if order_api[2]:
                if not row["paid"]:
                    raise ShopError(402, "Awaiting confirmed payment / 等待支付确认")
                return row["report"], "text/html; charset=utf-8", [
                    ("Content-Disposition", 'attachment; filename="ipguard-release-report.html"')]
            expired = False
            if not row["paid"] and row["session"] and self.checkout:
                session = self.checkout.retrieve(row["session"])
                expired = session.get("status") == "expired"
                self.settle(session)
                row = self.load(order)
            return {"paid": bool(row["paid"]), "expired": expired,
                    "checkout": None if row["paid"] or expired else row["checkout_url"]}
        raise ShopError(404, "Not found")

    def __call__(self, env, start):
        status = 200
        try:
            result = self.route(env)
        except ShopError as error:
            status, result = error.status, {"error": str(error)}
        except (sqlite3.Error, OSError, ValueError):
            status, result = 500, {"error": "Report service unavailable / 服务暂不可用"}
        if isinstance(result, tuple):
            body, mime, extra = result
        else:
            body, mime, extra = json.dumps(result, ensure_ascii=False).encode(), "application/json; charset=utf-8", []
        start(f"{status} {STATUS[status]}", [
            ("Content-Type", mime), ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                       "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
            *extra,
        ])
        return [body]


def from_environment(default_origin="http://127.0.0.1:8788"):
    key = os.environ.get("STRIPE_SECRET_KEY", "")
    webhook = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
    checkout = StripeCheckout(key, webhook) if key or webhook else None
    db = Path(os.environ.get("IPGUARD_SHOP_DB", "dist/shop-data/orders.sqlite3"))
    db.parent.mkdir(parents=True, exist_ok=True)
    return ReportShop(db, os.environ.get("IPGUARD_PUBLIC_ORIGIN", default_origin), checkout)


class PrivateLogHandler(WSGIRequestHandler):
    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8788)
    port = parser.parse_args().port
    app = from_environment(f"http://127.0.0.1:{port}")
    with make_server("127.0.0.1", port, app, handler_class=PrivateLogHandler) as server:
        print(f"http://127.0.0.1:{port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
