import hashlib
import hmac
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from report_shop import ReportShop, StripeCheckout


class CheckoutFixture(StripeCheckout):
    def __init__(self):
        super().__init__("sk_test_fixture", "whsec_fixture")
        self.sessions = {}
        self.creates = 0

    def request(self, suffix="", fields=None, key=None):
        if fields is None:
            return self.sessions[suffix[1:]]
        self.creates += 1
        order = fields["metadata[ipguard_order]"]
        self.last_fields = fields
        self.last_key = key
        sid = "cs_test_" + order
        return self.sessions.setdefault(sid, {
            "id": sid, "url": "https://checkout.stripe.com/c/" + sid, "livemode": False,
            "amount_total": fields["line_items[0][price_data][unit_amount]"],
            "currency": fields["line_items[0][price_data][currency]"], "metadata": {"ipguard_order": order},
            "mode": fields["mode"], "status": "open", "payment_status": "unpaid",
        })


class ReportShopTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "orders.sqlite3"
        self.checkout = CheckoutFixture()
        self.app = ReportShop(self.database, "http://127.0.0.1:8788", self.checkout)
        self.token = "a" * 64
        self.report = {
            "schema_version": 1, "scanner_version": "1.3.0", "project": "<script>private</script>",
            "gate": {"blocked": True}, "findings": [
                {"code": "COPYLEFT", "severity": "high", "path": "src/demo.js", "line": 12,
                 "evidence": "file header", "recommendation": "Verify the grant", "owner": "release team"},
            ],
        }

    def call(self, method, path, raw=b"", **headers):
        env = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": BytesIO(raw), **headers,
        }
        response = {}

        def start(status, received):
            response.update(status=int(status.split()[0]), headers=dict(received))

        return response, b"".join(self.app(env, start))

    def order(self, document=None, token=None, origin="http://127.0.0.1:8788"):
        return self.call("POST", "/orders", json.dumps(self.report if document is None else document).encode(),
                         HTTP_X_REPORT_ORDER=token or self.token, HTTP_ORIGIN=origin)

    def webhook(self, session, timestamp=None, signature=None):
        stamp = str(int(time.time()) if timestamp is None else timestamp)
        raw = json.dumps({"type": "checkout.session.completed", "livemode": False, "data": {"object": session}}).encode()
        digest = hmac.new(b"whsec_fixture", stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
        return self.call("POST", "/stripe/webhook", raw,
                         HTTP_STRIPE_SIGNATURE=f"t={stamp},v1={signature or digest}")

    def test_fulfillment_and_retry(self):
        self.assertEqual(self.order()[0]["status"], 200)
        self.assertEqual(self.order()[0]["status"], 200)
        self.assertEqual(self.checkout.creates, 1)
        fields = self.checkout.last_fields
        self.assertEqual(fields["line_items[0][price_data][unit_amount]"], 100)
        self.assertEqual(fields["line_items[0][price_data][currency]"], "usd")
        self.assertTrue(self.checkout.last_key.startswith("ipguard-report-"))
        path = "/orders/" + self.token + "/report"
        self.assertEqual(self.call("GET", path)[0]["status"], 402)
        self.assertEqual(self.call("GET", "/orders/" + "b" * 64 + "/report")[0]["status"], 404)
        session = {**next(iter(self.checkout.sessions.values())), "payment_status": "paid", "status": "complete"}
        self.assertEqual(self.webhook(session, signature="a" * 64)[0]["status"], 400)
        self.assertEqual(self.webhook(session, timestamp=int(time.time()) - 301)[0]["status"], 400)
        self.assertEqual(self.webhook({**session, "amount_total": 1})[0]["status"], 400)
        self.assertEqual(self.webhook({**session, "currency": "eur"})[0]["status"], 400)
        self.assertEqual(self.call("GET", path)[0]["status"], 402)
        self.assertEqual(self.webhook(session)[0]["status"], 200)
        self.assertEqual(self.webhook(session)[0]["status"], 200)
        response, body = self.call("GET", path)
        self.assertEqual(response["status"], 200)
        self.assertIn("attachment", response["headers"]["Content-Disposition"])
        self.assertIn(b"&lt;script&gt;private&lt;/script&gt;", body)
        self.assertNotIn(b"<script>", body)
        self.assertIn(b"Verify the grant", body)
        self.assertEqual(body, self.call("GET", path)[1])

    def test_return_reconciles_paid_checkout_without_webhook(self):
        self.order()
        session = next(iter(self.checkout.sessions.values()))
        session.update(payment_status="paid", status="complete")
        response, result = self.call("GET", "/orders/" + self.token)
        self.assertEqual(response["status"], 200)
        self.assertTrue(json.loads(result)["paid"])
        self.assertEqual(self.call("GET", "/orders/" + self.token + "/report")[0]["status"], 200)

    def test_invalid_input_and_origin_do_not_create_payment_sessions(self):
        self.assertEqual(self.order({})[0]["status"], 400)
        self.assertEqual(self.order(origin="https://other.example")[0]["status"], 403)
        self.assertEqual(self.checkout.creates, 0)
        self.order()
        self.assertEqual(self.order({**self.report, "project": "other"})[0]["status"], 409)
        self.assertEqual(self.checkout.creates, 1)

    def test_home_is_available_without_checkout(self):
        self.app = ReportShop(self.database, "http://127.0.0.1:8788")
        response, page = self.call("GET", "/")
        self.assertEqual(response["status"], 200)
        self.assertIn(b"$1.00", page)
        self.assertEqual(self.order()[0]["status"], 503)
