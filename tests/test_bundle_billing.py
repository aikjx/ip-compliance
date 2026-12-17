import unittest
from unittest.mock import MagicMock
from bundle_billing import Bundle


class BillingTests(unittest.TestCase):
    def setUp(self):
        self.api = MagicMock()
        self.bundle = Bundle(self.api, "price_bundle", "https://example.org")
        self.price = dict(id="price_bundle", active=True, livemode=False,
                          currency="usd", unit_amount=1000, recurring=dict(
                              interval="month", interval_count=1, usage_type="licensed"))
        self.api.prices.retrieve.return_value = self.price
        self.sub = dict(customer="cus_a", status="active", livemode=False,
                        latest_invoice=dict(status="paid"),
                        items=dict(data=[dict(quantity=1, price=self.price)], has_more=False))
        self.rows = [self.sub]
        self.api.subscriptions.list.return_value.auto_paging_iter.return_value = self.rows
        self.attempt = "fb51dc84-b879-4345-a839-c5cbff318f31"

    def test_shared(self):
        for plugin in ("reports", "scanner"):
            self.assertTrue(self.bundle.entitled("cus_a", plugin))
        self.assertFalse(self.bundle.entitled("cus_b", "reports"))
        with self.assertRaises(ValueError):
            self.bundle.checkout("cus_a", self.attempt)

    def test_denied(self):
        for status in ("past_due", "canceled", "paused", "unpaid", "incomplete"):
            self.sub["status"] = status
            self.assertFalse(self.bundle.entitled("cus_a", "reports"))
        self.sub.update(status="active", latest_invoice=dict(status="open"))
        self.assertFalse(self.bundle.entitled("cus_a", "reports"))

    def test_checkout(self):
        self.rows.clear()
        create = self.api.checkout.sessions.create
        create.return_value = {"url": "checkout"}
        self.assertEqual(self.bundle.checkout("cus_a", self.attempt), "checkout")
        self.assertEqual(create.call_args.kwargs["params"]["mode"], "subscription")
        self.price["unit_amount"] = 100
        with self.assertRaises(ValueError):
            self.bundle.checkout("cus_a", self.attempt)
        create.assert_called_once()

    def test_portal(self):
        self.api.billing_portal.sessions.create.return_value = {"url": "portal"}
        self.assertEqual(self.bundle.manage("cus_a"), "portal")
