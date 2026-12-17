"""IPGuard hosted bundle. Only call from a trusted backend after authentication.

Use one Stripe customer per account, persisted by the account service. Never
accept a customer ID or redirect origin from the browser. Configure a dedicated
USD 10 monthly recurring price and enable cancellation in the billing portal.
Pass StripeClient(secret).v1 as api. Use the same price across all plugins.
"""
from uuid import UUID


class Bundle:
    def __init__(self, api, price_id, origin, live=False):
        if not origin.startswith("https://") or not price_id.startswith("price_"):
            raise ValueError("Expected HTTPS origin and Stripe price ID")
        self.api = api
        self.price = price_id
        self.home = origin.rstrip("/") + "/account"
        self.live = live

    def _matches(self, price):
        recurring = price.get("recurring") or {}
        return (price["id"] == self.price and price["livemode"] is self.live
                and price["currency"] == "usd" and price["unit_amount"] == 1000
                and recurring.get("interval") == "month"
                and recurring.get("interval_count") == 1
                and recurring.get("usage_type") == "licensed")

    def _subscriptions(self, customer):
        if not customer or not customer.startswith("cus_"):
            raise ValueError("Missing customer binding")
        return self.api.subscriptions.list(params={
            "customer": customer, "status": "all", "price": self.price,
            "expand": ["data.latest_invoice"]
        }).auto_paging_iter()

    def entitled(self, customer, plugin):
        """Call on each hosted request. Propagate API errors and deny on failure."""
        if not plugin:
            raise ValueError("Expected a server-side plugin identifier")
        for sub in self._subscriptions(customer):
            invoice = sub["latest_invoice"]
            items = sub["items"]["data"]
            if (sub["customer"] == customer and sub["status"] == "active"
                    and sub["livemode"] is self.live and not sub.get("pause_collection")
                    and invoice and invoice["status"] == "paid"
                    and len(items) == 1 and not sub["items"]["has_more"]
                    and items[0]["quantity"] == 1 and self._matches(items[0]["price"])):
                return True
        return False

    def checkout(self, customer, attempt):
        """Persist one UUID per customer until the open checkout completes/expires."""
        key = "ipguard-bundle-" + customer + "-" + str(UUID(attempt))
        price = self.api.prices.retrieve(self.price)
        if not price["active"] or not self._matches(price):
            raise ValueError("Expected USD 10 per month")
        for sub in self._subscriptions(customer):
            if sub["status"] not in ("canceled", "incomplete_expired"):
                raise ValueError("Manage the existing subscription in the portal")
        return self.api.checkout.sessions.create(params={
            "mode": "subscription", "customer": customer,
            "line_items": [{"price": self.price, "quantity": 1}],
            "success_url": self.home, "cancel_url": self.home,
        }, options={"idempotency_key": key})["url"]

    def manage(self, customer):
        if not customer or not customer.startswith("cus_"):
            raise ValueError("Missing customer binding")
        return self.api.billing_portal.sessions.create(params={
            "customer": customer, "return_url": self.home
        })["url"]
