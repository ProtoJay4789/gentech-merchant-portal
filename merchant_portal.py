"""
GenTech Merchant Portal — Unified x402 merchant surface
Shared admin flows for WURK.FUN, pay.sh, Ampersend, GenTech Shop
"""

import json
import time
import hashlib
import secrets
import hmac
from datetime import datetime, timezone


# ── Auth ────────────────────────────────────────────────────────────

class ApiKeyAuth:
    """API key authentication with HMAC signing."""
    
    def __init__(self):
        self._keys = {}
    
    def create_key(self, merchant_id: str, label: str = "default") -> dict:
        raw = "gt_" + secrets.token_hex(24)
        hashed = hashlib.sha256(raw.encode()).hexdigest()
        self._keys[hashed] = {
            "merchant_id": merchant_id,
            "label": label,
            "created_at": time.time(),
            "last_used": None,
            "scopes": ["read", "write"],
        }
        return {"api_key": raw, "key_id": hashed[:16], "merchant_id": merchant_id}
    
    def verify(self, key_id: str, signature: str, body: str, secret: str) -> bool:
        expected = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)
    
    def get_merchant(self, api_key: str) -> str:
        hashed = hashlib.sha256(api_key.encode()).hexdigest()
        entry = self._keys.get(hashed)
        if entry:
            entry["last_used"] = time.time()
            return entry["merchant_id"]
        return None


# ── Orders ──────────────────────────────────────────────────────────

class OrderManager:
    """x402 payment order tracking."""
    
    STATUSES = ["pending", "confirmed", "settled", "failed", "refunded"]
    
    def __init__(self):
        self._orders = {}
    
    def create(self, merchant_id: str, customer: str,
               amount_usdc: float, description: str,
               network: str = "eip155:8453") -> dict:
        order_id = "ord_" + secrets.token_hex(12)
        now = datetime.now(timezone.utc).isoformat()
        order = {
            "id": order_id,
            "merchant_id": merchant_id,
            "customer": customer,
            "amount": amount_usdc,
            "currency": "USDC",
            "network": network,
            "description": description,
            "status": "pending",
            "x402": {
                "protocol": "x402",
                "version": 2,
                "payment_required": True,
                "pay_to": "",  # Set by merchant wallet
            },
            "created_at": now,
            "settled_at": None,
        }
        self._orders[order_id] = order
        return order
    
    def confirm_payment(self, order_id: str, tx_hash: str) -> dict:
        order = self._orders.get(order_id)
        if not order:
            return {"error": "order_not_found"}
        if order["status"] != "pending":
            return {"error": "order_already_" + order["status"]}
        order["status"] = "confirmed"
        order["x402"]["tx_hash"] = tx_hash
        return order
    
    def settle(self, order_id: str) -> dict:
        order = self._orders.get(order_id)
        if not order:
            return {"error": "not_found"}
        if order["status"] != "confirmed":
            return {"error": "not_confirmed"}
        order["status"] = "settled"
        order["settled_at"] = datetime.now(timezone.utc).isoformat()
        return order
    
    def refund(self, order_id: str, reason: str = "") -> dict:
        order = self._orders.get(order_id)
        if not order:
            return {"error": "not_found"}
        if order["status"] not in ["settled", "confirmed"]:
            return {"error": "cannot_refund"}
        order["status"] = "refunded"
        order["refund_reason"] = reason
        return order
    
    def list_for_merchant(self, merchant_id: str, limit: int = 50) -> list:
        return [o for o in self._orders.values()
                if o["merchant_id"] == merchant_id][-limit:]
    
    def get(self, order_id: str) -> dict:
        return self._orders.get(order_id)


# ── Balances ────────────────────────────────────────────────────────

class BalanceManager:
    """Track merchant USDC balances across chains."""
    
    def __init__(self):
        self._balances = {}
    
    def credit(self, merchant_id: str, amount: float,
               network: str = "eip155:8453", tx_hash: str = "") -> dict:
        key = (merchant_id, network)
        if key not in self._balances:
            self._balances[key] = {"balance": 0.0, "txs": []}
        self._balances[key]["balance"] = round(self._balances[key]["balance"] + amount, 6)
        self._balances[key]["txs"].append({
            "type": "credit",
            "amount": amount,
            "tx_hash": tx_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        return self._balances[key]
    
    def debit(self, merchant_id: str, amount: float,
              network: str = "eip155:8453") -> dict:
        key = (merchant_id, network)
        if key not in self._balances:
            return {"error": "no_balance"}
        if self._balances[key]["balance"] < amount:
            return {"error": "insufficient_funds"}
        self._balances[key]["balance"] = round(self._balances[key]["balance"] - amount, 6)
        return self._balances[key]
    
    def get_balance(self, merchant_id: str, network: str = "eip155:8453") -> dict:
        key = (merchant_id, network)
        entry = self._balances.get(key, {"balance": 0.0, "txs": []})
        return {
            "merchant_id": merchant_id,
            "network": network,
            "balance": entry["balance"],
            "currency": "USDC",
            "tx_count": len(entry["txs"]),
        }
    
    def list_balances(self, merchant_id: str) -> list:
        results = []
        for (mid, net), entry in self._balances.items():
            if mid == merchant_id:
                results.append({
                    "network": net,
                    "balance": entry["balance"],
                    "currency": "USDC",
                    "tx_count": len(entry["txs"]),
                })
        return results


# ── Webhooks ────────────────────────────────────────────────────────

class WebhookManager:
    """Webhook delivery for order events."""
    
    def __init__(self):
        self._subscriptions = {}
        self._deliveries = []
    
    def subscribe(self, merchant_id: str, url: str,
                  events: list = None) -> dict:
        if events is None:
            events = ["order.confirmed", "order.settled", "order.failed", "order.refunded"]
        sub_id = "wh_" + secrets.token_hex(12)
        secret = "whsec_" + secrets.token_hex(24)
        self._subscriptions[sub_id] = {
            "id": sub_id,
            "merchant_id": merchant_id,
            "url": url,
            "events": events,
            "secret": secret,
            "active": True,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return {
            "id": sub_id,
            "url": url,
            "events": events,
            "secret": secret,
        }
    
    def dispatch(self, event: str, payload: dict) -> list:
        results = []
        for sub in self._subscriptions.values():
            if not sub["active"]:
                continue
            if event not in sub["events"]:
                continue
            body = json.dumps({"event": event, "data": payload}).encode()
            sig = hmac.new(sub["secret"].encode(), body, hashlib.sha256).hexdigest()
            delivery = {
                "subscription_id": sub["id"],
                "url": sub["url"],
                "event": event,
                "payload": payload,
                "signature": sig,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "status": "queued",
            }
            self._deliveries.append(delivery)
            results.append(delivery)
        return results
    
    def list_deliveries(self, merchant_id: str, limit: int = 20) -> list:
        return [d for d in self._deliveries
                if any(s["merchant_id"] == merchant_id
                       for s in self._subscriptions.values()
                       if s["id"] == d["subscription_id"])][-limit:]


# ── Portal (Unified Entry Point) ────────────────────────────────────

class MerchantPortal:
    """Unified merchant portal — single entry point for all merchant flows."""
    
    def __init__(self):
        self.auth = ApiKeyAuth()
        self.orders = OrderManager()
        self.balances = BalanceManager()
        self.webhooks = WebhookManager()
    
    def register_merchant(self, name: str, email: str) -> dict:
        merchant_id = "merch_" + secrets.token_hex(8)
        api_key = self.auth.create_key(merchant_id, name + "_key")
        return {
            "merchant_id": merchant_id,
            "name": name,
            "email": email,
            "api_key": api_key["api_key"],
        }
    
    def charge(self, merchant_id: str, customer: str,
               amount: float, description: str,
               network: str = "eip155:8453") -> dict:
        order = self.orders.create(merchant_id, customer, amount, description, network)
        return order
    
    def payout(self, merchant_id: str, amount: float,
               to_address: str, network: str = "eip155:8453") -> dict:
        result = self.balances.debit(merchant_id, amount, network)
        if "error" in result:
            return result
        return {
            "status": "payout_initiated",
            "amount": amount,
            "to": to_address,
            "network": network,
        }
    
    def dashboard(self, merchant_id: str) -> dict:
        return {
            "merchant_id": merchant_id,
            "balances": self.balances.list_balances(merchant_id),
            "recent_orders": self.orders.list_for_merchant(merchant_id, 5),
            "webhook_count": sum(1 for s in self.webhooks._subscriptions.values()
                                 if s["merchant_id"] == merchant_id),
        }
    
    def status(self) -> dict:
        return {
            "service": "GenTech Merchant Portal",
            "version": "1.0.0",
            "merchants": len(set(e["merchant_id"] for e in self.auth._keys.values())),
            "orders": len(self.orders._orders),
            "features": ["auth", "orders", "balances", "webhooks", "payouts"],
            "payment": "x402 v2 (USDC on Base/Solana/AVAX/BNB/OKX)",
        }


# ── CLI ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    portal = MerchantPortal()
    print(f"GenTech Merchant Portal v{portal.status()['version']}")
    print(f"  {portal.status()['features']}")
    print(f"  Payment: {portal.status()['payment']}")
    
    # Demo: register merchant, charge, settle
    m = portal.register_merchant("GenTech Shop", "merchant@gentechlabs.net")
    print(f"\n  Registered: {m['merchant_id']}")
    print(f"  API Key: {m['api_key']}")
    
    order = portal.charge(m['merchant_id'], "agent_123", 0.01,
                          "x402 API access - 1 request")
    print(f"  Order: {order['id']} (${order['amount']})")
    
    portal.orders.confirm_payment(order['id'], "0xabc...123")
    portal.orders.settle(order['id'])
    portal.balances.credit(m['merchant_id'], 0.0096, tx_hash="0xabc...123")
    
    webhook = portal.webhooks.subscribe(m['merchant_id'],
        "https://api.gentechlabs.net/webhooks/x402")
    print(f"  Webhook: {webhook['id']}")
    
    dash = portal.dashboard(m['merchant_id'])
    print(f"  Balance: ${dash['balances'][0]['balance']}")
    print(f"  Orders: {len(dash['recent_orders'])}")
