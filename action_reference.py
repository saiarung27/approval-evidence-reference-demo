"""Local, demo-only action reference; not a protocol-defined identifier."""
import hashlib
import json
import re

def terms_to_action(terms):
    if not isinstance(terms, dict) or set(terms) != {
        "agent_id", "category", "counterparty", "description", "amount"
    }:
        raise ValueError("not the exact supported action shape")
    pair = terms["amount"]
    if not isinstance(pair, dict) or set(pair) != {"amount", "currency"} or pair["currency"] != "USD":
        raise ValueError("demo supports USD only")
    amount = pair["amount"]
    if not isinstance(amount, str) or not re.fullmatch(r"(0|[1-9][0-9]*)\.[0-9]{2}", amount):
        raise ValueError("amount must be a positive fixed-two-decimal string")
    whole, cents = amount.split(".")
    minor = int(whole)*100 + int(cents)
    if not 0 < minor <= 9007199254740991:
        raise ValueError("unsupported amount")
    result = {k: terms[k] for k in ("agent_id", "category", "counterparty", "description")}
    if not all(isinstance(v,str) and v for v in result.values()):
        raise ValueError("action text fields must be nonempty strings")
    return dict(result, amount_minor=minor, currency="USD")

def action_reference_hash(action):
    """Independent service's illustrative local digest, not Poppy JCS."""
    return hashlib.sha256(json.dumps(action,sort_keys=True,separators=(",",":"),
                                     ensure_ascii=False,allow_nan=False).encode("utf-8")).hexdigest()
