#!/usr/bin/env python3
"""Generate synthetic payment logs and planted.json (../../CONTRACTS.md section 4).

    generate.py --out DIR --rows N --seed S                                       small, for tests
    generate.py --out DIR --rows 1000000 --customers 20000 --merchants 300 --days 30      for a demo

N is the number of source records across the four files (at least the fixed persona, fraud and
edge-case records, about 170; a demo with few rows and many merchants can exceed N by its payouts). Same arguments, same bytes. Standard library only.

With --customers, the same customers return over time with their own cards, device and address, buy at
their usual merchants, and refunds, disputes and merchant payouts follow from their payments. Records are
written in time order as they are made, so memory does not grow with N. planted.json then lists only
the first SENSITIVE_CAP values of each class.

Everything is synthetic: published test PANs or Luhn-valid numbers in their BIN ranges, published
example IBANs or invented ones with a valid checksum, example.com, fictional phone ranges (US 555-01xx,
UK numbers that Ofcom reserves for drama), documentation IP ranges.
"""
import argparse
import bisect
import datetime as dt
import heapq
import itertools
import json
import os
import random
import re
import unicodedata

BASE = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
DAYS = 20
END = BASE + dt.timedelta(days=DAYS)  # a longer --days starts earlier
SENSITIVE_CAP = 2000

# --- reference data -----------------------------------------------------------------------------

FIRST = ("Amelia Ben Carlos Chloe Daniel Elena Farah George Hannah Ibrahim Ingrid Jack José Kavita "
         "Liam Lucía Mateo Mei Nadia Niamh Oliver Olga Pedro Quentin Rosa Samir Sofia Tomás Uma Zoë").split()
LAST = ("Abbott Banerjee Castillo Dimitrov Eriksen Fontaine García Haddad Iyer Jankowski Kowalczyk Lindqvist "
        "Moreau Müller Nakamura O'Connor Petrov Quintero Rossi Schneider Tanaka Ueda Varga Whitlock Xu Yilmaz Zhang").split()
STREETS = ("Alder Lane", "Birchwood Avenue", "Canal Street", "Dockside Road", "Elmhurst Drive", "Foundry Way",
           "Granary Row", "Hollybush Close", "Ironbridge Road", "Juniper Terrace", "Kingfisher Court")
# city, region, postcode, clear region of the postcode, country, phone prefix, currency, language
PLACES = [
    ("Columbus", "OH", "43215", "432", "US", "+1614555", "USD", "en-US"),
    ("Denver", "CO", "80202", "802", "US", "+1303555", "USD", "en-US"),
    ("Austin", "TX", "78701", "787", "US", "+1512555", "USD", "en-US"),
    ("London", "ENG", "EC1A 1BB", "EC1A", "GB", "+4420794600", "GBP", "en-GB"),
    ("Leeds", "ENG", "LS1 4AP", "LS1", "GB", "+4420794601", "GBP", "en-GB"),
    ("Dublin", "D", "D02 X285", "D02", "IE", "+4420794602", "EUR", "en-IE"),
]
# prefix, length, brand, funding, product, issuer, country
BINS = [
    ("411111", 16, "visa", "credit", "Classic", "First Example Bank", "US"),
    ("424242", 16, "visa", "credit", "Signature", "First Example Bank", "US"),
    ("400005", 16, "visa", "debit", "Debit", "Sample Savings Bank", "GB"),
    ("555555", 16, "mastercard", "credit", "World", "Example Card Services", "US"),
    ("510510", 16, "mastercard", "prepaid", "Prepaid", "Example Card Services", "IE"),
    ("222300", 16, "mastercard", "debit", "Standard", "Sample Savings Bank", "GB"),
    ("378282", 15, "amex", "credit", "Gold", "Example Charge Co", "US"),
    ("601111", 16, "discover", "credit", "It", "Example Discover Issuer", "US"),
    ("305693", 14, "diners", "credit", "Club", "Example Diners Issuer", "DE"),
    ("353011", 16, "jcb", "credit", "Standard", "Example JCB Issuer", "JP"),
]
TEST_PANS = ["4111111111111111", "4242424242424242", "4000056655665556", "5555555555554444",
             "5105105105105100", "2223003122003222", "378282246310005", "6011111111111117",
             "30569309025904", "3530111333300000"]
# 15-digit ids starting 52: a Mastercard prefix needs 16 digits, so these are never a card.
MERCHANTS = [
    ("529000000100017", "Northwind Outfitters", "5651", "Columbus", "US", "USD"),
    ("529000000100025", "Contoso Coffee", "5814", "Denver", "US", "USD"),
    ("529000000200031", "Fabrikam Electronics", "5732", "London", "GB", "GBP"),
    ("529000000200049", "Tailspin Travel", "4722", "Dublin", "IE", "EUR"),
    ("529000000300054", "Litware Streaming", "4899", "Austin", "US", "USD"),
]
ACQUIRERS = [("490001", "Example Acquiring Inc", "US"), ("490002", "Sample Merchant Services", "GB")]
CCY_NUM = {"USD": "840", "GBP": "826", "EUR": "978"}
USD_RATE = {"USD": 1.0, "GBP": 1.27, "EUR": 1.08}
SETTLE = {"529000000200049": "GBP"}  # sells in EUR, settles in GBP; the others settle in their own currency
# iban, bic, bank, bank country (published example IBANs)
IBANS = [
    ("DE89370400440532013000", "COBADEFFXXX", "Example Bank DE", "DE"),
    ("GB29NWBK60161331926819", "NWBKGB2LXXX", "Example Bank GB", "GB"),
    ("GB82WEST12345698765432", "WESTGB2LXXX", "Sample Western Bank", "GB"),
    ("FR1420041010050500013M02606", "PSSTFRPPXXX", "Example Bank FR", "FR"),
    ("NL91ABNA0417164300", "ABNANL2AXXX", "Example Bank NL", "NL"),
    ("ES9121000418450200051332", "CAIXESBBXXX", "Example Bank ES", "ES"),
    ("IT60X0542811101000000123456", "BLOPIT22XXX", "Example Bank IT", "IT"),
    ("AT611904300234573201", "BKAUATWWXXX", "Example Bank AT", "AT"),
    ("IE29AIBK93115212345678", "AIBKIE2DXXX", "Example Bank IE", "IE"),
]
PERSONA_IBAN = ("BE68539007547034", "GKCCBEBBXXX", "Example Bank BE", "BE")
DEBTOR_IBAN = "CH9300762011623852957"
DECLINES = [("51", "Insufficient funds", "insufficient_funds", "soft"), ("05", "Do not honor", "do_not_honor", "soft"),
            ("54", "Expired card", "expired_card", "hard"), ("43", "Stolen card, pick up", "stolen_card", "hard"),
            ("N7", "CVV2 mismatch", "security_code_mismatch", "hard")]
UAS = [("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "desktop", "web"),
       ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1", "mobile", "web"),
       ("NorthwindApp/8.4.1 (Android 16; Pixel 10)", "mobile", "mobile_app")]
REASONS = {"visa": [("10.4", "fraud", "Other Fraud - Card-Absent Environment"), ("13.1", "consumer_dispute", "Merchandise/Services Not Received")],
           "mastercard": [("4837", "fraud", "No Cardholder Authorization"), ("4853", "consumer_dispute", "Cardholder Dispute")]}
OPS = {"authorization": ("0110", "AUTH"), "capture": ("0230", "CAPT"), "refund": ("0110", "RFND"),
       "reversal": ("0410", "RVSL"), "void": ("0430", "VOID")}
STATUS = {"capture": ("captured", "CAP"), "refund": ("refunded", "REF"), "reversal": ("reversed", "REV"), "void": ("voided", "VOI")}

# Fields the field_rules must rewrite: every non-null value must be a token of the class (or of its
# partial class, where the source shortened the value itself).
ADDR = lambda p: {p + "line1": "address", p + "line2": "address_part", p + "city": "address_part", p + "region": "address_part",
                  p + "postal_code": "address_part", p + "postcode_region": "address_part"}
SENSITIVE_PATHS = {
    "payment_gateway": dict({"body.card.number": "card", "body.card.bin": "card_part", "body.card.last4": "card_part", "body.card.expiry": "card_expiry",
                             "body.card.product": "card_part", "body.card.issuer": "card_part", "body.card.vault_ref": "card_part", "body.card.holder": "person_name",
                             "body.customer.id": "customer_id", "body.customer.name": "person_name", "body.customer.email": "email",
                             "body.customer.phone": "phone", "body.customer.created_at": "customer_id", "body.shipping.name": "person_name",
                             "body.client.ip": "ip", "body.client.user_agent": "device_part", "body.client.device_id": "device_id", "body.client.session_id": "device_id",
                             "body.terminal.id": "device_id", "resource.host.name": "hostname"}, **ADDR("body.billing."), **ADDR("body.shipping.")),
    "legacy_processor": {"body.pan": "card", "body.bin": "card_part", "body.last4": "card_part", "body.iss": "card_part", "body.exp": "card_expiry",
                         "body.chname": "person_name", "body.custid": "customer_id", "body.email": "email", "body.phone": "phone",
                         "body.addr1": "address", "body.addr2": "address_part", "body.city": "address_part", "body.state": "address_part",
                         "body.zip": "address_part", "body.zipreg": "address_part", "body.tid": "device_id", "resource.host.name": "hostname"},
    "dispute_service": {"body.cardNumber": "card", "body.cardBin": "card_part", "body.cardLast4": "card_part", "body.cardIssuer": "card_part",
                        "body.cardExpiry": "card_expiry", "body.cardholderName": "person_name",
                        "body.customerId": "customer_id", "body.customerEmail": "email", "body.customerPhone": "phone", "resource.host.name": "hostname"},
    "payout_service": {"body.beneficiary_name": "person_name", "body.beneficiary_iban": "iban", "body.debtor_iban": "iban",
                       "body.beneficiary_bic": "iban_part", "body.beneficiary_bank_name": "iban_part", "body.debtor_bic": "iban_part",
                       "body.beneficiary_email": "email", "body.beneficiary_phone": "phone", "body.beneficiary_address": "address", "resource.host.name": "hostname"},
}
PARTIAL_CLASS = {"card": "card_part", "iban": "iban_part", "email": "contact_part", "phone": "contact_part", "person_name": "contact_part"}
# Values too short or too common to be searched for in text (four digits, "Columbus", "Gold"): check
# that these columns hold only tokens.
SHORT_COLUMNS = {
    "payment_events": {"card_bin": "card_part", "card_last4": "card_part", "card_product": "card_part", "card_expiry": "card_expiry", "billing_city": "address_part",
                       "billing_region": "address_part", "billing_postal_code": "address_part", "billing_postcode_region": "address_part", "shipping_city": "address_part",
                       "shipping_region": "address_part", "shipping_postal_code": "address_part", "shipping_postcode_region": "address_part"},
    "chargebacks": {"card_bin": "card_part", "card_last4": "card_part", "card_expiry": "card_expiry"},
}
# Fields that must hold a mask and never a token.
MASKED_PATHS = {
    "payment_gateway": {"body.card.cvv": "cvv", "body.iso8583.de55": "emv-data"},
    "legacy_processor": {"body.cvv2": "cvv", "body.pinblk": "pin-block", "body.trk2": "track-data"},
}


def luhn_digit(body):
    total = 0
    for i, c in enumerate(reversed(body)):
        d = int(c)
        if i % 2 == 0:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return str(-total % 10)


def ascii_upper(s):
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().upper()


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def fx(a, b):
    return round(USD_RATE[a] / USD_RATE[b], 6)


def money(cents):
    return "%d.%02d" % (cents // 100, cents % 100)


class Gen:
    def __init__(self, seed, merchants=None, days=DAYS):
        self.r = random.Random(seed)
        self.seed, self.merchants, self.days = seed, merchants or MERCHANTS, days
        self.start = END - dt.timedelta(days=days)
        self.n = 0
        self.lines = {"payment_gateway": [], "legacy_processor": [], "dispute_service": [], "payout_service": []}
        self.unrouted = dict.fromkeys(self.lines, 0)
        self.sens = {}
        self.never = {}
        self.near = []
        self.payments = []
        self.payout_open = {}
        self.sad = []

    # --- bookkeeping ---
    def s(self, cls, v):
        """Record a sensitive value exactly as it is about to be written."""
        self.sens.setdefault(cls, {})[str(v)] = 1
        return v

    def sad_value(self, v):
        self.never[v] = 1
        return v

    def emit(self, source, t, line, routed=True):
        self.n += 1
        self.lines[source].append((t, self.n, line))
        if not routed:
            self.unrouted[source] += 1

    def total(self):
        return sum(map(len, self.lines.values()))

    # --- ids ---
    def hexid(self, n):
        # Start with a letter: an all-digit id could look like a card number.
        return self.r.choice("abcdef") + "".join(self.r.choice("0123456789abcdef") for _ in range(n - 1))

    def uuid(self):
        h = self.hexid(32)
        return "-".join((h[:8], h[8:12], "4" + h[13:16], "a" + h[17:20], h[20:]))

    def alnum(self, n):
        return "".join(self.r.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(n))

    def digits(self, n):
        return "".join(self.r.choice("0123456789") for _ in range(n))

    def when(self):
        return self.start + dt.timedelta(milliseconds=self.r.randrange(self.days * 86400000))

    # --- people, cards, payments ---
    def person(self, name=None, email=None, place=None):
        r = self.r
        if name is None:
            f, l = r.choice(FIRST), r.choice(LAST)
            name = f + " " + l
            email = "%s.%s%d@example.com" % (ascii_upper(f).lower(), re.sub("[^a-z]", "", ascii_upper(l).lower()), r.randrange(10000))
        p = place or r.choice(PLACES)
        phone = p[5] + (str(r.randrange(100, 200)).zfill(4) if p[4] == "US" else self.digits(2))
        return {"name": name, "email": email, "phone": phone, "id": "cus_" + self.alnum(14), "place": p,
                "line1": "%d %s" % (r.randrange(1, 9900), r.choice(STREETS)), "line2": "Unit %d%s" % (r.randrange(1, 90), r.choice("ABCD")),
                "since": BASE - dt.timedelta(days=r.randrange(5, 2500), seconds=r.randrange(86400))}

    def card(self, pan=None):
        r = self.r
        if pan is None:
            if r.random() < 0.1:
                pan = r.choice(TEST_PANS)
            else:
                b = r.choice(BINS)
                body = b[0] + self.digits(b[1] - 7)
                pan = body + luhn_digit(body)
        b = next((x for x in BINS if pan.startswith(x[0])), None) or next(x for x in BINS if x[0][:2 if pan[0] in "36" else 1] == pan[:2 if pan[0] in "36" else 1])
        return {"pan": pan, "bin": pan[:6], "last4": pan[-4:], "meta": b, "yy": r.randrange(27, 32), "mm": r.randrange(1, 13)}

    def spell(self, pan, how=None):
        how = how or self.r.choices(["plain", "spaces", "dashes", "int"], [50, 20, 10, 20])[0]
        if how == "int":
            v = int(pan)
        elif how == "plain":
            v = pan
        else:
            sep = " " if how == "spaces" else "-"
            cut = (4, 10) if len(pan) in (14, 15) else (4, 8, 12)
            v = sep.join(pan[a:b] for a, b in zip((0,) + cut, cut + (len(pan),)))
        self.s("card", v)
        return v

    def order_no(self):
        body = self.r.choice(("90", "91", "18")) + self.digits(13)
        return body + luhn_digit(body)

    @staticmethod
    def acquirer(m):
        return ACQUIRERS[0] if m[4] == "US" else ACQUIRERS[1]

    def ntid(self, brand):
        if brand == "visa":
            while True:  # skip Luhn-valid ids: they are indistinguishable from a 15-digit card (see the column doc)
                v = "3" + self.digits(14)
                if luhn_digit(v[:-1]) != v[-1]:
                    return v
        return "MCC" + self.alnum(6).upper() + self.digits(4)

    def payment(self, person=None, card=None, merchant=None, cents=None, t=None):
        r = self.r
        m = merchant or r.choice(self.merchants)
        brand_card = card or self.card()
        t = t or self.when()
        return {"txn": "pay_" + self.alnum(20), "order": self.order_no(), "person": person or self.person(), "card": brand_card,
                "m": m, "acq": self.acquirer(m), "cents": cents or r.randrange(150, 90000), "t": t,
                "auth": self.alnum(6).upper(), "ntid": self.ntid(brand_card["meta"][2]), "arn": "7" + self.acquirer(m)[0] + self.digits(16),
                "tid": "T" + self.digits(7), "ref": "INV-" + self.digits(8), "captured": 0, "refunded": 0, "last": None, "rrn": None}

    # --- gateway ---
    def gateway(self, p, op, spell=None, full=False, decline=None, cents=None, msg=None, plant=None, t=None):
        r, c, per, m = self.r, p["card"], p["person"], p["m"]
        t = t or p["t"]
        cents = cents or p["cents"]
        if op == "capture":
            p["captured"] += cents
        if op == "refund":
            p["refunded"] += cents
        opt = lambda x: full or r.random() < x
        pl, exp = per["place"], "%02d/%02d" % (c["mm"], c["yy"])
        ua = per.get("ua") or r.choice(UAS)  # a returning customer has a device of his own
        eid = "evt_" + self.alnum(18)
        ip = self.s("ip", per.get("ip") or r.choice(("203.0.113.%d", "198.51.100.%d", "192.0.2.%d", "2001:db8:51::%x")) % r.randrange(1, 255))
        dev, sess = self.s("device_id", per.get("device") or self.hexid(32)), self.s("device_id", "sess_" + self.alnum(20))
        rrn = p["rrn"] = p["rrn"] or self.digits(12)
        name, email, phone, cid = (self.s("person_name", per["name"]), self.s("email", per["email"]),
                                   self.s("phone", per["phone"]), self.s("customer_id", per["id"]))
        line1 = self.s("address", per["line1"])
        pan = self.spell(c["pan"], spell)
        rc = decline or ("00", "Approved", None, None)
        status = "declined" if decline else STATUS[op][0] if op in STATUS else "approved"
        fee = max(10, cents * 29 // 1000)
        settle = SETTLE.get(m[0], m[5])
        rate, home = fx(m[5], settle), pl[6]
        wallet = not full and op == "authorization" and r.random() < 0.12
        addr = lambda: {"line1": line1, "line2": self.s("address_part", per["line2"]), "city": pl[0], "region": pl[1], "postal_code": pl[2],
                        "postcode_region": pl[3], "country": pl[4]}
        if " " in pl[2]:
            self.s("address_part", pl[2])
        ev = {
            "ts": iso(t), "level": "WARN" if decline else "INFO", "message": "",
            "service": {"name": "payment-gateway", "version": "5.12.3", "environment": "sandbox", "host": self.s("hostname", "gw-%d.pay.example.com" % r.randrange(1, 7)), "region": r.choice(("us-east-1", "eu-west-1"))},
            "trace": {"trace_id": self.hexid(32), "span_id": self.hexid(16)},
            "event": {"id": eid, "type": "payment." + op, "parent_id": p["last"], "received_at_ns": int(t.timestamp()) * 10**9 + r.randrange(10**9)},
            "payment": {"id": p["txn"], "order_id": int(p["order"]), "merchant_reference": p["ref"], "idempotency_key": self.uuid(), "rrn": rrn,
                        "stan": self.digits(6), "auth_code": None if decline else p["auth"], "arn": p["arn"] if op in ("capture", "refund") else None,
                        "network_transaction_id": p["ntid"], "method": "wallet" if wallet else "card", "status": status},
            "iso8583": {"mti": OPS[op][0], "processing_code": "200000" if op == "refund" else "000000", "pos_entry_mode": "071" if wallet else "010",
                        "pos_condition_code": "59", "response_code": rc[0], "response_text": rc[1], "transmission_time": iso(t)},
            "amount": {"value": money(cents), "minor": cents, "currency": m[5], "currency_numeric": CCY_NUM[m[5]], "tax": money(cents // 12),
                       "tip": money(cents // 10) if opt(.1) else None, "surcharge": money(cents // 100) if opt(.05) else None,
                       "cashback": "20.00" if full else None, "captured_total": money(p["captured"]), "refunded_total": money(p["refunded"])},
            "settlement": {"amount": money(int((cents - fee) * rate)), "currency": settle, "date": (t + dt.timedelta(days=2)).strftime("%Y-%m-%d"), "fx_rate": "%.8f" % rate},
            "cardholder_billing": {"amount": money(int(cents * fx(m[5], home))), "currency": home},
            "fees": {"total": money(fee), "interchange": money(fee * 6 // 10), "scheme": money(fee // 10)},
            "merchant": {"id": m[0], "name": m[1], "descriptor": m[1].upper()[:22] + " " + m[3].upper(), "mcc": m[2], "city": m[3], "country": m[4]},
            "terminal": {"id": self.s("device_id", p["tid"]), "type": "ecommerce"},
            "acquirer": dict(zip(("id", "name", "country"), p["acq"])),
            "card": {"number": pan, "bin": c["bin"], "last4": c["last4"], "expiry": exp, "brand": c["meta"][2], "funding": c["meta"][3], "product": c["meta"][4],
                     "issuer": self.s("card_part", c["meta"][5]), "issuer_country": c["meta"][6], "holder": name, "network_token": wallet,
                     "wallet": r.choice(("apple_pay", "google_pay", "samsung_pay")) if wallet or full else None, "vault_ref": self.s("card_part", "card_" + self.alnum(16)), "present": False},
            "customer": {"id": cid, "name": name, "email": email, "phone": phone, "created_at": self.s("customer_id", iso(per["since"]))},
            "billing": addr(),
            "shipping": dict(addr(), name=name, method=r.choice(("standard", "express", "pickup"))) if opt(.7) else None,
            "client": {"channel": ua[2], "ip": ip, "ip_country": pl[4],
                       "user_agent": self.s("device_part", ua[0]), "device_id": dev, "device_type": ua[1], "session_id": sess, "accept_language": pl[7]},
            "authentication": {"three_ds_version": "2.2.0", "three_ds_status": "N" if decline else "Y", "three_ds_flow": r.choice(("frictionless", "challenge")),
                               "ds_transaction_id": self.uuid(), "eci": ("00" if decline else "02") if c["meta"][2] == "mastercard" else ("07" if decline else "05"), "sca_exemption": r.choice(("low_value", "tra", "trusted_beneficiary", "recurring")) if opt(.2) else None,
                               "liability_shift": not decline, "avs_result": r.choice("YAZN"), "cvv_result": "N" if decline else "M", "cvm_method": "cdcvm" if wallet or full else None},
            "risk": {"score": r.randrange(60, 99) if decline else r.randrange(1, 60), "decision": "review" if decline else "accept",
                     "rules_hit": r.sample(["VELOCITY_CARD_24H", "IP_COUNTRY_MISMATCH", "NEW_DEVICE", "HIGH_AMOUNT", "IP_WATCHLIST:" + ip, "BIN_WATCHLIST:" + c["bin"]], 2) if decline or full else [],
                     "model_version": "fraud-2026.11", "velocity_24h": r.randrange(1, 9)},
            "recurring": {"enabled": True, "type": r.choice(("initial", "subsequent")), "subscription_id": "sub_" + self.alnum(14)} if opt(.12) else {"enabled": False},
            "installment": {"enabled": True, "number": 1, "count": r.choice((3, 6, 12))} if opt(.06) else {"enabled": False},
            "initiation": {"merchant_initiated": full or r.random() < .1, "stored_credential": full or r.random() < .3},
            "performance": {"latency_ms": r.randrange(80, 900), "acquirer_latency_ms": r.randrange(40, 700), "retry_count": r.choice((0, 0, 0, 1))},
        }
        if op != "authorization":  # no authentication or scoring after the authorization
            ev["authentication"] = ev["risk"] = None
        if ev["initiation"]["merchant_initiated"]:
            ev["initiation"]["mit_reason"] = r.choice(("recurring", "unscheduled", "installment", "no_show", "resubmission"))
        if decline or full:
            d = decline or DECLINES[0]
            ev["decline"] = {"reason": d[2], "category": d[3]}
        amt = "%s %s" % (money(cents), m[5])
        # The text writes the PAN with its own spelling, not always the field's.
        text_pan = lambda: self.spell(c["pan"], r.choice(("plain", "spaces", "dashes")))
        ev["message"] = msg or r.choice([
            lambda: "%s %s for %s card %s exp %s amount %s order %s" % (op, status, name, text_pan(), exp, amt, p["order"]),
            lambda: "%s %s: customer %s <%s> (%s) paid %s" % (op, status, name, email, cid, amt),
            lambda: "%s %s, receipt sent to %s and %s, ship to %s" % (op, status, email, phone, line1),
            lambda: "%s %s, %s card ending %s from %s, device %s" % (op, status, c["meta"][5], c["last4"], ip, dev),
            lambda: "%s %s on card %s, session %s, city=%s zip=%s" % (op, status, self.s("card_part", c["bin"] + "*" * (len(c["pan"]) - 10) + c["last4"]), sess, pl[0], pl[2]),
            lambda: "%s %s order=%s rrn=%s received_at_ns=%d" % (op, status, p["order"], rrn, ev["event"]["received_at_ns"]),
        ])()
        if plant:
            plant(ev)
        p["last"] = eid
        self.emit("payment_gateway", t, json.dumps(ev, ensure_ascii=False))
        return ev

    # --- legacy switch ---
    def legacy(self, p, op, spell="plain", full=False, decline=None, cents=None, msg=None, extra=None, t=None, email=None):
        r, c, per, m = self.r, p["card"], p["person"], p["m"]
        t = t or p["t"]
        cents = cents or p["cents"]
        pl = per["place"]
        rc = decline or ("00", "Approved", None, None)
        st = "DEC" if decline else STATUS[op][1] if op in STATUS else "APP"
        eid = "SW" + self.digits(10)
        rrn = p["rrn"] = p["rrn"] or self.digits(12)
        name = self.s("person_name", ascii_upper(per["name"]))
        nat = per["phone"]
        if nat.startswith("+1"):
            nat = "%s-%s-%s" % (nat[2:5], nat[5:8], nat[8:])
        email = email or per["email"]
        exp = "%02d%02d" % (c["yy"], c["mm"])
        fee = max(10, cents * 21 // 1000)
        settle = SETTLE.get(m[0], m[5])
        rate = fx(m[5], settle)
        if spell == "truncated":
            pan = self.s("card_part", c["bin"] + "*" * (len(c["pan"]) - 10) + c["last4"])
        else:
            pan = self.spell(c["pan"], spell)
        kv = [("evt", OPS[op][1]), ("st", st), ("evid", eid), ("pevid", p["last"] or ""), ("txn", p["txn"]), ("ord", p["order"]), ("mref", p["ref"]), ("mti", OPS[op][0]),
              ("pcode", "200000" if op == "refund" else "000000"), ("pem", "051"), ("pcc", "00"), ("stan", self.digits(6)), ("rrn", rrn), ("auth", "" if decline else p["auth"]),
              ("arn", p["arn"] if op in ("capture", "refund") else ""), ("ntid", p["ntid"]), ("rc", rc[0]), ("rctext", rc[1]), ("xmit", iso(t)),
              ("pan", pan), ("exp", exp), ("bin", c["bin"]), ("last4", c["last4"]), ("scheme", c["meta"][2]), ("fund", c["meta"][3]), ("iss", self.s("card_part", c["meta"][5])), ("issctry", c["meta"][6]),
              ("chname", name), ("custid", self.s("customer_id", per["id"])), ("email", self.s("email", email)), ("phone", self.s("phone", nat)),
              ("addr1", self.s("address", per["line1"])), ("addr2", self.s("address_part", per["line2"])), ("city", pl[0]), ("state", pl[1]), ("zip", pl[2]), ("zipreg", pl[3]), ("ctry", pl[4]),
              ("amt", money(cents)), ("de4", "%012d" % cents), ("ccy", m[5]), ("ccyn", CCY_NUM[m[5]]), ("stlamt", money(int((cents - fee) * rate))), ("stlccy", settle),
              ("stldt", (t + dt.timedelta(days=1)).strftime("%Y-%m-%d")), ("fx", "%.8f" % rate), ("fee", money(fee)), ("ifee", money(fee * 6 // 10)), ("tax", money(cents // 12)),
              ("tip", money(cents // 10) if full or r.random() < .3 else ""), ("cashback", "20.00" if full or r.random() < .05 else ""),
              ("mid", m[0]), ("mname", m[1]), ("mcc", m[2]), ("mcity", m[3]), ("mctry", m[4]), ("tid", self.s("device_id", p["tid"])), ("ttype", r.choice(("pos", "mpos", "unattended"))),
              ("acq", p["acq"][0]), ("acqname", p["acq"][1]), ("acqctry", p["acq"][2]), ("cp", "Yes"), ("chan", "pos"), ("eci", "00"), ("avs", "U"), ("cvvres", "P"),
              ("cvm", r.choice(("online_pin", "offline_pin", "signature", "none"))), ("dreason", decline[2] if decline else ""), ("lat", r.randrange(60, 600)), ("retry", 0),
              ("svcver", "3.9.41"), ("traceparent", "00-%s-%s-01" % (self.hexid(32), self.hexid(16)))]
        if " " in pl[2]:
            self.s("address_part", pl[2])
        kv += extra or []
        kv.append(("msg", msg or r.choice([
            lambda: "%s %s PAN %s %s" % (OPS[op][1], rc[1], pan, name),
            lambda: "%s completed ref %s amount %s" % (OPS[op][1], p["ref"], money(cents)),
            lambda: "%s %s card last4=%s bin=%s exp=%s" % (OPS[op][1], rc[1], c["last4"], c["bin"], exp),
            lambda: "%s sent to %s:8583 from %s" % (OPS[op][1], self.s("hostname", "acq-link-%d.pay.example.com" % r.randrange(1, 4)), self.s("ip", "10.20.%d.%d" % (r.randrange(256), r.randrange(1, 255)))),
            lambda: "host reply %s for %s order %s" % (rc[0], name, p["order"])])()))
        # Double quotes when needed; an apostrophe (O'CONNOR) would open a quote otherwise.
        q = lambda v: '"%s"' % v if re.search(r"[\s'=]", str(v)) else str(v)
        head = "%s %s PAYSW[%d]: %s " % (iso(t), self.s("hostname", "sw-%02d" % r.randrange(1, 5)), r.randrange(1000, 9999), "WARNING" if decline else "INFO")
        p["last"] = eid
        self.emit("legacy_processor", t, head + " ".join("%s=%s" % (k, q(v)) for k, v in kv))
        return eid

    # --- disputes ---
    def dispute(self, p, step, d=None, spell=None, t=None, statement=None):
        r, c, per, m = self.r, p["card"], p["person"], p["m"]
        pl = per["place"]
        if d is None:
            reason = r.choice(REASONS.get(c["meta"][2], REASONS["visa"]))
            d = {"id": "dp_" + self.alnum(16), "case": "CB" + self.digits(10), "reason": reason, "opened": t or p["t"] + dt.timedelta(days=r.randrange(1, 6)),
                 "orig": p["last"], "paid": p["t"], "ntypes": r.sample(["receipt", "proof_of_delivery", "customer_communication", "three_ds_log"], 2)}
        i = ["opened", "evidence_submitted", "escalated", "won", "lost", "accepted"].index(step)
        t = t or d["opened"] + dt.timedelta(hours=7 * i)
        fraud = d["reason"][1] == "fraud"
        ev_sent, closed = step in ("evidence_submitted", "escalated", "won", "lost"), step in ("won", "lost", "accepted")
        name, cid, email = self.s("person_name", per["name"]), self.s("customer_id", per["id"]), self.s("email", per["email"])
        exp = "%02d/%02d" % (c["mm"], c["yy"])
        pan = self.spell(c["pan"], spell)
        ev = {"timestamp": iso(t), "severity": "INFO", "appVersion": "2.7.0", "env": "sandbox", "host": self.s("hostname", "disputes-%d.pay.example.com" % r.randrange(1, 3)), "region": "us-east-1",
              "traceId": self.hexid(32), "spanId": self.hexid(16), "eventId": "dev_" + self.alnum(16), "eventType": "dispute." + step, "disputeId": d["id"], "networkCaseId": d["case"],
              "transactionId": p["txn"], "originalEventId": d["orig"], "originalTransactionTime": iso(d["paid"]), "originalAmount": money(p["cents"]), "originalCurrency": m[5],
              "orderId": p["order"], "rrn": p["rrn"], "arn": p["arn"], "network": c["meta"][2], "reasonCode": d["reason"][0], "reasonCategory": d["reason"][1], "reasonDescription": d["reason"][2],
              "stage": "pre_arbitration" if step == "escalated" else "chargeback",
              "status": {"opened": "needs_response", "evidence_submitted": "under_review", "escalated": "under_review"}.get(step, step),
              "outcome": {"won": "merchant_won", "lost": "issuer_won", "accepted": "issuer_won"}.get(step), "liability": "issuer" if step == "won" else "merchant", "isFraud": fraud,
              "fraudType": r.choice(("card_not_present", "lost_stolen", "account_takeover")) if fraud else None, "disputeAmount": money(p["cents"]), "disputeCurrency": m[5],
              "settlementAmount": money(p["cents"]), "settlementCurrency": m[5], "disputeFee": "15.00", "openedAt": iso(d["opened"]), "respondBy": iso(d["opened"] + dt.timedelta(days=20)),
              "respondedAt": iso(d["opened"] + dt.timedelta(hours=7)) if ev_sent else None, "resolvedAt": iso(t) if closed else None, "evidenceSubmitted": ev_sent,
              "evidenceTypes": d["ntypes"] if ev_sent else [], "evidenceCount": len(d["ntypes"]) if ev_sent else 0, "evidenceRef": "evidence/%s/package.zip" % d["id"] if ev_sent else None,
              "assignedQueue": "fraud-disputes" if fraud else "service-disputes", "merchantId": m[0], "merchantName": m[1], "merchantMcc": m[2], "merchantCountry": m[4], "acquirerId": p["acq"][0],
              "cardNumber": pan, "cardBin": c["bin"], "cardLast4": c["last4"], "cardExpiry": exp, "cardIssuer": self.s("card_part", c["meta"][5]), "cardIssuerCountry": c["meta"][6], "cardholderName": name,
              "customerId": cid, "customerEmail": email, "customerPhone": self.s("phone", per["phone"]),
              "cardholderStatement": statement or ("I, %s, did not make this purchase. Please reply to %s or call my office on %s." % (name, email, self.s("phone", "(%s) 555-%04d" % (r.choice(("614", "303", "512")), r.randrange(100, 200)))) if fraud else
                                                   "%s ordered goods to %s, %s that never arrived. My card ends in %s." % (name, self.s("address", per["line1"]), self.s("address_part", "%s, %s %s" % pl[:3]) if pl[4] == "US" else pl[2], c["last4"])),
              "message": "dispute %s %s for %s, card %s, customer %s" % (d["id"], step, name, self.spell(c["pan"], r.choice(("plain", "spaces"))), cid)}
        self.last_dispute = ev["eventId"]
        self.emit("dispute_service", t, json.dumps(ev, ensure_ascii=False))
        return d

    # --- payouts ---
    def payout(self, person=None, bank=None, steps=("created",), t=None, spaced=False, merchant=None, source_cents=None):
        r = self.r
        per, bank, m = person or self.person(), bank or r.choice(IBANS), merchant or r.choice(self.merchants)
        t = t or self.when()
        ccy = "GBP" if bank[3] == "GB" else "EUR"
        scheme = "faster_payments" if ccy == "GBP" else "swift" if m[5] == "USD" else r.choice(("SEPA_CT", "SEPA_INSTANT"))
        cents, pid, batch = r.randrange(5000, 900000), "po_" + self.alnum(16), "BATCH-%s-%02d" % (t.strftime("%Y%m%d"), r.randrange(1, 9))
        rate = fx(m[5], ccy)
        if source_cents:
            cents = int(source_cents * rate)
        iban, name = self.s("iban_part" if "*" in bank[0] else "iban", bank[0]), self.s("person_name", per["name"])
        self.s("iban", DEBTOR_IBAN)
        self.last_payout = {"payout_id": pid, "merchant_id": m[0], "amount": money(cents), "currency": ccy, "source_amount": money(source_cents or int(cents / rate)), "source_currency": m[5], "created": iso(t)}
        text_iban = self.s("iban", " ".join(re.findall(".{1,4}", iban))) if spaced else iban
        uetr, instr, e2e = self.uuid(), "INS" + self.digits(12), "E2E-" + self.alnum(12)
        for i, step in enumerate(steps):
            st = t + dt.timedelta(hours=5 * i)
            bad = {"returned": ("AC04", "Closed account number"), "rejected": ("AC01", "Incorrect account number")}.get(step, ("", ""))
            done = step in ("settled", "returned", "rejected")
            pl = per["place"]
            row = ["PO", iso(st), "ERROR" if bad[0] else "INFO", self.s("hostname", "payout-1.pay.example.com"), "4.1.0", "sandbox", "eu-west-1", self.hexid(32), self.hexid(16), "pev_" + self.alnum(16), "payout." + step,
                   pid, batch, instr, e2e, uetr, m[0], m[1], money(cents), ccy, "0.35", money(cents - 35), money(source_cents or int(cents / rate)), m[5], "%.8f" % rate, scheme, "SUPP",
                   name, r.choice(("individual", "business")), iban, self.s("iban_part", bank[1]), self.s("iban_part", bank[2]), bank[3], self.s("email", per["email"]), self.s("phone", per["phone"]),
                   self.s("address", "%s, %s %s, %s" % (per["line1"], pl[0], pl[2], pl[4])), pl[4], "Example Payments Ltd", DEBTOR_IBAN, self.s("iban_part", "UBSWCHZH80A"), "Payout %s to %s%s" % (batch, name, r.choice(("", ", IBAN ending in %s" % iban[-4:], ", acct ****%s" % iban[-4:])) if not spaced else ""),
                   {"created": "pending", "submitted": "in_transit", "settled": "paid", "returned": "returned"}.get(step, "failed"), bad[0], bad[1], iso(t), t.strftime("%Y-%m-%d"),
                   (t + dt.timedelta(days=1)).strftime("%Y-%m-%d"), iso(st) if done else "", "1", r.choice(("clear", "clear", "review")), "SCR-" + self.digits(8), str(r.randrange(1, 60)), str(r.randrange(20, 900)),
                   # Upper-case word right after the IBAN: the case the PII pack alone misses.
                   "payout %s to %s account %s VIA %s" % (step, name, text_iban, scheme.upper()) if spaced or not bad[0] else "payout %s by %s (%s): %s" % (step, bank[2], bank[1], bad[1])]
            self.emit("payout_service", st, "|".join(row))
        return pid

    # --- records no route accepts ---
    def noise(self, kind=None):
        r, t = self.r, self.when()
        kind = kind if kind is not None else r.randrange(4)
        svc = {"name": "payment-gateway", "version": "5.12.3", "environment": "sandbox", "host": self.s("hostname", "gw-1.pay.example.com"), "region": "us-east-1"}
        if kind == 0:
            # Personal data in a record the tables do not know: tokenization must not depend on routing.
            p = self.person()
            ev = {"ts": iso(t), "level": "INFO", "message": "profile updated for %s" % self.s("person_name", p["name"]), "service": svc,
                  "trace": {"trace_id": self.hexid(32), "span_id": self.hexid(16)}, "event": {"id": "evt_" + self.alnum(18), "type": "customer.updated"},
                  "customer": {"id": self.s("customer_id", p["id"]), "name": p["name"], "email": self.s("email", p["email"]), "phone": self.s("phone", p["phone"])}}
            self.emit("payment_gateway", t, json.dumps(ev, ensure_ascii=False), routed=False)
        elif kind == 1:
            self.emit("legacy_processor", t, "%s sw-01 PAYSW[%d]: INFO network echo 0800/0810 ok host=SCHEME-A rtt_ms=%d" % (iso(t), r.randrange(1000, 9999), r.randrange(3, 60)), routed=False)
        elif kind == 2:
            ev = {"timestamp": iso(t), "severity": "DEBUG", "eventType": "scheduler.tick", "traceId": self.hexid(32), "spanId": self.hexid(16), "openCases": r.randrange(500), "message": "node %s took over from %s" % (self.s("hostname", "disputes-2"), self.s("hostname", "disputes-1"))}
            self.emit("dispute_service", t, json.dumps(ev), routed=False)
        else:
            self.emit("payout_service", t, "TRL|BATCH-%s-01|%d|%s" % (t.strftime("%Y%m%d"), r.randrange(1, 90), money(r.randrange(10**7))), routed=False)

    # --- fixed records ---
    def malformed(self):
        """Truncated lines. The operators withhold the text, so nothing in them may reach S3."""
        t = self.when()
        self.emit("payment_gateway", t, '{"ts":"%s","level":"INFO","customer":{"name":"%s","email":"%s' % (iso(t), self.s("person_name", "Tobias Trunkett"), self.s("email", "tobias.trunkett@example.com")), routed=False)
        self.emit("legacy_processor", t, '%s sw-01 PAYSW[1044]: INFO evt=AUTH pan=%s chname="%s' % (iso(t), self.spell("4242424242424242", "plain"), self.s("person_name", "THEODORA UNQUOTED")), routed=False)
        self.emit("payout_service", t, "PO|%s|INFO|payout-1.pay.example.com|%s|%s" % (iso(t), self.s("person_name", "Bernadette Shortrow"), self.s("iban", "DE89370400440532013000")), routed=False)

    def fixed(self):
        day = lambda d, h=10, mi=0: BASE + dt.timedelta(days=d, hours=h, minutes=mi)
        out = {}
        nw, cc, fe = MERCHANTS[0], MERCHANTS[1], MERCHANTS[2]

        # 1. One card, four spellings, two applications and a dispute.
        dana = self.person("Dana Whitfield", "dana.whitfield@example.com", PLACES[0])
        card = self.card("4012888888881881")
        ids = {"payment_gateway": [], "legacy_processor": [], "dispute_service": []}
        for i, how in enumerate(("plain", "spaces", "dashes", "int")):
            p1 = self.payment(dana, card, nw, 2500 + i * 1000, day(3, 9, i * 7))
            ids["payment_gateway"].append(self.gateway(p1, "authorization", spell=how)["event"]["id"])
        for i, how in enumerate(("plain", "spaces")):
            p2 = self.payment(dana, card, cc, 640 + i * 10, day(4, 8, i))
            ids["legacy_processor"].append(self.legacy(p2, "authorization", spell=how))
        self.dispute(p1, "opened", spell="plain", t=day(9))
        ids["dispute_service"].append(self.last_dispute)
        out["one_card"] = {"card": card["pan"], "cardholder": dana["name"], "spellings_as_logged": ["4012888888881881", "4012 8888 8888 1881", "4012-8888-8888-1881", 4012888888881881],
                           "event_ids": ids, "expected_rows": {"payment_events": 6, "chargebacks": 1}, "expected_rows_by_source": {"payment_gateway": 4, "legacy_processor": 2, "dispute_service": 1},
                           "expected_distinct_card_idx": 1, "how": "read card_idx of any event in event_ids; it finds all the rows. BIN and last four have no index"}

        # 2. One payment: authorized, captured, partly refunded, charged back.
        marcus = self.person("Marcus Oyelaran", "marcus.oyelaran@example.com", PLACES[3])
        p = self.payment(marcus, self.card("5200828282828210"), fe, 18999, day(5))
        self.gateway(p, "authorization")
        cap = self.gateway(p, "capture", t=day(5, 12))["event"]["id"]
        self.gateway(p, "refund", cents=4000, t=day(7))
        p["last"] = cap
        d = self.dispute(p, "opened", t=day(10))
        self.dispute(p, "evidence_submitted", d)
        self.dispute(p, "lost", d)
        out["refund_and_chargeback"] = {"transaction_id": p["txn"], "customer_email": marcus["email"], "dispute_id": d["id"], "captured": "189.99", "refunded": "40.00", "disputed": "189.99",
                                        "expected_rows": {"payment_events": 3, "chargebacks": 3}, "expected_event_types": {"payment_events": ["authorization", "capture", "refund"],
                                                                                                                        "chargebacks": ["opened", "evidence_submitted", "lost"]}}

        # 3. One customer in every source; the legacy switch writes the email in another case.
        priya = self.person("Priya Raghunathan", "priya.raghunathan@example.com", PLACES[1])
        pc = self.card("6011000990139424")
        for i in range(2):
            last = self.gateway(self.payment(priya, pc, nw, 5000 + i, day(6, 9 + i)), "authorization")
        for i in range(3):
            self.legacy(self.payment(priya, pc, cc, 700 + i, day(6, 13 + i)), "authorization", email="Priya.Raghunathan@Example.com")
        self.payout(priya, PERSONA_IBAN, ("created", "submitted", "settled"), day(8), spaced=True)
        out["cross_source_customer"] = {"name": priya["name"], "email": priya["email"], "email_in_legacy": "Priya.Raghunathan@Example.com", "customer_id": priya["id"], "iban": PERSONA_IBAN[0],
                                        "expected_rows": {"payment_events": 5, "payouts": 3}, "expected_rows_by_source": {"payment_gateway": 2, "legacy_processor": 3, "payout_service": 3},
                                        "expected_distinct_email_idx": 1, "event_id": last["event"]["id"]}

        # 4. Near misses that must stay clear, in fields and in text.
        near = self.payment(card=self.card("3566002020360505"), merchant=nw, cents=411111, t=day(2))
        near["order"] = "9000000000000001"
        assert luhn_digit(near["order"][:-1]) == near["order"][-1]
        ns = 1796256000123456789

        def plant_ns(ev):
            ev["event"]["received_at_ns"] = ns
        e = self.gateway(near, "authorization", spell="plain", full=True, plant=plant_ns, msg="authorization approved order=9000000000000001 received_at_ns=%d amount=4111.11 "
                         "total 1.234.123.100,00 EUR at 2026-12-01 10:15:30 (10:15:30:250) build 5.12.3.0 firmware=2.4.10.1 sdk v4.2.0.1 agent Chrome/143.0.0.0 schema 1.2.3.4.5 "
                         "via 127.0.0.1 and ::1, period ending 2026-11-30, month ending 2026, ticket #1881, ref 1881, item 4012 of 9999, bin 12 of 40, cabin 123456, last 24 hours, "
                         "std::map, retry 2*1000 ms, host reply 00, merchant city Columbus. Dear Customer" % ns)
        out["near_misses"] = {"event_id": e["event"]["id"], "clear_columns": {"order_id": near["order"], "amount": "4111.110", "merchant_id": nw[0], "arn": e["payment"]["arn"] or None, "rrn": near["rrn"]},
                              "clear_message": e["message"]}

        # 5. Data the application should never have logged.
        def bad_gateway(ev):
            ev["card"]["cvv"] = "731"
            ev["iso8583"]["de55"] = self.sad_value("9F2608A1B2C3D4E5F607185A084111111111111111" + "5F2403281231")
            ev["debug"] = {"raw_request": json.dumps({"number": self.spell("4111111111111111", "plain"), "expiry": "%02d/%02d" % (sad["card"]["mm"], sad["card"]["yy"]),
                                                      "cvv": "731", "holder": self.s("person_name", "Rupert Rawbody"), "last4": "1111", "bin": "411111",
                                                      "city": "San Jose", "zip": "95113", "ip": self.s("ip", "198.51.100.231"), "hostname": self.s("hostname", "pos-lane-7")})}
        for v in ("cvv=731", 'cvv": "731', 'cvv\\": \\"731'):
            self.sad_value(v)
        sad = self.payment(card=self.card("4111111111111111"), merchant=nw, t=day(1))
        disc = self.sad_value("%02d%02d1010000099887766" % (sad["card"]["yy"], sad["card"]["mm"]))
        tr2 = self.sad_value("4111111111111111=" + disc)
        tr1 = self.sad_value("RAWTRACK/ONE^" + disc)
        self.s("person_name", "RAWTRACK/ONE")
        g = self.gateway(sad, "authorization", spell="plain", plant=bad_gateway, msg="retry with cvv=731, swipe ;%s? %%B4111111111111111^%s?" % (tr2, tr1))
        self.sad_value("8F3A6C1D22E07B94")
        self.sad_value("cvv2=8642")
        sad2 = self.payment(card=self.card("5105105105105100"), merchant=cc, t=day(1, 11))
        l = self.legacy(sad2, "authorization", full=True, extra=[("cvv2", "8642"), ("pinblk", "8F3A6C1D22E07B94"), ("trk2", self.sad_value("5105105105105100=" + disc))],
                        msg="pin verify pin_block=8F3A6C1D22E07B94 cvv2=8642")
        out["masked_fields"] = {"event_ids": {"payment_gateway": g["event"]["id"], "legacy_processor": l}, "note": "A 3-digit code cannot be searched for on its own; never_revealable lists it with its key"}

        # 6. A PAN the source truncated itself: a token without index, although the column is of class card.
        tp = self.payment(card=self.card("5555555555554444"), merchant=cc, t=day(1, 12))
        e = self.legacy(tp, "refund", spell="truncated", msg="RFND completed")
        out["truncated_pan"] = {"event_id": e, "card": "555555******4444", "card_tok_class": "card_part", "card_idx": None}

        # 6b. Partial values in text, and contact data the source shortened. {class:value} marks the template.
        text = ("card ending {card_part:1881}, last4={card_part:1881}, last four digits are {card_part:1881}, Visa *{card_part:1881}, first6: {card_part:401288}, first6/last4 {card_part:401288/1881}, "
                "masked {card_part:401288******1881} or {card_part:**** **** **** 1881} or {card_part:401288...1881}, BIN list {card_part:411111, 424242}, valid thru {card_expiry:09/28}, "
                "IBAN ending in {iban_part:3000}, {iban_part:DE89 **** **** 3000}, acct {iban_part:****7034}, code sent to phone ending {contact_part:0143}, call {contact_part:***-***-0143}, "
                "mail {contact_part:d***@example.com}, Mrs {contact_part:Whitfield}, from {ip:203.0.113.77},{ip:203.0.113.78} and [{ip:2001:db8:51::4d}]:443 and {ip:::ffff:198.51.100.9}, "
                "net {device_part:2001:db8:51::/48} {device_part:203.0.113.x}, proxy https://{hostname:gw-3.pay.example.com}:8443/v1 to {hostname:sw-02}, ship to {address:12 Canal Street}, "
                "{address_part:Unit 7B}, {address_part:Columbus, OH 43215}, postcode {address_part:EC1A 1BB}, city={address_part:Leeds} zip={address_part:80202} state={address_part:CO}, "
                "agent {device_part:Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36}, "
                "device_id={device_id:0f1e2d3c-4b5a-4978-8697-a5b4c3d2e1f0}")
        mark = re.compile(r"\{([a-z_]+):([^{}]*)\}")
        for c, v in mark.findall(text):
            if len(v) > 7 and not v.startswith("*"):
                self.s(c, v)
        gwen = self.person("Gwen Partial", "gwen.partial@example.com", PLACES[3])
        pp = self.payment(gwen, self.card("4000056655665556"), nw, t=day(2, 15))

        def shortened(ev):
            ev["customer"]["email"] = self.s("contact_part", "g***l@example.com")
            ev["customer"]["phone"] = self.s("contact_part", "+44 ** **** *017")
        e = self.gateway(pp, "authorization", spell="plain", plant=shortened, msg=mark.sub(r"\2", text))
        out["partial_in_text"] = {"event_id": e["event"]["id"], "table": "payment_events", "column": "message",
                                  "message_with_each_token_as_its_class": mark.sub(r"<\1>", text),
                                  "column_token_classes": {"customer_email_tok": "contact_part", "customer_phone_tok": "contact_part"}, "null_columns": ["customer_email_idx", "customer_phone_idx"]}
        # The bank data of a payout, shortened by the source.
        self.payout(gwen, ("DE89**************3000",) + IBANS[0][1:], t=day(2, 16))

        # 7. One of every operation, a decline in each source, every dispute and payout outcome.
        for op in ("reversal", "void", "capture", "refund"):
            for f in (self.gateway, self.legacy):
                q = self.payment()
                f(q, "authorization")
                f(q, op, t=q["t"] + dt.timedelta(minutes=9))
        self.gateway(self.payment(), "authorization", decline=DECLINES[0])
        self.legacy(self.payment(), "authorization", decline=DECLINES[2])
        for reason, steps in (("fraud", ("opened", "evidence_submitted", "escalated", "won")), ("consumer_dispute", ("opened", "accepted"))):
            q = self.payment(card=self.card("4000056655665556"))
            self.gateway(q, "capture")
            d = {"id": "dp_" + self.alnum(16), "case": "CB" + self.digits(10), "reason": next(x for x in REASONS["visa"] if x[1] == reason), "opened": q["t"] + dt.timedelta(days=2),
                 "orig": q["last"], "paid": q["t"], "ntypes": ["receipt", "three_ds_log"]}
            for s in steps:
                self.dispute(q, s, d)
        for i, last in enumerate(("returned", "rejected")):
            self.payout(bank=IBANS[5 + i], steps=("created", last))
        for k in range(4):
            self.noise(k)
        self.malformed()
        return out

    # --- one connected fraud case ---
    def fraud(self):
        """Card testing -> large purchases -> chargebacks -> payouts to one mule account. Has a random
        stream of its own, and a device, IP address, card ranges and IBAN no other record uses."""
        keep, self.r = self.r, random.Random("fraud-%d" % self.seed)
        r = self.r
        at = lambda d, h, m=0, s=0: BASE + dt.timedelta(days=d, hours=h, minutes=m, seconds=s)
        device, ip = "f" + self.hexid(31), "2001:db8:f4a:7d::66"
        ua = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36", "desktop", "web")
        accounts = [dict(self.person(n, e, PLACES[k]), device=device, ip=ip, ua=ua) for k, (n, e) in enumerate((
            ("Victor Lanz", "v.lanz.7741@example.com"), ("Tessa Morrow", "tessa.morrow.shop@example.com"), ("Ilya Brandt", "ibrandt.88@example.com"), ("Nora Quill", "quill.nora.x@example.com")))]
        cards = []
        while len(cards) < 40:
            body = r.choice(("453201", "541333")) + self.digits(9)
            if body + luhn_digit(body) not in cards:
                cards.append(body + luhn_digit(body))
        good = sorted(r.sample(range(8, 40), 5))
        shop = MERCHANTS[4]

        def score(value, rules):
            def plant(ev):
                ev["risk"].update(score=value, decision="review", rules_hit=rules, velocity_24h=r.randrange(1, 4))
            return plant
        tests, t = [], at(12, 2, 10)
        for k, pan in enumerate(cards):
            p = self.payment(accounts[k % 4], self.card(pan), shop, r.randrange(50, 200), t)
            ok = k in good
            e = self.gateway(p, "authorization", spell="plain", decline=None if ok else r.choice(DECLINES), plant=score(r.randrange(70, 99), ["VELOCITY_DEVICE_1H", "CARD_TESTING"]))
            tests.append({"event_id": e["event"]["id"], "transaction_id": p["txn"], "card": pan, "email": p["person"]["email"], "amount": money(p["cents"]), "currency": shop[5],
                          "time": iso(t), "status": "approved" if ok else "declined"})
            t += dt.timedelta(seconds=r.randrange(35, 90))
        victims = {k: self.person(n, e, PLACES[j]) for j, (k, (n, e)) in enumerate(zip(good, (
            ("Harriet Osgood", "harriet.osgood@example.com"), ("Desmond Pike", "desmond.pike@example.com"), ("Yvonne Tremblay", "yvonne.tremblay@example.com"),
            ("Callum Reyes", "callum.reyes@example.com"), ("Bettina Holloway", "bettina.holloway@example.com"))))}
        buys, disputes, t = [], 0, at(12, 9, 5)
        for j in range(12):
            k, m = good[j % 5], MERCHANTS[(0, 2, 3)[j % 3]]
            p = self.payment(accounts[k % 4], self.card(cards[k]), m, r.randrange(80000, 240000), t)
            auth = self.gateway(p, "authorization", spell="plain", plant=score(r.randrange(45, 70), ["HIGH_AMOUNT", "NEW_DEVICE"]))["event"]["id"]
            capt = self.gateway(p, "capture", t=t + dt.timedelta(minutes=20))["event"]["id"]
            q = dict(p, person=victims[k])  # the real cardholder disputes it, under his own name and email
            d = {"id": "dp_" + self.alnum(16), "case": "CB" + self.digits(10), "reason": next(x for x in REASONS[p["card"]["meta"][2]] if x[1] == "fraud"),
                 "opened": at(14 + j % 3, 8 + j % 9, r.randrange(60)), "orig": capt, "paid": p["t"], "ntypes": ["receipt", "three_ds_log"]}
            for step in ("opened", "lost"):
                self.dispute(q, step, d)
                disputes += 1
            buys.append({"transaction_id": p["txn"], "event_ids": [auth, capt], "card": cards[k], "email": p["person"]["email"], "merchant_id": m[0], "merchant_name": m[1], "amount": money(p["cents"]),
                         "currency": m[5], "time": iso(t), "dispute_id": d["id"], "cardholder": victims[k]["name"], "cardholder_email": victims[k]["email"]})
            t += dt.timedelta(minutes=r.randrange(8, 25))
        mule = (make_iban("DE", "999999990066017743"), "EXMPDEFFXXX", "Example Bank DE", "DE")
        outs, steps = [], ("created", "submitted", "settled")
        for j, (n, e, m) in enumerate((("Marek Dolan", "marek.dolan@example.com", MERCHANTS[0]), ("Lena Fisk", "lena.fisk@example.com", MERCHANTS[2]), ("Oskar Winther", "oskar.winther@example.com", MERCHANTS[3]))):
            taken = sum(int(b["amount"].replace(".", "")) for b in buys if b["merchant_id"] == m[0]) * 9 // 10
            who = self.person(n, e, PLACES[3 + j])
            for i, part in enumerate((taken * 6 // 10, taken - taken * 6 // 10)):
                self.payout(who, mule, steps, at(13, 1 + 8 * i, 7 * j), merchant=m, source_cents=part)
                outs.append(dict(self.last_payout, beneficiary=n, beneficiary_email=e))
        self.r = keep
        total = lambda rows, amount, ccy: {c: money(sum(int(x[amount].replace(".", "")) for x in rows if x[ccy] == c)) for c in sorted({x[ccy] for x in rows})}
        return {
            "story": "One device and IP test 40 cards with small amounts; 5 are approved and make 12 large purchases at 3 merchants; the real cardholders dispute all of them; "
                     "90 percent of the money has left in 6 payouts to one IBAN under 3 names",
            "device_id": device, "ip": ip, "account_emails": [x["email"] for x in accounts], "account_customer_ids": [x["id"] for x in accounts], "cards_tested": cards, "cards_used": [cards[k] for k in good],
            "mule_iban": mule[0], "beneficiaries": sorted({o["beneficiary"] for o in outs}),
            "card_testing": {"merchant_id": shop[0], "first": tests[0]["time"], "last": tests[-1]["time"], "attempts": len(tests), "approved": len(good), "declined": len(tests) - len(good), "events": tests},
            "purchases": buys, "purchase_totals": total(buys, "amount", "currency"), "payouts": outs, "payout_source_totals": total(outs, "source_amount", "source_currency"),
            "expected_rows": {"payment_events": len(tests) + 2 * len(buys), "chargebacks": disputes, "payouts": len(outs) * len(steps)},
            "expected_event_types": {"payment_events": {"authorization": len(tests) + len(buys), "capture": len(buys)}, "chargebacks": {"opened": len(buys), "lost": len(buys)},
                                     "payouts": {x: len(outs) for x in steps}},
            "how": "payment_events by device_id_idx or client_ip_idx; chargebacks by card_idx or transaction_id; payouts by beneficiary_iban_idx. No other record has any of these values"}

    # --- random volume ---
    def fill(self, rows):
        r = self.r
        left = lambda: rows - self.total()
        while left() > 0:
            x = r.random()
            if x < .03:
                self.noise()
            elif x < .09:
                self.payout(steps=("created", "submitted", r.choices(("settled", "returned", "rejected"), (90, 6, 4))[0])[:min(3, left())])
            else:
                f = self.gateway if r.random() < .65 else self.legacy
                p = self.payment()
                if r.random() < .12:
                    f(p, "authorization", decline=r.choice(DECLINES))
                    continue
                f(p, "authorization")
                for op, prob in ((r.choice(("void", "reversal")), .06), ("capture", .75), ("refund", .1)):
                    if left() <= 0 or r.random() > prob:
                        continue
                    f(p, op, t=p["t"] + dt.timedelta(minutes=r.randrange(1, 600)))
                    if op in ("void", "reversal"):
                        break
                if p["captured"] and left() > 0 and r.random() < .12:
                    d = self.dispute(p, "opened")
                    for s in ("evidence_submitted", r.choice(("won", "lost"))):
                        if left() > 0:
                            self.dispute(p, s, d)


# --- demo volume: returning customers ---------------------------------------------------------------

MORE_FIRST = ("Aaron Abigail Adrian Aisha Alan Alice Amir Andrea Anya Arjun Astrid Beatriz Bruno Camille Cedric Clara Conor Dalia Dario Diego Dmitri Edith Edwin Eleanor Emil Esther "
              "Fatima Felix Fiona Frida Gareth Gemma Gustav Hana Harold Hazel Helena Hugo Imani Irene Isaac Jasmine Joel Julia Karim Keiko Kieran Lars Leila Leon Lydia Magnus Marta "
              "Milan Mira Naomi Nikhil Nina Noah Omar Paloma Patrick Petra Priscilla Rafael Ravi Renata Robin Ruth Salma Sean Selma Simon Stella Sven Tariq Thea Theo Tobias Valeria "
              "Vera Vikram Wanda Wesley Yara Yusuf Zara").split()
MORE_LAST = ("Adler Ahmed Alvarez Andersen Archer Baker Barros Becker Bennett Bergman Blake Bose Brennan Burke Calloway Carver Chandra Chen Costa Crane Dalton Das Delgado Dixon Doyle "
             "Dvorak Ellison Farrell Fischer Fletcher Forsyth Frost Gallagher Gibson Goldberg Gonzalez Graves Gupta Hale Hansen Hart Hayes Hoffmann Holm Hughes Ibarra Ivanov Jensen Joshi "
             "Kaplan Keller Khan Kim Klein Kovacs Kumar Lambert Larsen Lehmann Lopez Lund Malik Marsh Mehta Mendez Meyer Mills Morgan Nair Navarro Nielsen Novak Nunez Okafor Ortega Osborne "
             "Park Patel Pereira Quigley Rao Reid Rivera Romero Rosen Sato Schmidt Shah Silva Sorensen Stone Suzuki Thorne Torres Vance Vogel Wagner Walsh Weber Wolfe Yamada Young Zimmer").split()
MORE_PLACES = PLACES + [
    ("Chicago", "IL", "60601", "606", "US", "", "USD", "en-US"), ("Seattle", "WA", "98101", "981", "US", "", "USD", "en-US"), ("Boston", "MA", "02108", "021", "US", "", "USD", "en-US"),
    ("Atlanta", "GA", "30303", "303", "US", "", "USD", "en-US"), ("Phoenix", "AZ", "85004", "850", "US", "", "USD", "en-US"), ("Manchester", "ENG", "M1 1AE", "M1", "GB", "", "GBP", "en-GB"),
    ("Bristol", "ENG", "BS1 4DJ", "BS1", "GB", "", "GBP", "en-GB"), ("Edinburgh", "SCT", "EH1 1YZ", "EH1", "GB", "", "GBP", "en-GB"), ("Cork", "CO", "T12 W8KC", "T12", "IE", "", "EUR", "en-IE"),
]
# Ofcom numbers for drama: 1000 in each range.
UK_DRAMA = ["+44113496", "+44114496", "+44115496", "+44116496", "+44117496", "+44118496", "+44121496", "+44131496", "+44141496", "+44151496", "+44161496", "+44191498", "+44292018", "+44207946", "+447700900", "+441632960"]
# mcc, names, median amount in cents, spread (sigma), share at a terminal, popularity
TRADES = [
    ("5411", "Grocers Market Pantry Foods", 4200, .6, .9, 9), ("5814", "Coffee Bakery Kitchen Deli", 850, .5, .9, 8), ("5812", "Bistro Tavern Grill Dining", 4800, .6, .9, 5),
    ("5541", "Fuel Petrol Energy", 5200, .4, 1, 5), ("5912", "Pharmacy Chemist Wellness", 2300, .7, .8, 3), ("5651", "Outfitters Clothing Apparel Denim", 6900, .7, .4, 4),
    ("5732", "Electronics Audio Computers", 21000, 1.0, .3, 3), ("5942", "Books Press Stationers", 2600, .6, .4, 2), ("5200", "Hardware Garden Homeware", 7800, .8, .7, 3),
    ("4121", "Cabs Rides Transfers", 1900, .5, 0, 4), ("4899", "Streaming Media Channels", 1299, .3, 0, 4), ("4722", "Travel Holidays Tours", 48000, .8, 0, 1.5), ("7011", "Hotel Lodge Suites", 27000, .7, .5, 1.5),
]
BRANDS = ("Alderbrook Amberfield Ashdown Bluefin Bramble Brightwater Cedarway Clearview Copperleaf Crestline Dovetail Eastgate Evergreen Fairhaven Foxglove Glenmoor Goldcrest Greystone Harborview "
          "Highfield Ivybridge Kestrel Lakeside Larkspur Lighthouse Maplewood Meridian Millstone Moonrise Northgate Oakhurst Orchard Pinecrest Quayside Redwood Riverbend Rosewood Saltmarsh Silverbirch "
          "Skylark Southbank Stonebridge Summit Sunfield Thistle Tidewater Violet Westbrook Whitestone Wildflower Willow Woodland").split()
HOURS = [2, 1, 1, 1, 1, 2, 4, 7, 10, 12, 14, 16, 18, 18, 17, 17, 18, 20, 21, 19, 15, 11, 7, 4]  # activity by hour of day (UTC)
WEEK = [.92, .92, .95, 1, 1.15, 1.25, 1.0]  # Monday first
DEMO_UAS = UAS + [("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15", "desktop", "web"),
                  ("Mozilla/5.0 (iPad; CPU OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1", "tablet", "web"),
                  ("NorthwindApp/8.4.1 (iOS 26.1; iPhone17,3)", "mobile", "mobile_app")]


def make_iban(country, bban):
    n = "".join(str(int(c, 36)) for c in bban + country + "00")
    return "%s%02d%s" % (country, 98 - int(n) % 97, bban)


def make_merchants(count, seed):
    """The five known merchants first, then invented ones."""
    r, out, used = random.Random("merchants-%d" % seed), list(MERCHANTS[:count]), set()
    while len(out) < count:
        trade, p = r.choice(TRADES), r.choice(MORE_PLACES)
        name = r.choice(BRANDS) + " " + r.choice(trade[1].split())
        if name in used:
            name += " " + p[0]
        if name in used:
            name += " %d" % len(out)
        used.add(name)
        out.append(("5290001%08d" % (len(out) * 7 + 11), name, trade[0], p[0], p[4], p[6]))
    return out


class Demo(Gen):
    """Events in time order from a heap. A heap entry makes one record when its time comes."""

    def __init__(self, seed, merchants, days, customers, rows):
        super().__init__(seed, merchants, days)
        self.count, self.rows, self.live = customers, rows, False

    # Faster than the base class: these are most of the work.
    def hexid(self, n):
        return "abcdef"[self.r.randrange(6)] + "%0*x" % (n - 1, self.r.getrandbits(4 * n - 4))

    def digits(self, n):
        return "%0*d" % (n, self.r.randrange(10 ** n))

    def alnum(self, n):
        return "".join(self.r.choices("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", k=n))

    def s(self, cls, v):
        d = self.sens.setdefault(cls, {})
        if not self.live or len(d) < SENSITIVE_CAP:
            d[str(v)] = 1
        return v

    def person(self, *a, **k):
        return self.customer() if self.live else super().person(*a, **k)

    def when(self):
        return self.now if self.live else super().when()

    def emit(self, source, t, line, routed=True):
        if not self.live:
            return super().emit(source, t, line, routed)
        self.tally[source] += 1
        self.unrouted[source] += not routed
        if t <= self.now:
            self.write(source, line)
        else:
            self.push(t, self.write, source, line)

    def write(self, source, line):
        self.files[source].write(line + "\n")
        self.written += 1

    # --- the cast ---
    def cast(self):
        r = self.r
        first, last = FIRST + MORE_FIRST, LAST + MORE_LAST
        us = ["+1%d555" % a for a in range(201, 990) if a % 100 != 11 and a // 10 % 10 != 9]
        pans, n_us, n_uk = set(TEST_PANS), 0, 0
        cum = list(itertools.accumulate((14, 12, 10, 12, 4, 8, 4, 3, 1, 1)))
        self.people = []
        for i in range(self.count):
            f, l, p = r.choice(first), r.choice(last), r.choice(MORE_PLACES)
            c = Gen.person(self, f + " " + l, "%s.%s.%d@example.com" % (ascii_upper(f).lower(), re.sub("[^a-z]", "", ascii_upper(l).lower()), 10001 + i), p)
            if p[4] == "US":  # one number per customer while the fictional ranges last (64,000 US, 16,000 UK)
                c["phone"], n_us = "%s%04d" % (us[n_us // 100 % len(us)], 100 + n_us % 100), n_us + 1
            else:
                c["phone"], n_uk = UK_DRAMA[n_uk // 1000 % 16] + ("%04d" if len(UK_DRAMA[n_uk // 1000 % 16]) == 9 else "%03d") % (n_uk % 1000), n_uk + 1
            c["cards"] = []
            for _ in range(r.choices((1, 2, 3), (55, 32, 13))[0]):
                while True:
                    b = BINS[bisect.bisect(cum, r.random() * cum[-1])]
                    body = b[0] + self.digits(b[1] - 7)
                    pan = body + luhn_digit(body)
                    if pan not in pans:
                        break
                pans.add(pan)
                c["cards"].append(self.card(pan))
            c["home"] = ("2001:db8:%x:%x::%x" % (0x1000 + i // 0xf000, 0x1000 + i % 0xf000, r.randrange(1, 255)) if r.random() < .7
                         else r.choice(("203.0.113.%d", "198.51.100.%d", "192.0.2.%d")) % r.randrange(1, 255))
            c["devices"] = [(self.hexid(32), r.choice(DEMO_UAS)) for _ in range(r.choice((1, 1, 2)))]
            c["payments"] = 0
            self.people.append(c)
        # A few heavy buyers, many occasional ones.
        self.people_cum = list(itertools.accumulate(min(15, r.lognormvariate(0, 1.3)) for _ in self.people))
        trades = {t[0]: t for t in TRADES}
        self.shop, near = {}, {}
        for i, m in enumerate(self.merchants):
            cc = r.choice(("GB", "DE", "IE", "NL"))
            bban = {"GB": "EXMP" + self.digits(14), "IE": "EXMP" + self.digits(14), "NL": "EXMP" + self.digits(10), "DE": "99999999" + self.digits(10)}[cc]
            self.shop[m[0]] = {"trade": trades[m[2]], "owed": 0, "owner": dict(Gen.person(self), email="payouts.%s@example.com" % re.sub("[^a-z0-9]+", "-", m[1].lower())),
                               "bank": (make_iban(cc, bban), {"GB": "EXMPGB2LXXX", "DE": "EXMPDEFFXXX", "IE": "EXMPIE2DXXX", "NL": "EXMPNL2AXXX"}[cc], "Example Bank " + cc, cc)}
            near.setdefault(m[4], []).append((m, trades[m[2]][5] * r.lognormvariate(0, .9)))
        self.near = {cc: ([m for m, _ in ms], list(itertools.accumulate(w for _, w in ms))) for cc, ms in near.items()}
        every = [x for ms in near.values() for x in ms]
        self.near[None] = ([m for m, _ in every], list(itertools.accumulate(w for _, w in every)))

    def customer(self):
        return self.people[bisect.bisect(self.people_cum, self.r.random() * self.people_cum[-1])]

    def a_merchant(self, country):
        ms, cum = self.near.get(country) or self.near[None]
        return ms[bisect.bisect(cum, self.r.random() * cum[-1])]

    # --- the life of a payment ---
    def push(self, t, fn, *args, record=True):
        """Later than the end has not happened yet; and the last hour stops at the requested count."""
        b = min(max(int((t - self.start).total_seconds() // 3600), self.bucket), self.buckets - 1)
        if fn != self.write and (t >= END or record and b == self.buckets - 1 and self.written + self.due[b] >= self.rows):
            return
        self.due[b] += record
        self.seq += 1
        heapq.heappush(self.heap, (t, self.seq, fn, args))

    def buy(self):
        r, c, t = self.r, self.customer(), self.now
        c["payments"] += 1
        if "usual" not in c:
            c["usual"] = [self.a_merchant(c["place"][4]) for _ in range(r.randrange(3, 9))]
        m = r.choice(c["usual"]) if r.random() < .75 else self.a_merchant(None if r.random() < .2 else c["place"][4])
        _, _, median, spread, till, _ = self.shop[m[0]]["trade"]
        card = c["cards"][0] if r.random() < .75 else r.choice(c["cards"])
        p = self.payment(c, card, m, max(100, int(median * r.lognormvariate(0, spread))), t)
        p["how"] = self.legacy if r.random() < till else self.gateway
        self.attempt(p, 0)

    def attempt(self, p, retry):
        r, c = self.r, p["person"]
        p["t"] = self.now
        device, ua = c["devices"][0] if r.random() < .88 else c["devices"][-1]
        c.update(device=device, ua=ua, ip=c["home"] if r.random() < .8 else "2001:db8:51:%x::%x" % (r.randrange(1, 64), r.randrange(1, 0xffff)))
        after = lambda lo, hi: self.now + dt.timedelta(minutes=r.randrange(lo, hi))
        if r.random() < (.35 if retry else .05 if p["cents"] < 30000 else .11):
            d = DECLINES[bisect.bisect((55, 80, 90, 92), r.random() * 100)]
            p["how"](p, "authorization", decline=d)
            if d[3] == "soft" and retry < 2 and r.random() < .5:
                self.push(after(1, 15), self.attempt, p, retry + 1)
            return
        p["how"](p, "authorization")
        x = r.random()
        if x < .03:
            self.push(after(1, 240), self.follow, p, r.choice(("void", "reversal")))
        elif x < .97:
            self.push(after(1, 30) if p["how"] == self.legacy else after(20, 2000), self.follow, p, "capture")

    def follow(self, p, op):
        r, shop = self.r, self.shop[p["m"][0]]
        cents = p["cents"] if op != "refund" or r.random() < .7 else max(50, p["cents"] * r.randrange(1, 10) // 10)
        p["how"](p, op, cents=cents, t=self.now)
        if op == "refund":
            shop["owed"] -= cents
        if op != "capture":
            return
        shop["owed"] += cents
        x, day = r.random(), lambda lo, hi: self.now + dt.timedelta(minutes=r.randrange(lo * 1440, hi * 1440))
        if x < .045:
            self.push(day(1, 12), self.follow, p, "refund")
        elif x < (.056 if p["how"] == self.gateway else .047):
            reason = REASONS.get(p["card"]["meta"][2], REASONS["visa"])[r.random() < .4]
            self.push(day(2, 15), self.contest, p, "opened", {"id": "dp_" + self.alnum(16), "case": "CB" + self.digits(10), "reason": reason, "opened": None, "orig": p["last"], "paid": p["t"],
                                                              "ntypes": r.sample(["receipt", "proof_of_delivery", "customer_communication", "three_ds_log"], 2)})

    def contest(self, p, step, d):
        r = self.r
        d["opened"] = d["opened"] or self.now
        self.dispute(p, step, d, t=self.now)
        after = self.now + dt.timedelta(minutes=r.randrange(600, 6000))
        if step == "opened":
            self.push(after, self.contest, p, r.choices(("evidence_submitted", "accepted"), (75, 25))[0], d)
        elif step == "evidence_submitted":
            self.push(after, self.contest, p, r.choices(("won", "lost", "escalated"), (42, 48, 10))[0], d)
        elif step == "escalated":
            self.push(after, self.contest, p, r.choice(("won", "lost")), d)

    def pay_merchants(self):
        """Every morning each merchant is paid what was captured, less refunds, since the last payout."""
        r = self.r
        for i, m in enumerate(self.merchants):
            shop = self.shop[m[0]]
            if shop["owed"] < 1000:
                continue
            owed, shop["owed"] = shop["owed"], 0
            end = r.choices(("settled", "returned", "rejected"), (985, 9, 6))[0]
            if end != "settled":
                shop["owed"] = owed  # paid again tomorrow
            self.payout(shop["owner"], shop["bank"], ("created", "submitted", end), self.now + dt.timedelta(seconds=1 + i), merchant=m, source_cents=owed)

    def run(self, files):
        """Write everything. Each hour has a share of the rows; new payments fill what is not yet due."""
        r, self.files = self.r, files
        self.cast()
        fixed = [(t, src, line) for src, ls in self.lines.items() for t, _, line in ls]
        self.tally = {src: len(ls) for src, ls in self.lines.items()}
        self.lines = None
        self.buckets = self.days * 24
        self.due, self.heap, self.seq, self.written, self.bucket, self.live = [0] * self.buckets, [], 0, 0, 0, True
        self.now = self.start
        for t, src, line in sorted(fixed):
            self.push(t, self.write, src, line)
        for d in range(self.days):
            self.push(self.start + dt.timedelta(days=d, hours=5), self.pay_merchants, record=False)
        share = list(itertools.accumulate(HOURS[b % 24] * WEEK[(self.start + dt.timedelta(hours=b)).weekday()] for b in range(self.buckets)))
        for b in range(self.buckets):
            self.bucket, self.bucket_start = b, self.start + dt.timedelta(hours=b)
            stop, last = self.bucket_start + dt.timedelta(hours=1), b == self.buckets - 1
            hour = self.rows * (share[b] - (share[b - 1] if b else 0)) / share[-1]
            need = int(self.rows * share[b] / share[-1]) - self.written - self.due[b]
            # Captures of the evening must not leave the night without new payments.
            for _ in range(need if last else max(need, int(hour * .35))):
                self.push(self.bucket_start + dt.timedelta(milliseconds=r.randrange(3600000)), self.noise if r.random() < .01 else self.buy)
            fixed_left = sum(e[2] == self.write for e in self.heap) if last else 0
            while self.heap and (last or self.heap[0][0] < stop):
                t, _, fn, args = heapq.heappop(self.heap)
                self.now = max(t, self.now)
                self.due[b] -= fn != self.pay_merchants
                if last:
                    fixed_left -= fn == self.write
                    if fn != self.write and self.written + fixed_left >= self.rows:
                        continue  # not yet happened when the log ends
                fn(*args)
        top = sorted(self.people, key=lambda c: (-c["payments"], c["id"]))[:5]
        return self.tally, {"customers": self.count, "merchants": len(self.merchants), "days": self.days, "from": iso(self.start), "to": iso(END),
                            "sensitive_values_listed": "the first %d of each class" % SENSITIVE_CAP,
                            "customers_with_payments": sum(c["payments"] > 0 for c in self.people),
                            "top_customers": [{"name": c["name"], "email": c["email"], "customer_id": c["id"], "phone": c["phone"], "cards": [x["pan"] for x in c["cards"]], "payments": c["payments"]} for c in top]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rows", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--customers", type=int, default=0, help="returning customers (demo: 20000); 0: a new customer for every payment")
    ap.add_argument("--merchants", type=int, default=len(MERCHANTS), help="demo: 300; at least the default %(default)s")
    ap.add_argument("--days", type=int, default=DAYS, help="time span, ending %s; default %%(default)s" % END.date())
    a = ap.parse_args()
    if a.merchants < len(MERCHANTS) or a.days < 1 or a.customers < 0:
        ap.error("--merchants must be at least %d, --days at least 1, --customers not negative" % len(MERCHANTS))
    merchants = make_merchants(a.merchants, a.seed)
    g = Demo(a.seed, merchants, a.days, a.customers, a.rows) if a.customers else Gen(a.seed, merchants, a.days)
    personas = g.fixed()
    personas["demo_fraud"] = g.fraud()
    os.makedirs(a.out, exist_ok=True)
    names = {"payment_gateway": "payment_gateway.jsonl", "legacy_processor": "legacy_processor.log", "dispute_service": "dispute_service.jsonl", "payout_service": "payout_service.psv"}
    files = {src: open(os.path.join(a.out, name), "w", encoding="utf-8", newline="\n") for src, name in names.items()}
    if a.customers:
        n, personas["demo"] = g.run(files)
    else:
        g.fill(a.rows)
        for src, f in files.items():
            f.writelines(line + "\n" for _, _, line in sorted(g.lines[src]))
        n = {s: len(v) for s, v in g.lines.items()}
    for f in files.values():
        f.close()
    routed = {s: n[s] - g.unrouted[s] for s in n}
    personas["totals"] = {"source_records": n, "unmapped_events": g.unrouted,
                          "table_rows": {"payment_events": routed["payment_gateway"] + routed["legacy_processor"], "chargebacks": routed["dispute_service"], "payouts": routed["payout_service"]}}
    personas["sensitive_paths"] = SENSITIVE_PATHS
    personas["masked_paths"] = MASKED_PATHS
    personas["partial_class"] = PARTIAL_CLASS
    personas["short_value_columns"] = SHORT_COLUMNS
    planted = {"sensitive": {c: list(v) for c, v in sorted(g.sens.items())}, "never_revealable": list(g.never), "personas": personas}
    with open(os.path.join(a.out, "planted.json"), "w", encoding="utf-8") as f:
        json.dump(planted, f, ensure_ascii=False, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
