#!/usr/bin/env python3
"""Generate synthetic payment logs and planted.json (../../CONTRACTS.md section 4).

    generate.py --out DIR --rows N --seed S

N is the number of source records across the four files (at least the fixed persona and edge-case
records, about 50). Same arguments, same bytes. Standard library only. Everything is synthetic:
published test PANs or Luhn-valid numbers in their BIN ranges, published example IBANs,
example.com, fictional 555-01xx and 020 7946 0xxx phones, documentation IP ranges.
"""
import argparse
import datetime as dt
import json
import os
import random
import re
import unicodedata

BASE = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
SPAN_S = 20 * 86400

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
    def __init__(self, seed):
        self.r = random.Random(seed)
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
        return BASE + dt.timedelta(milliseconds=self.r.randrange(SPAN_S * 1000))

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
        m = merchant or r.choice(MERCHANTS)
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
        ua = r.choice(UAS)
        eid = "evt_" + self.alnum(18)
        ip = self.s("ip", r.choice(("203.0.113.%d", "198.51.100.%d", "192.0.2.%d", "2001:db8:51::%x")) % r.randrange(1, 255))
        dev, sess = self.s("device_id", self.hexid(32)), self.s("device_id", "sess_" + self.alnum(20))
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
    def payout(self, person=None, bank=None, steps=("created",), t=None, spaced=False):
        r = self.r
        per, bank, m = person or self.person(), bank or r.choice(IBANS), r.choice(MERCHANTS)
        t = t or self.when()
        ccy = "GBP" if bank[3] == "GB" else "EUR"
        scheme = "faster_payments" if ccy == "GBP" else "swift" if m[5] == "USD" else r.choice(("SEPA_CT", "SEPA_INSTANT"))
        cents, pid, batch = r.randrange(5000, 900000), "po_" + self.alnum(16), "BATCH-%s-%02d" % (t.strftime("%Y%m%d"), r.randrange(1, 9))
        rate = fx(m[5], ccy)
        iban, name = self.s("iban_part" if "*" in bank[0] else "iban", bank[0]), self.s("person_name", per["name"])
        self.s("iban", DEBTOR_IBAN)
        text_iban = self.s("iban", " ".join(re.findall(".{1,4}", iban))) if spaced else iban
        uetr, instr, e2e = self.uuid(), "INS" + self.digits(12), "E2E-" + self.alnum(12)
        for i, step in enumerate(steps):
            st = t + dt.timedelta(hours=5 * i)
            bad = {"returned": ("AC04", "Closed account number"), "rejected": ("AC01", "Incorrect account number")}.get(step, ("", ""))
            done = step in ("settled", "returned", "rejected")
            pl = per["place"]
            row = ["PO", iso(st), "ERROR" if bad[0] else "INFO", self.s("hostname", "payout-1.pay.example.com"), "4.1.0", "sandbox", "eu-west-1", self.hexid(32), self.hexid(16), "pev_" + self.alnum(16), "payout." + step,
                   pid, batch, instr, e2e, uetr, m[0], m[1], money(cents), ccy, "0.35", money(cents - 35), money(int(cents / rate)), m[5], "%.8f" % rate, scheme, "SUPP",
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


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rows", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    g = Gen(a.seed)
    personas = g.fixed()
    g.fill(a.rows)
    os.makedirs(a.out, exist_ok=True)
    files = {"payment_gateway": "payment_gateway.jsonl", "legacy_processor": "legacy_processor.log", "dispute_service": "dispute_service.jsonl", "payout_service": "payout_service.psv"}
    for src, name in files.items():
        with open(os.path.join(a.out, name), "w", encoding="utf-8", newline="\n") as f:
            f.writelines(line + "\n" for _, _, line in sorted(g.lines[src]))
    n = {s: len(v) for s, v in g.lines.items()}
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
