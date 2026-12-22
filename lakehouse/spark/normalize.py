"""Dataset YAML -> tables, and OTLP JSON log records -> typed rows (CONTRACTS.md section 3).

Pure Python: no Spark import, so it can be tested and reused without a cluster. Two rules hold
throughout: a wrong dataset file fails when it is loaded, and a wrong record becomes a row in
unmapped_events with a reason. Neither fails the job later or drops data.
"""
import base64
import datetime as dt
import decimal
import hashlib
import json
import math
import re
import zlib

import yaml

UTC = dt.timezone.utc
EPOCH = dt.datetime(1970, 1, 1, tzinfo=UTC)
# Same shape as tokencrypto.TokenRegexp. Groups: class, index, rest (data key id + ciphertext).
TOKEN = re.compile(
    r"tok:([a-z0-9_-]{1,32}):v[0-9]{1,6}:([A-Za-z0-9_-]*)\.([A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{38,})~")

UNMAPPED_TABLE = "unmapped_events"
ENGINE_HEAD = [("event_uid", "string", "sha256 of the source record (token ciphertext excluded); merge key")]
ENGINE_TAIL = [
    ("source", "string", "Collector source that read the record, a key of `sources` in the dataset file"),
    ("ingest_time", "timestamp", "When this row was written to the table"),
    ("unmapped", "map<string,string>", "Fields of the record that no column took, by path"),
]
UNMAPPED_COLUMNS = [
    ("event_uid", "string", "sha256 of the source record or, for an unreadable object, of its path and content"),
    ("event_time", "timestamp", "Record time from the collector, else the time the collector read it"),
    ("ingest_time", "timestamp", "When this row was written to the table"),
    ("source", "string", "Collector source that read the record, if known"),
    ("reason", "string", "Why the record is not in a table (never contains field values)"),
    ("record", "string", "The record as JSON, tokenized as it was in the landing bucket"),
]
RESERVED = {"event_uid", "source", "ingest_time", "unmapped"}

MAX_OBJECT_BYTES = 512 * 1024 * 1024  # decompressed; stops a gzip bomb from killing the executor


class DatasetError(ValueError):
    """The dataset file is wrong. Raised at load, before any data is read."""


class BadValue(ValueError):
    """A record does not fit its route. The message must not contain the value."""


# ---------------------------------------------------------------- types

_SIMPLE = {"string", "int", "bigint", "double", "boolean", "timestamp", "date",
           "array<string>", "map<string,string>"}
_DECIMAL = re.compile(r"^decimal\((\d{1,2}),(\d{1,2})\)$")
_TS = re.compile(r"^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?\s*(Z|z|UTC|[+-]\d\d:?\d\d)?)?$")


def norm_type(t):
    s = re.sub(r"\s+", "", str(t)).lower()
    m = _DECIMAL.match(s)
    if s in _SIMPLE or (m and 1 <= int(m[1]) <= 38 and int(m[2]) <= int(m[1])):
        return s
    raise DatasetError(f"unknown type {t!r}")


def parse_timestamp(v):
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    if isinstance(v, dt.date):
        return dt.datetime(v.year, v.month, v.day, tzinfo=UTC)
    m = _TS.match(v.strip()) if isinstance(v, str) else None
    if not m:
        raise BadValue("not an ISO 8601 timestamp")
    y, mo, d, h, mi, s, frac, zone = m.groups()
    tz = UTC
    if zone and zone[0] in "+-":
        off = dt.timedelta(hours=int(zone[1:3]), minutes=int(zone[-2:]))
        tz = dt.timezone(-off if zone[0] == "-" else off)
    try:
        # A leap second (:60) becomes the next second; fractions beyond microseconds are cut.
        sec = int(s or 0)
        out = dt.datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), min(sec, 59),
                          int((frac or "0")[:6].ljust(6, "0")), tzinfo=tz)
        return (out + dt.timedelta(seconds=1 if sec == 60 else 0)).astimezone(UTC)
    except (ValueError, OverflowError):
        raise BadValue("not a valid timestamp") from None


def _number(v):
    """Decimal from any JSON number or numeric string."""
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise BadValue("not a number")
    try:
        n = decimal.Decimal(repr(v) if isinstance(v, float) else str(v).strip())
    except decimal.InvalidOperation:
        raise BadValue("not a number") from None
    if not n.is_finite():
        raise BadValue("not a finite number")
    return n


def to_text(v):
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer() and abs(v) < 2**63:
        return str(int(v))  # json_parser makes every number a double: 4624.0 is event 4624
    if isinstance(v, dt.datetime):
        return v.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return str(v)


def coerce(v, typ):
    if v is None:
        return None
    if typ == "string":
        return to_text(v)
    if typ in ("int", "bigint"):
        n = _number(v)
        if n != n.to_integral_value():
            raise BadValue("not a whole number")
        n, limit = int(n), 2**31 if typ == "int" else 2**63
        if not -limit <= n < limit:
            raise BadValue(f"out of range for {typ}")
        return n
    if typ == "double":
        f = float(_number(v))
        if math.isinf(f):
            raise BadValue("out of range for double")
        return f
    if typ == "boolean":
        if isinstance(v, bool):
            return v
        s = to_text(v).strip().lower()
        if s in ("true", "1"):
            return True
        if s in ("false", "0"):
            return False
        raise BadValue("not a boolean")
    if typ == "timestamp":
        return parse_timestamp(v)
    if typ == "date":
        return parse_timestamp(v).date()
    if typ == "array<string>":
        items = v if isinstance(v, list) else [v]
        return [None if x is None else to_text(x) for x in items]
    if typ == "map<string,string>":
        if not isinstance(v, dict):
            raise BadValue("not a map")
        return {k: None if x is None else to_text(x) for k, x in v.items()}
    p, s = map(int, _DECIMAL.match(typ).groups())
    n = _number(v)
    try:
        with decimal.localcontext() as c:
            c.prec = 60
            q = n.quantize(decimal.Decimal(1).scaleb(-s))
    except decimal.InvalidOperation:
        raise BadValue(f"out of range for {typ}") from None
    if q != n:
        raise BadValue(f"more decimal places than {typ} holds")  # never round money silently
    if q.adjusted() >= p - s and q != 0:
        raise BadValue(f"out of range for {typ}")
    return q


# ---------------------------------------------------------------- fn

def _text(v):
    if isinstance(v, (dict, list)):
        raise BadValue("not a scalar")
    return to_text(v)


def _hex_int(v):
    """0x1f4 -> 500. Plain decimal digits are taken as decimal: Windows mixes both forms."""
    if isinstance(v, (int, float)):
        return coerce(v, "bigint")
    s = _text(v).strip().lower()
    if re.fullmatch(r"0x[0-9a-f]+", s):
        return int(s, 16)
    if re.fullmatch(r"\d+", s):
        return int(s)
    raise BadValue("not a hexadecimal number")


def _epoch(per_second):
    def f(v):
        if isinstance(v, dt.datetime):
            return v
        n = _number(v)
        try:
            return EPOCH + dt.timedelta(microseconds=int(n * 1_000_000 / per_second))
        except OverflowError:
            raise BadValue("epoch out of range") from None
    return f


def _hash(name, length):
    pat = re.compile(rf"(?:^|[,;\s]){name}=([0-9A-Fa-f]{{{length}}})(?![0-9A-Fa-f])", re.I)

    def f(v):
        m = pat.search(_text(v))
        return m[1].lower() if m else None
    return f


def _bool_yes(v):
    if isinstance(v, bool):
        return v
    s = _text(v).strip().lower()
    if s in ("%%1842", "yes", "true", "1"):
        return True
    if s in ("%%1843", "no", "false", "0"):
        return False
    raise BadValue("not a yes/no value")


def _windows_msg(v):
    return next((ln.strip() for ln in _text(v).splitlines() if ln.strip()), None)


def _split_lines(v):
    items = v if isinstance(v, list) else _text(v).splitlines()
    return [x for x in (to_text(i).strip() for i in items if i is not None) if x and x != "-"] or None


FUNCTIONS = {
    "hex_int": _hex_int,
    "lower": lambda v: _text(v).lower(),
    "upper": lambda v: _text(v).upper(),
    "basename": lambda v: re.split(r"[\\/]", _text(v).rstrip("\\/"))[-1] or None,
    "epoch_s": _epoch(1), "epoch_ms": _epoch(10**3), "epoch_ns": _epoch(10**9),
    "hash_md5": _hash("MD5", 32), "hash_sha1": _hash("SHA1", 40), "hash_sha256": _hash("SHA256", 64),
    "bool_yes": _bool_yes,
    "json": to_text,
    "windows_msg": _windows_msg,
    "split_lines": _split_lines,
}


def _case_safe(fn):
    """lower/upper must not touch tokens: they are case-sensitive base64url."""
    def f(v):
        s, out, at = _text(v), [], 0
        for m in TOKEN.finditer(s):
            out += [fn(s[at:m.start()]), m[0]]
            at = m.end()
        return "".join(out + [fn(s[at:])])
    return f


FUNCTIONS["lower"], FUNCTIONS["upper"] = _case_safe(str.lower), _case_safe(str.upper)


# ---------------------------------------------------------------- dataset file

class _Loader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys: YAML would keep the last one silently."""


def _mapping(loader, node, deep=False):
    seen = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=True)
        if key in seen:
            raise DatasetError(f"duplicate key {key!r} at line {k.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_Loader.add_constructor("tag:yaml.org,2002:map",
                        lambda ld, node: _mapping(ld, node, deep=True))

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_TRANSFORM = re.compile(r"^(?:(years|months|days|hours)\((\w+)\)|(bucket|truncate)\((\d+),\s*(\w+)\)|(\w+))$")
_SORT = re.compile(r"^(\w+)(?:\s+(asc|desc))?$", re.I)


def _need(cond, where, msg):
    if not cond:
        raise DatasetError(f"{where}: {msg}")


def _keys(d, where, required, optional=()):
    _need(isinstance(d, dict), where, "must be a mapping")
    missing, extra = set(required) - set(d), set(d) - set(required) - set(optional)
    _need(not missing, where, f"missing {sorted(missing)}")
    _need(not extra, where, f"unknown keys {sorted(map(str, extra))}")


class Path:
    """`body.a.b`: at each level the longest key made of the remaining parts is tried first."""
    __slots__ = ("text", "root", "parts")

    def __init__(self, text, where):
        _need(isinstance(text, str) and text, where, f"path {text!r} must be a string")
        self.text = text
        self.root, *self.parts = text.split(".")
        _need(self.root in ("body", "attributes", "resource", "time", "observed_time"), where,
              f"path {text!r} must start with body, attributes, resource, time or observed_time")
        _need(all(self.parts) and not (self.parts and self.root.endswith("time")), where, f"malformed path {text!r}")

    def find(self, rec):
        """(value, where) with where = tuple of real keys, or (None, None). "" and "-" are null."""
        v, at = _descend(rec.get(self.root), self.parts, (self.root,))
        return (None, None) if _is_null(v) else (v, at)


def _is_null(v):
    return v is None or (isinstance(v, str) and v.strip() in ("", "-"))


def _descend(node, parts, at):
    if not parts:
        return node, at
    if isinstance(node, dict):
        for n in range(len(parts), 0, -1):
            key = ".".join(parts[:n])
            if key in node:
                v, where = _descend(node[key], parts[n:], at + (key,))
                if where is not None:
                    return v, where
    return None, None


def match_text(v):
    """Form in which `when` and `lookup` compare: 4624, 4624.0 and "4624" are the same."""
    return to_text(v)


class Column:
    def __init__(self, spec, where, classes, no_index=()):
        _keys(spec, where, ["name", "type"], ["doc", "class"])
        self.name, self.type = spec["name"], norm_type(spec["type"])
        self.doc, self.cls = str(spec.get("doc") or ""), spec.get("class")
        _need(isinstance(self.name, str) and _NAME.match(self.name), where, f"bad column name {self.name!r}")
        if self.cls is not None:
            _need(self.cls in classes, where, f"class {self.cls!r} is not in `classes`")
            _need(self.type == "string", where, "a column with a class must be a string")
        self.indexed = self.cls is not None and self.cls not in no_index

    def physical(self):
        if self.cls is None:
            return [(self.name, self.type, self.doc)]
        doc = self.doc.rstrip(". ")
        tok = (self.name + "_tok", "string", f"{doc}. Token of class {self.cls} (reveal with detok); clear if the value was exempt".lstrip(". "))
        if not self.indexed:
            return [tok]
        return [
            tok,
            (self.name + "_idx", "string", f"{doc}. Index of the token: equal values have equal indexes, for joins and filters".lstrip(". ")),
        ]


class Route:
    def __init__(self, spec, where, sources, columns):
        _keys(spec, where, ["source", "map"], ["when", "const", "lookup"])
        self.source = spec["source"]
        _need(self.source in sources, where, f"source {self.source!r} is not in `sources`")
        self.when, self.steps, self.const, self.filled = [], [], {}, set()
        for path, want in self._section(spec, "when", where).items():
            wants = want if isinstance(want, list) else [want]
            _need(wants and not any(isinstance(w, (dict, list)) for w in wants), where, f"when {path}: need a value or a list of values")
            self.when.append((Path(path, where), {None if w is None else match_text(w) for w in wants}))
        for col, src in self._section(spec, "map", where).items():
            c, w = self._column(col, columns, where), f"{where}.map.{col}"
            fn = None
            if isinstance(src, dict):
                _keys(src, w, ["path"], ["fn"])
                fn, src = src.get("fn"), src["path"]
                _need(fn is None or fn in FUNCTIONS, w, f"unknown fn {fn!r}")
            self.steps.append((c, self._paths(src, w), FUNCTIONS.get(fn), None, None))
        for col, src in self._section(spec, "lookup", where).items():
            c, w = self._column(col, columns, where), f"{where}.lookup.{col}"
            _keys(src, w, ["path", "values"], ["default"])
            _need(isinstance(src["values"], dict) and src["values"], w, "values must be a mapping")
            values = {match_text(k): self._literal(v, c, w) for k, v in src["values"].items()}
            self.steps.append((c, self._paths(src["path"], w), None, values, self._literal(src.get("default"), c, w)))
        for col, v in self._section(spec, "const", where).items():
            self.const[self._column(col, columns, where)] = self._literal(v, columns[col], f"{where}.const.{col}")

    @staticmethod
    def _section(spec, key, where):
        v = spec.get(key)
        _need(v is None or isinstance(v, dict), where, f"{key} must be a mapping")
        return v or {}

    def _column(self, name, columns, where):
        _need(name in columns, where, f"unknown column {name!r}")
        _need(name not in self.filled, where, f"column {name!r} is set twice")
        self.filled.add(name)
        return columns[name]

    @staticmethod
    def _paths(src, where):
        srcs = src if isinstance(src, list) else [src]
        _need(srcs, where, "empty path list")
        return [Path(p, where) for p in srcs]

    @staticmethod
    def _literal(v, col, where):
        try:
            return coerce(v, col.type)
        except BadValue as e:
            raise DatasetError(f"{where}: {v!r} is {e}") from None

    def accepts(self, rec):
        for path, wants in self.when:
            v, _ = path.find(rec)
            if (None if v is None else match_text(v)) not in wants:
                return False
        return True

    def apply(self, rec):
        """-> {column: value}, set of used locations. Raises BadValue."""
        row, used = dict(self.const), set()
        for col, paths, fn, values, default in self.steps:
            result = default
            for p in paths:
                v, at = p.find(rec)
                if v is None:
                    continue
                try:
                    if values is not None:
                        key = match_text(v)
                        got = values.get(key)
                        hit = key in values
                    else:
                        got = coerce(fn(v) if fn else v, col.type)
                        hit = got is not None
                except BadValue as e:
                    raise BadValue(f"{col.name} from {p.text}: {e}") from None
                if hit:
                    # Only a value that reached a column counts as used; a lookup miss or a hash
                    # that is not there leaves the raw field in `unmapped`.
                    result = got
                    used.add(at)
                    break
            row[col] = result
        return row, used


class Table:
    def __init__(self, name, spec, where, sources, classes, no_index=()):
        _need(isinstance(name, str) and _NAME.match(name) and name != UNMAPPED_TABLE, where, "bad table name")
        _keys(spec, where, ["columns", "routes"], ["doc", "partition", "sort"])
        self.name, self.doc = name, str(spec.get("doc") or "")
        _need(isinstance(spec["columns"], list) and spec["columns"], where, "columns must be a list")
        cols = [Column(c, f"{where}.columns[{i}]", classes, no_index) for i, c in enumerate(spec["columns"])]
        self.columns = {c.name: c for c in cols}
        self.schema = ENGINE_HEAD + [p for c in cols for p in c.physical()] + ENGINE_TAIL
        names = [n for n, _, _ in self.schema]
        dup = {n for n in names if names.count(n) > 1}
        _need(not dup, where, f"duplicate or reserved columns {sorted(dup)}")
        self.index_columns = [c.name + "_idx" for c in cols if c.indexed]
        self.partition = [self._transform(p, where) for p in self._list(spec, "partition", where)]
        self.sort = [self._sort(s, where) for s in self._list(spec, "sort", where)]
        _need(isinstance(spec["routes"], list) and spec["routes"], where, "routes must be a list")
        self.routes = [Route(r, f"{where}.routes[{i}]", sources, self.columns) for i, r in enumerate(spec["routes"])]

    @staticmethod
    def _list(spec, key, where):
        v = spec.get(key) or []
        _need(isinstance(v, list) and all(isinstance(x, str) for x in v), where, f"{key} must be a list of strings")
        return v

    def _physical(self, name, where):
        """A classed column is partitioned and sorted by its index: tokens are random."""
        c = self.columns.get(name)
        if c is not None and c.cls:
            _need(c.indexed, where, f"column {name!r} cannot be a partition or sort column: class {c.cls!r} has no index")
            return name + "_idx"
        _need(name in {n for n, _, _ in self.schema}, where, f"unknown column {name!r}")
        return name

    def _transform(self, text, where):
        m = _TRANSFORM.match(text.strip())
        _need(m, where, f"bad partition {text!r}")
        if m[1]:
            col = self._physical(m[2], where)
            _need(dict((n, t) for n, t, _ in self.schema)[col] in ("timestamp", "date"), where, f"{text}: not a time column")
            return f"{m[1]}({col})"
        if m[3]:
            return f"{m[3]}({int(m[4])}, {self._physical(m[5], where)})"
        return self._physical(m[6], where)

    def _sort(self, text, where):
        m = _SORT.match(text.strip())
        _need(m, where, f"bad sort {text!r}")
        return f"{self._physical(m[1], where)} {(m[2] or 'asc').upper()}"


class Dataset:
    def __init__(self, spec, name="dataset"):
        _keys(spec, name, ["dataset", "tenant", "namespace", "bucket", "classes", "sources", "tables"], ["field_rules", "no_index_classes", "doc"])
        for k in ("dataset", "tenant", "namespace"):
            _need(isinstance(spec[k], str) and _NAME.match(spec[k]), name, f"bad {k} {spec[k]!r}")
        _need(isinstance(spec["bucket"], str) and _BUCKET.match(spec["bucket"]), name, "bad bucket name")
        _need(isinstance(spec["classes"], list), name, "classes must be a list")
        self.name, self.tenant, self.namespace, self.bucket = (spec[k] for k in ("dataset", "tenant", "namespace", "bucket"))
        self.classes, self.field_rules = spec["classes"], spec.get("field_rules") or []
        self.no_index_classes = spec.get("no_index_classes") or []
        _need(isinstance(self.no_index_classes, list), name, "no_index_classes must be a list")
        unknown = [c for c in self.no_index_classes if c not in self.classes]
        _need(not unknown, name, f"no_index_classes: {unknown} not in `classes`")
        self.sources = spec["sources"]
        _need(isinstance(self.sources, dict) and self.sources, name, "sources must be a mapping")
        for s, v in self.sources.items():
            _need(isinstance(s, str) and _NAME.match(s), name, f"bad source name {s!r}")
            _keys(v, f"{name}.sources.{s}", ["file"], ["operators", "doc"])
        _need(isinstance(self.field_rules, list), name, "field_rules must be a list")
        _need(isinstance(spec["tables"], dict) and spec["tables"], name, "tables must be a mapping")
        self.tables = {t: Table(t, v, f"{name}.tables.{t}", self.sources, self.classes, self.no_index_classes) for t, v in spec["tables"].items()}

    @property
    def landing_prefix(self):
        return f"landing/{self.name}"


def load_dataset(path):
    with open(path, encoding="utf-8") as f:
        try:
            spec = yaml.load(f, Loader=_Loader)
        except yaml.YAMLError as e:
            raise DatasetError(f"{path}: {e}") from None
    return Dataset(spec, str(path).rsplit("/", 1)[-1])


# ---------------------------------------------------------------- OTLP JSON

def any_value(v):
    """OTLP AnyValue in proto3 JSON -> Python. int64 arrives as a string, bytes as base64."""
    if v is None or v == {}:
        return None
    if not isinstance(v, dict) or len(v) != 1:
        raise BadValue("malformed OTLP value")
    (kind, x), = v.items()
    try:
        if kind == "stringValue" and isinstance(x, str):
            return x
        if kind == "boolValue" and isinstance(x, bool):
            return x
        if kind == "intValue" and isinstance(x, (str, int)) and not isinstance(x, bool):
            return int(x)
        if kind == "doubleValue" and not isinstance(x, bool):
            return float(x)  # also "NaN", "Infinity", "-Infinity"
        if kind == "bytesValue":
            base64.b64decode(x, validate=True)
            return x
        if kind == "arrayValue":
            return [any_value(i) for i in x.get("values") or []]
        if kind == "kvlistValue":
            return key_values(x.get("values"))
    except (ValueError, TypeError, AttributeError) as e:
        if isinstance(e, BadValue):
            raise
    raise BadValue(f"malformed OTLP {kind if kind.isidentifier() else 'value'}")


def key_values(kvs):
    out = {}
    for kv in kvs or []:
        if not isinstance(kv, dict) or not isinstance(kv.get("key"), str):
            raise BadValue("malformed OTLP attribute")
        out[kv["key"]] = any_value(kv.get("value"))
    return out


def _nanos(v):
    if v in (None, "", 0, "0"):
        return None
    try:
        return EPOCH + dt.timedelta(microseconds=int(v) // 1000)
    except (ValueError, TypeError, OverflowError):
        raise BadValue("malformed OTLP time") from None


def decode_record(lr, resource):
    if not isinstance(lr, dict):
        raise BadValue("log record is not an object")
    rec = {"resource": resource, "attributes": key_values(lr.get("attributes")), "body": any_value(lr.get("body")),
           "time": _nanos(lr.get("timeUnixNano")), "observed_time": _nanos(lr.get("observedTimeUnixNano"))}
    extra = {k: lr[j] for k, j in (("severity_text", "severityText"), ("severity_number", "severityNumber"),
                                   ("trace_id", "traceId"), ("span_id", "spanId"), ("event_name", "eventName")) if lr.get(j)}
    rec["extra"] = extra
    return rec


def _leaves(node, at):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _leaves(v, at + (k,))
    elif not _is_null(node):
        yield at, node  # a list is one leaf, kept as JSON


def unmapped(rec, used):
    out = {}
    for root in ("body", "attributes", "resource"):
        for at, v in _leaves(rec[root], (root,)):
            if at in (("attributes", "source"), ("resource", "source")) or any(at[:n] in used for n in range(1, len(at) + 1)):
                continue
            out[".".join(at)] = to_text(v)
    out.update({k: to_text(v) for k, v in rec["extra"].items()})
    return out


def _sha(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def record_json(rec):
    d = {k: rec[k] for k in ("resource", "attributes", "body")}
    d.update({k: to_text(rec[k]) for k in ("time", "observed_time") if rec[k]})
    d.update(rec["extra"])
    return json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def event_uid(source, rec):
    """Identity of the source record. Encryption is randomized, so the same line collected twice
    (collector restart, retry) has different ciphertext; only class and index take part. A token
    without an index says nothing about its value: the line's position in its file then tells
    records apart, and only a record without a position keeps the ciphertext. The time the
    collector read the line is left out for the same reason as the ciphertext."""
    d = json.loads(record_json(rec))
    d.pop("observed_time", None)
    placed = rec["attributes"].get("log.file.record_offset") is not None
    text = json.dumps([source, d], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return _sha(TOKEN.sub(lambda m: f"tok:{m[1]}:{m[2] or ''}" if m[2] or placed else m[0], text))


def split_token(v):
    """-> (_tok, _idx). A value that is not exactly one token is stored as it is, without index."""
    m = TOKEN.fullmatch(v) if isinstance(v, str) else None
    return v, (m[2] or None) if m else None


class Normalizer:
    def __init__(self, dataset):
        self.ds = dataset
        self.by_source = {s: [(t, [r for r in t.routes if r.source == s]) for t in dataset.tables.values()]
                          for s in dataset.sources}

    def record(self, rec):
        """Yields (table, row). A record goes to every table with a route that accepts it (the
        first such route of the table), or to unmapped_events."""
        source = rec["resource"].get("source") or rec["attributes"].get("source")
        uid = event_uid(source, rec)
        reasons, placed = [], False
        for table, routes in self.by_source.get(source, []) if isinstance(source, str) else []:
            route = next((r for r in routes if r.accepts(rec)), None)
            if route is None:
                continue
            try:
                values, used = route.apply(rec)
            except BadValue as e:
                reasons.append(f"bad_value: {table.name}.{e}")
                continue
            if not any(at[0] in ("body", "attributes") for at in used):
                # A line that did not parse meets a route without `when`: every column would be null.
                reasons.append(f"no_fields: {table.name}")
                continue
            row = {"event_uid": uid, "source": source, "unmapped": unmapped(rec, used)}
            for col in table.columns.values():
                v = values.get(col)
                if col.cls:
                    row[col.name + "_tok"], idx = split_token(v)
                    if col.indexed:
                        row[col.name + "_idx"] = idx
                else:
                    row[col.name] = v
            placed = True
            yield table.name, row
        if not reasons and not placed:
            known = isinstance(source, str) and source in self.by_source
            reasons = ["no_route" if known else "unknown_source"]
        if reasons:
            yield UNMAPPED_TABLE, {
                "event_uid": uid, "event_time": rec["time"] or rec["observed_time"],
                "source": to_text(source) if source is not None else None,
                "reason": "; ".join(reasons), "record": record_json(rec)}

    @staticmethod
    def _raw(reason, raw, source=None):
        text = json.dumps(raw, sort_keys=True, separators=(",", ":"))
        return UNMAPPED_TABLE, {"event_uid": _sha(text), "event_time": None, "source": source,
                                "reason": reason, "record": text}

    def payload(self, doc):
        """Rows of one decoded ExportLogsServiceRequest."""
        if not isinstance(doc, dict) or not isinstance(doc.get("resourceLogs"), list):
            raise BadValue("not an OTLP logs payload")
        for rl in doc["resourceLogs"]:
            try:
                resource = key_values((rl.get("resource") or {}).get("attributes"))
                records = [lr for sl in rl.get("scopeLogs") or [] for lr in sl.get("logRecords") or []]
            except (BadValue, AttributeError, TypeError):
                yield self._raw("decode_error: malformed resource or scope", rl)
                continue
            for lr in records:
                try:
                    rows = list(self.record(decode_record(lr, resource)))
                except BadValue as e:
                    rows = [self._raw(f"decode_error: {e}", {"resource": resource, "logRecord": lr})]
                except Exception as e:  # noqa: BLE001 - a bug or a hostile record must not stop the job
                    rows = [self._raw(f"internal_error: {type(e).__name__}", {"resource": resource, "logRecord": lr})]
                yield from rows

    def object(self, name, data):
        """Rows of one landing object. One that cannot be read becomes one row that points at it."""
        try:
            text = _gunzip(data) if data[:2] == b"\x1f\x8b" else data
            # The exporter writes one JSON document; accept one per line too.
            try:
                docs = [json.loads(text)]
            except ValueError:
                docs = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
            if not docs:
                raise BadValue("empty object")
            rows = [r for d in docs for r in self.payload(d)]
        except Exception as e:  # noqa: BLE001
            why = str(e) if isinstance(e, BadValue) else type(e).__name__
            ref = {"object": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            rows = [self._raw(f"bad_object: {why}", ref)]
        yield from rows


def _gunzip(data):
    out = b""
    while data:
        d = zlib.decompressobj(31)
        out += d.decompress(data, MAX_OBJECT_BYTES - len(out) + 1)
        if len(out) > MAX_OBJECT_BYTES:
            raise BadValue("object is larger than the limit when decompressed")
        if not d.eof:
            raise BadValue("truncated gzip")
        data = d.unused_data
    return out


def row_json(row):
    """Row as JSON text for Spark's from_json: timestamps in UTC with microseconds, decimals as text."""
    def default(v):
        if isinstance(v, dt.datetime):
            return to_text(v)
        if isinstance(v, (dt.date, decimal.Decimal)):
            return str(v) if isinstance(v, dt.date) else format(v, "f")
        raise TypeError(type(v).__name__)
    return json.dumps(row, default=default, separators=(",", ":"))
