"""Business-logic engine (CG-BL-*): code shapes that commonly carry business-logic flaws.

The analysis is lexical and runs one function at a time, for every language the call graph supports:

* request values are tracked inside the function (sources, handler parameters of inventoried routes, assignments,
  loops over request collections) together with the request *field* they came from (``price``, ``quantity``,
  ``status``);
* a value passed as an argument to any call other than a conversion (``int()``, ``Decimal()``, ``parseFloat()``,
  an input-model constructor) is treated as server data from then on, so ``Product.get(data["id"]).price`` is a
  server-side price, not a client one;
* each rule looks for one use (a price written into an order, a balance checked and then updated) and for the
  control that would make it safe (a server-side price lookup, a row lock, a minimum check, a provider
  verification). Only when the use is present and the control is absent from the function is a lead raised.

Nothing is executed. The intended business rules are unknown to the scanner, so results are leads with evidence,
never 'confirmed'. A control implemented in a helper, a service layer, a database constraint or a schema in another
file is not seen (input-model constraints are looked up by class name across the repository).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from app.codeguard import taint_lexical as tl
from app.codeguard.api_security import AUTH_ENDPOINT, RATE_LIMIT
from app.codeguard.intel import reach, symbols
from app.codeguard.logic.rules import ALL_IDS, RULES
from app.codeguard.model import Endpoint, EngineFinding, SourceFile, TraceStep

__all__ = ["ALL_IDS", "LIMITATIONS", "RULES", "LogicResult", "analyze"]

SUPPORTED = frozenset({"python", *tl.SPECS})
MAX_FLOWS = 2000
MAX_JOIN = 30
MAX_FLOAT_PER_FILE = 3

LIMITATIONS = [
    "Business-logic analysis is lexical and runs one function at a time: a check performed in a helper, a service layer, a database "
    "constraint, a trigger, a gateway or middleware is not seen. Input-model constraints (gt=0, @Positive, .positive()) are found by "
    "field name in the same file and by class name for typed handler parameters.",
    "Request values are followed through assignments, conversions and loops inside the function. Passing a value to any other call "
    "(a lookup, a calculation) ends the tracking, so a client price that is laundered through a helper is missed.",
    "Field meaning is inferred from names (price, total, quantity, amount, balance, stock, status). A differently named field is missed "
    "and a harmless field with such a name can be flagged.",
    "Race conditions are reported only when the check and the update of the same field are in one function and no lock, conditional "
    "update, optimistic version or serialisable isolation is visible. Locks taken by a caller or by the database are not seen.",
    "Rate limiting is checked only when the repository shows none at all (a global limiter covers every route); per-route limits in a "
    "gateway are invisible.",
    "The intended workflow is unknown: setting a status from the request is reported unless an allow-list, transition table or role "
    "check is visible in the function.",
]

# ------------------------------------------------------------------------------------------------ field names

_GENERIC_KEYS = frozenset({
    "body", "query", "params", "data", "json", "form", "args", "values", "get_json", "post", "get", "input", "all", "to_dict", "dict",
    "model_dump", "validated_data", "cleaned_data", "payload", "fields", "attributes", "value", "request", "req", "require", "permit",
    "get_parameter", "form_value", "post_form_value", "query_params", "path_params", "files", "cookies", "headers", "original_url",
})
_PRICE_TOKENS = frozenset({"price", "prices", "subtotal", "cost", "discount"})
_PRICE_EXACT = frozenset({"total", "grand_total", "order_total", "total_amount", "total_price", "amount_due", "shipping_cost",
                          "shipping_fee", "shipping", "tax_amount", "fee", "fees", "unit_cost", "final_amount", "net_amount"})
_NOT_VALUE_TOKENS = frozenset({"id", "ids", "key", "code", "name", "type", "currency", "slug", "uuid", "ref", "sku", "label", "tier",
                               "min", "max", "range", "filter", "sort", "from", "to", "rate", "ratio", "percent", "pct", "factor",
                               "weight", "format", "display", "text", "str", "string"})
_QTY_TOKENS = frozenset({"quantity", "qty", "amount", "units", "points", "credits", "seats", "tickets", "shares", "coins", "nights",
                         "balance", "deposit", "topup"})
_STATE_FIELDS = frozenset({"status", "state", "order_status", "payment_status", "approval_status", "kyc_status", "verification_status",
                           "stage", "workflow_state", "is_paid", "paid", "approved", "is_approved", "verified", "is_verified",
                           "fulfillment_status", "fulfilment_status", "payment_state", "order_state"})
_HIGH_STATE = frozenset({"payment_status", "is_paid", "paid", "approved", "is_approved", "verified", "is_verified", "kyc_status",
                         "verification_status", "approval_status", "payment_state"})
_WALLET_FIELDS = frozenset({"balance", "credits", "points", "funds", "coins", "wallet_balance", "available_balance", "account_balance",
                            "credit_balance", "reward_points", "loyalty_points", "store_credit"})
_STOCK_FIELDS = frozenset({"stock", "inventory", "quantity_available", "qty_available", "available", "remaining", "seats",
                           "seats_available", "seats_left", "tickets_left", "tickets_available", "in_stock", "stock_count", "stock_level",
                           "uses", "usage_count", "use_count", "times_used", "redemptions", "redeemed_count", "uses_left",
                           "remaining_uses", "quota", "available_quantity", "units_available"})
_RESOURCE = _WALLET_FIELDS | _STOCK_FIELDS


def norm_key(k: str) -> str:
    k = k.lstrip("$@:")
    if re.match(r"^(?:get|set|is)[A-Z]", k):
        k = k[2:] if k.startswith("is") else k[3:]
    k = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", k).lower()
    for p in ("get_", "set_"):
        if k.startswith(p) and len(k) > 4:
            k = k[4:]
    return k


def _tokens(f: str) -> set[str]:
    return set(f.split("_"))


def is_price(f: str) -> bool:
    t = _tokens(f)
    return not (t & _NOT_VALUE_TOKENS) and (bool(t & _PRICE_TOKENS) or f in _PRICE_EXACT)


def is_amount(f: str) -> bool:
    t = _tokens(f)
    return "amount" in t and not (t & _NOT_VALUE_TOKENS)


def is_qty(f: str) -> bool:
    t = _tokens(f)
    return bool(t & _QTY_TOKENS) and not (t & _NOT_VALUE_TOKENS)


def _spellings(name: str) -> set[str]:
    """snake, camel and as-written spellings of a field name, for searching source text."""
    snake = norm_key(name)
    parts = [p for p in snake.split("_") if p]
    camel = parts[0] + "".join(p.title() for p in parts[1:]) if parts else snake
    return {n for n in (name.lstrip("$@:"), snake, camel) if n}


# ------------------------------------------------------------------------------------------------ context

_ORDERISH = re.compile(r"order|cart|checkout|basket|purchase|\bbuy|_buy|buy_|invoice|subscri|booking|reserv|ticket|shop|product|sale\b")
_PAYISH = re.compile(r"pay|checkout|billing|stripe|paypal|razorpay|braintree|invoice|charge|order|subscri")
_WALLETISH = re.compile(r"wallet|balance|transfer|withdraw|deposit|payout|refund|debit|credit|points|reward|redeem|spend|top_?up|ledger|fund")
_INVENTORYISH = re.compile(r"stock|reserv|booking|ticket|seat")
_COUPONISH = re.compile(r"coupon|voucher|promo|discount_?code|gift_?card|giftcard|redeem|referral|invite_?code|promotion")
_CLIENT_AMOUNT = re.compile(r"donat|\btip|_tip|top_?up|deposit|transfer|withdraw|payout|refund|send|recharge|wallet|fund|custom_?amount|pay_?what")
_REFUNDISH = re.compile(r"refund")
CATEGORIES = (("order", _ORDERISH), ("payment", _PAYISH), ("wallet", _WALLETISH), ("coupon", _COUPONISH), ("stock", _INVENTORYISH))

# ------------------------------------------------------------------------------------------------ controls (searched in function text)

LOCK = re.compile(r"(?i)select_for_update|with_for_update|for\s+update\b|lock\s+table|PESSIMISTIC|@Lock\b|LockModeType|lockForUpdate|"
                  r"sharedLock|\.lock\s*\(|\bLock\s*\(|\bmutex|\bMutex|synchronized|asyncio\.Lock|threading\.R?Lock|redlock|\bWATCH\b|"
                  r"optimistic|@Version\b|row_?version|SERIALIZABLE|isolation_level|with_lockmode|advisory_lock|pg_advisory|SETNX|"
                  r"\bnx\s*=\s*True|GetLock|SemaphoreSlim|Interlocked\.|AtomicInteger|AtomicLong|compareAndSet|compare_and_swap")
TXN = re.compile(r"(?i)transaction\.atomic|@transaction|@Transactional|begin_?transaction|beginTransaction|\$transaction|DB::transaction|"
                 r"session\.begin\s*\(|\bBEGIN\b|startTransaction|withTransaction|TransactionScope|\.transaction\s*\(")
INSUFFICIENT = re.compile(r"(?i)insufficient|not\s+enough|overdraft|InsufficientFunds|exceeds?\b|\bNSF\b|negative\s+balance|too_?low|"
                          r"sufficient|enough|can_?afford|canAfford|has_?funds|hasFunds|check_?balance|checkBalance|validate_?balance|"
                          r"ensure_?balance|ensureBalance")
VERIFY = re.compile(r"(?i)\.retrieve\s*\(|construct_?event|constructEvent|verify\w*\s*\(|signature|hmac|checksum|webhook\.|webhooks\.|"
                    r"validate_?(?:ipn|signature|payment|webhook)\w*\s*\(|\.capture\s*\(|get_?payment\w*\s*\(|fetch_?payment\w*\s*\(|"
                    r"payments?\s*\.\s*(?:get|fetch|find|retrieve)\s*\(|getPayment\w*\s*\(|verifyPayment|paymentIntents\.retrieve|"
                    r"sessions\.retrieve|orders\.get\s*\(")
ROLE = re.compile(r"(?i)is_?admin|is_?staff|is_?superuser|has_?role|hasRole|hasAuthority|has_?perm|admin_required|@PreAuthorize|"
                  r"@RolesAllowed|@Secured|permission_required|IsAdminUser|authorize\s*\(|Gate::|->can\(|\.can\(|requireRole|require_?role|"
                  r"check_?role|checkRole|isAdmin|ensure_?admin|\brole\s*(?:==|!=|===|!==|\bin\b)")
TRANSITION = re.compile(r"(?i)allowed_?(?:statuses|states|transitions)|ALLOWED_|TRANSITIONS|can_?transition|canTransition|transition_?to|"
                        r"transitionTo|valid_?(?:statuses|states|transitions)|state_?machine|StateMachine|\bfsm\b|workflow\.|"
                        r"\bnot\s+in\s*[\[(\{]|\bin\s*[\[(\{]\s*['\"]|\.includes\(\s*\w*(?:status|state)|in_array\s*\(\s*\$\w*(?:status|state)|"
                        r"\.contains\(\s*\w*(?:status|state)")
USAGE = re.compile(r"(?i)\bused\b|is_?used|isUsed|\busage|\buses\b|times_?used|use_?count|redeemed|redemption|max_?uses|maxUses|"
                   r"usage_?limit|consumed|claimed|one_?time|single_?use|already|exhausted|remaining|uses_?left|used_?by|usedBy|\bunique\b")
APPLY = re.compile(r"(?i)\b(?:discount|credit|balance|points|reward|bonus|amount_off|percent_off|total|wallet)\w*\s*(?:=|\+=|-=|\*=)(?!=)|"
                   r"apply_?(?:discount|coupon|voucher|promo|code|credit)\w*\s*\(|add_?credits?\s*\(|addCredit\w*\s*\(|\.credit\s*\(|"
                   r"applyDiscount\s*\(|applyCoupon\s*\(")
SERVER_PRICE = re.compile(r"(?i)\b(?:product|item|plan|sku|variant|catalog\w*|listing|offer|tariff|price_?list|db_?item|record|course|"
                          r"ticket_?type|menu_?item|book|service|package)\w*\s*(?:\.|->|\[\s*['\"])\s*(?:get_?)?(?:unit_?)?(?:price|amount|cost)\b|"
                          r"get_?price\s*\(|getPrice\s*\(\s*\)|lookup_?price|price_?for\s*\(|calculate_?(?:total|price|amount)|"
                          r"calc_?(?:total|price)|compute_?(?:total|price)|calculateTotal|computeTotal|prices?\.retrieve|"
                          r"Price\.(?:objects|find|get)")
PAID_MARK = re.compile(r"(?i)(?:is_?paid|\bpaid)\s*(?:=|:)\s*(?:True|true|1)\b|(?:status|state|payment_?status|order_?status)['\"]?\s*(?:=(?!=)|:|=>)\s*"
                       r"['\"](?:paid|completed?|confirmed|success(?:ful)?|succeeded|active|fulfilled|captured|approved)['\"]|"
                       r"mark_?(?:as_?)?(?:paid|complete\w*|fulfilled)\s*\(|markAs(?:Paid|Complete\w*)\s*\(|markPaid\s*\(|"
                       r"fulfil{1,2}(?:_?order)?\s*\(|activate_?subscription\s*\(|activateSubscription\s*\(|"
                       r"setStatus\s*\(\s*[\w.]*(?:PAID|COMPLETED|CONFIRMED|SUCCESS)|setPaid\s*\(\s*true|"
                       r"(?:Status|State)\s*=\s*\w*\.(?:Paid|Completed|Confirmed)\b|\.(?:PAID|COMPLETED)\b\s*[;)]")
SUCCESS_LIT = re.compile(r"""(?i)['"](?:success|succeeded|successful|paid|complete|completed|approved|captured|authorized|ok|true|confirmed)['"]""")
CALLBACK_PATH = re.compile(r"(?i)success|return|callback|complete|confirm|thank|notify|notification|ipn|webhook|hook")
WEBHOOKISH = re.compile(r"(?i)webhook|notify|notification|ipn|hook")
PAYMENT_CALL = re.compile(r"(?i)\bstripe\.|PaymentIntent|paymentIntents|checkout\.sessions?|Checkout\.Session|\brazorpay|\bpaypal|"
                          r"\bbraintree|\badyen|\.charges?\.create|Charge\.create|create_?(?:payment|charge)\w*\s*\(|createPayment\w*\s*\(|"
                          r"\bcharge\s*\(|\.charge\s*\(|\.pay\s*\(|payment_?gateway|gateway\.\w+\s*\(")
REFUND_CALL = re.compile(r"(?i)refund\w*\s*\(|Refund\.create|refunds\.create")
FLOW_ROUTE = re.compile(r"(?i)redeem|coupon|voucher|promo|gift|referr|invite|transfer|withdraw|payout|refund|checkout|purchase|"
                        r"/orders?/?$|/buy\b|/vote|/reserv|/booking|/tickets?/?$|/cart\b|/claim|send-?(?:sms|code|invite)")

# ------------------------------------------------------------------------------------------------ lexical pieces

PY_SOURCE = re.compile(r"\b(?:await\s+)?request\.(?:json|form|args|values|data|files|cookies|headers|GET|POST|query_params|path_params|"
                       r"params|body|get_json|query)\b")
_ACCESSOR = re.compile(r"""\s*(?:\?\.|\.|->|::)\s*(?:get|getParameter|getString|getInt|getDouble|input|query|param|post|FormValue|PostFormValue|"""
                       r"""Query|get_param|fetch|dig)\s*\(\s*['":]([\w$-]+)['"]?[^)]*\)|\s*(?:\?\.|\.|->)\s*([A-Za-z_$][\w$]*)(\s*\(\s*\))?|"""
                       r"""\s*\[\s*['"]([\w$-]+)['"]\s*\]|\s*\[\s*:(\w+)\s*\]|\s*\(\s*['"]([\w$-]+)['"]\s*\)""")
_KEY_AFTER_PAREN = re.compile(r"""\s*['"]([\w$.-]+)['"]""")
_CALLEE = re.compile(r"((?:new\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\.|->|::)\s*[A-Za-z_$][\w$]*)*)\s*$")
_ASSIGN = re.compile(r"^\s*(?:(?:const|let|var|val|final|auto|my|local|dim)\s+)?(?:(?:[\w<>\[\],?.*&:]+)\s+)?"
                     r"(\{[^}]*\}|\[[^\]]*\]|[$@]?[A-Za-z_][\w$]*(?:\s*,\s*[$@]?[A-Za-z_][\w$]*)*)\s*(?::\s*[\w\[\]<>|., ]+?)?\s*(?::=|=)(?![=>~])\s*(.+)$")
_AUG = re.compile(r"^\s*([$@]?[A-Za-z_][\w$]*)\s*[-+*/]=\s*(.+)$")
_ATTR_WRITE = re.compile(r"^\s*([$@]?[A-Za-z_][\w$]*(?:(?:\.|->)[A-Za-z_]\w*)*)(?:\.|->)([A-Za-z_]\w*)\s*([-+*/]?=)(?![=>])\s*(.+)$")
_FOR = (
    re.compile(r"^\s*for\s+([\w, ]+?)\s+in\s+(.+?):\s*$"),
    re.compile(r"^\s*for\s*\(\s*(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s+(?:of|in)\s+(.+?)\)\s*\{?\s*$"),
    re.compile(r"^\s*for\s*\(\s*(?:final\s+)?[\w<>\[\],.? ]+\s+(\w+)\s*:\s*(.+?)\)\s*\{?\s*$"),
    re.compile(r"^\s*for\s+(?:_\s*,\s*)?(\w+)\s*:?=\s*range\s+(.+?)\s*\{\s*$"),
)
_FOREACH_PHP = re.compile(r"^\s*foreach\s*\(\s*(.+?)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)")
_CALLBACK = re.compile(r"(?:\.|->)(?:forEach|map|each|flatMap|reduce|filter|some|every|for_each)\s*\(\s*(?:async\s+)?(?:\(\s*|\|)?\s*([\w$]+)")
_COND = re.compile(r"^\s*(?:\}\s*)?(?:if|elif|else\s+if|elsif|unless|guard|while|when)\b|^\s*(?:require|assert)\b|\bif\s*\(")
_CMP = re.compile(r"(?<![-=<>])(?:<|>)=?(?![<>])")
_RES_ACCESS = re.compile(r"""(?:\.|->|\[\s*['":])\s*([A-Za-z_]\w*)['"]?\s*\]?(?:\s*\(\s*\))?""")
_COMMENT = re.compile(r"^\s*(?://|#(?!\[)|\*|/\*|--\s)")
_SQL_WRITE = re.compile(r"(?i)\b(?:insert\s+into|update\s+\w+\s+set)\b")

_PASSTHROUGH = frozenset({
    "int", "float", "str", "decimal", "round", "abs", "parseint", "parsefloat", "number", "bigdecimal", "valueof", "tonumber", "big",
    "bignumber", "money", "cents", "to_cents", "tocents", "floor", "ceil", "trunc", "strip", "trim", "lower", "upper",
    "dict", "list", "tuple", "optional", "cast", "to_i", "to_f", "to_d", "intval", "floatval", "strval", "atoi", "parse", "tryparse",
    "todecimal", "toint32", "toint64", "todouble", "fromstring", "loads", "string", "parselong", "parsedouble", "asint", "astext",
    "asdouble", "clean", "copy", "deepcopy", "model_validate", "parse_obj", "parse_raw", "from_dict", "get_json", "json",
    "require", "permit", "getparameter", "formvalue", "postformvalue", "await", "uint", "uint32", "uint64", "int32", "int64", "float64", "bool",
    "boolean", "unwrap", "expect", "or", "and", "not", "return", "if", "while", "elif", "for", "in", "of", "yield", "print", "len",
})
_INPUT_MODEL = re.compile(r"(?:In|Input|Request|Req|Dto|DTO|Schema|Payload|Form|Body|Params|Command|Serializer|Create|Update)$")
_WRITE_CALLEES = re.compile(r"(?i)^(?:create\w*|insert\w*|save\w*|update\w*|upsert\w*|add|add_all|bulk_create|persist|merge|put_?item|"
                            r"replace_?one|find_?one_?and_?update|find_?by_?id_?and_?update|set|increment|decrement)$")
_ORDER_CTOR = re.compile(r"^(?:Order|Orders|Invoice|Cart|CartItem|LineItem|OrderItem|OrderLine|Payment\w*|Charge|Transaction|Subscription|"
                         r"Booking|Purchase|Sale|Refund|Transfer|Withdrawal|Payout|new|build|make)$")
_PAY_CALLEES = re.compile(r"(?i)^(?:charge|capture|pay|create_?payment\w*|createPayment\w*|create_?charge\w*)$")
_FRAMEWORK_PARAMS = frozenset({
    "self", "cls", "this", "request", "response", "res", "next", "ctx", "context", "db", "session", "sess", "current_user", "user",
    "principal", "authentication", "auth", "background_tasks", "model", "w", "r", "c", "e", "g", "app", "conn", "tx", "txn", "logger",
    "log", "errors", "binding_result", "pageable", "locale", "http_response", "http_request", "servlet_request", "servlet_response",
    "http_servlet_request", "reply", "h", "rw", "writer", "event", "redirect_attributes", "settings", "config", "repo", "service",
    "env", "args", "kwargs", "callback", "cb", "done", "socket", "io", "_",
})
_REQ_IS_DTO = frozenset({"java", "kotlin", "csharp", "scala"})


@dataclass(frozen=True)
class Taint:
    origins: frozenset[str]  # normalised request field names; "*" = a whole request object
    line: int
    code: str


@dataclass(frozen=True)
class Occ:
    origins: frozenset[str]
    start: int
    end: int
    src_line: int
    src_code: str
    var: str  # tracked variable name, "" for a direct source


@dataclass
class LogicResult:
    findings: list[EngineFinding] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    functions_analysed: int = 0
    files_analysed: int = 0
    routes_total: int = 0
    routes_joined: int = 0
    repo_rate_limited: bool = False

    def summary(self) -> dict[str, Any]:
        by_rule: dict[str, int] = {}
        for f in self.findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        by_cat: dict[str, int] = {}
        for fl in self.flows:
            for c in fl["categories"]:
                by_cat[c] = by_cat.get(c, 0) + 1
        return {"functions_analysed": self.functions_analysed, "files_analysed": self.files_analysed, "flows": len(self.flows),
                "flows_by_category": by_cat, "flows_with_findings": sum(1 for f in self.flows if f["findings"]),
                "routes": self.routes_total, "routes_joined_to_handler": self.routes_joined,
                "repository_rate_limiting": self.repo_rate_limited, "findings": len(self.findings), "findings_by_rule": by_rule,
                "rules": len(ALL_IDS)}


# ------------------------------------------------------------------------------------------------ helpers

def _statements(lines: list[str], first: int) -> list[tuple[int, str]]:
    """Join a statement's continuation lines while ( or [ is open, also across a trailing `({` object literal (max MAX_JOIN lines).
    A trailing `{` after `)`, `=>` or a keyword opens a block and ends the statement."""
    out: list[tuple[int, str]] = []
    i, n = 0, len(lines)
    while i < n:
        text = lines[i]
        depth = text.count("(") - text.count(")") + text.count("[") - text.count("]")
        j = i
        while depth > 0 and j + 1 < n and j - i < MAX_JOIN:
            tail = text.rstrip()
            if tail.endswith("{") and re.search(r"(?:\)|=>|\b(?:else|try|do|finally)|->)\s*\{$", tail):
                break
            j += 1
            text += " " + lines[j].strip()
            depth = text.count("(") + text.count("[") - text.count(")") - text.count("]")
        out.append((first + i, text))
        i = j + 1
    return out


def _enclosing(text: str, pos: int) -> Iterator[tuple[int, str]]:
    """(index, callee) of each bracket that encloses `pos`, innermost first. callee is '' for grouping, '[' or '{' for literals."""
    depth = 0
    for i in range(min(pos, len(text)) - 1, -1, -1):
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
                continue
            if ch != "(":
                yield i, ch
                continue
            m = _CALLEE.search(text[:i])
            name = ""
            if m:
                name = re.split(r"\.|->|::|\s", m.group(1).replace("new ", "new_"))[-1]
                if name.startswith("new_"):
                    name = name[4:]
            yield i, name


def _first_call(text: str, pos: int) -> str | None:
    """The first enclosing call that is not a conversion, an input model or plain grouping; None when the value is used directly."""
    for _i, callee in _enclosing(text, pos):
        if not callee or callee in "[{" or callee.lower() in _PASSTHROUGH or callee in symbols.KEYWORDS or _INPUT_MODEL.search(callee):
            continue
        return callee
    return None


def _var_rx(name: str) -> re.Pattern[str]:
    return re.compile(r"(?<![\w$.@])" + re.escape(name) + r"(?![\w$])")


def _chain(text: str, pos: int) -> tuple[list[str], int]:
    keys: list[str] = []
    if pos > 0 and text[pos - 1] == "(":
        m = _KEY_AFTER_PAREN.match(text, pos)
        if m:
            keys.append(m.group(1))
            pos = m.end()
            close = text.find(")", pos)
            pos = close + 1 if close >= 0 else pos
    for _ in range(8):
        m = _ACCESSOR.match(text, pos)
        if not m:
            break
        if m.group(2) is not None:  # attribute: stop at a method call such as .strip() / .toFixed(2)
            name = m.group(2)
            after = text[m.end():].lstrip()[:1]
            if (m.group(3) and not re.match(r"(?:get|is)[A-Z_]", name)) or (not m.group(3) and after == "("):
                break
            keys.append(name)
        else:
            keys.append(next(g for g in (m.group(1), m.group(4), m.group(5), m.group(6)) if g is not None))
        pos = m.end()
    return keys, pos


def _origins(keys: list[str], base: frozenset[str]) -> frozenset[str]:
    named = [norm_key(k) for k in keys if norm_key(k) not in _GENERIC_KEYS and not k.isdigit()]
    return frozenset({named[-1]}) if named else base


def _key_before(text: str, pos: int) -> str:
    m = re.search(r"""['"]?([A-Za-z_$][\w$]*)['"]?\s*(?:=(?![=>])|:(?!:)|=>)\s*(?:[\w$.]+\s*\(\s*)*$""", text[:pos])
    return m.group(1) if m else ""


def _is_key_position(text: str, occ: Occ) -> bool:
    """`price=` in a call or `price:` in an object literal names a key; it is not a use of the variable `price`."""
    after = text[occ.end:].lstrip()
    before = text[:occ.start].rstrip()
    if not before.endswith(("(", ",", "{")):
        return False
    return (after.startswith("=") and not after.startswith("==")) or (after.startswith(":") and not after.startswith("::"))


def _min_checked(names: set[str], text: str) -> bool:
    for n in names:
        e = re.escape(n)
        v = rf"(?<![\w$]){e}(?![\w$])"
        if re.search(rf"{v}[^\n;]{{0,60}}?(?:<=?|>=?)\s*-?[01](?![\w.])|(?<![\w.])-?[01]\s*(?:<=?|>=?)[^\n;]{{0,60}}?{v}", text):
            return True
        if re.search(rf"{v}[^\n]{{0,160}}?(?:\bgt\s*=\s*0|\bge\s*=\s*[01]|\bgte?\s*[:(]\s*[01]\b|[Pp]ositive|[Nn]on[Nn]egative|"
                     rf"min(?:_value|imum)?\s*[:=(]\s*[01]\b|PositiveInt|conint\([^)]*\bg[te]\s*=|\buint|\bUInt|unsigned|\babs\s*\()", text):
            return True
        if re.search(rf"(?:[Pp]ositive|@Min\s*\(\s*(?:value\s*=\s*)?[01]\s*\)|@DecimalMin)[^\n]{{0,80}}\n?[^\n]{{0,80}}{v}", text):
            return True
        if re.search(rf"\b(?:max|Math\.max)\s*\(\s*[01]\s*,[^)]*{v}|\b(?:max|Math\.max)\s*\([^)]*{v}\s*,\s*[01]\s*\)", text):
            return True
    return False


_BOUND_LINE = re.compile(r"\bgt\s*=\s*0|\bge\s*=\s*[01]|[Pp]ositive|[Nn]on[Nn]egative|min(?:_value|imum)?\s*[:=(]\s*[01]\b|"
                         r"@Min\s*\(|@DecimalMin|conint\(|\.min\(\s*[01]\s*\)|\bgte?\(\s*[01]\s*\)")


def _bounded_names(text: str) -> set[str]:
    """Identifiers that sit on (or just below) a line with a lower-bound constraint, normalised."""
    out: set[str] = set()
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if _BOUND_LINE.search(ln):
            for chunk in (ln, lines[i + 1] if i + 1 < len(lines) and re.match(r"\s*@", ln) else ""):
                out.update(norm_key(w) for w in re.findall(r"[A-Za-z_][\w]*", chunk))
    return out


_CLASS_DEF = re.compile(r"^\s*(?:export\s+)?(?:public\s+|data\s+|final\s+|abstract\s+|sealed\s+)*(?:class|interface|record|struct|type)\s+(\w+)", re.M)


# ------------------------------------------------------------------------------------------------ per-function walk

@dataclass
class _Event:
    rule: str
    line: int
    code: str
    field: str = ""
    occ: Occ | None = None
    detail: str = ""


class _Func:
    def __init__(self, eng: _Engine, sf: SourceFile, fn: symbols.Func, eps: list[Endpoint], excluded: set[int]) -> None:
        self.eng, self.sf, self.fn, self.eps = eng, sf, fn, eps
        self.lang = sf.language
        lines = sf.text.splitlines()
        self.lo = lo = max(1, fn.start - (3 if self.lang != "python" else 0))  # annotations above a method belong to it
        self.ftext = "\n".join(ln for i, ln in enumerate(lines[lo - 1:fn.end], lo) if i not in excluded)
        self.stmts = [(ln, t) for ln, t in _statements(lines[fn.start - 1:fn.end], fn.start)
                      if ln not in excluded and t.strip() and not _COMMENT.match(t)]
        self.header = " ".join(lines[fn.start - 1:fn.start + 3])
        route = " ".join(f"{e.method} {e.path}" for e in eps)
        self.ctx = f"{fn.qual} {route} {sf.path}".lower()
        self.name_ctx = f"{fn.qual} {route}".lower()
        self.source = PY_SOURCE if self.lang == "python" else tl.SPECS[self.lang].sources
        self.env: dict[str, Taint] = {}
        self.seen_vars: dict[str, Taint] = {}
        self.aliases: dict[str, str] = {}  # local var -> resource field it was read from
        self.models: list[str] = []
        self.events: list[_Event] = []
        self.checks: dict[str, tuple[int, str]] = {}
        self.writes: list[tuple[int, str, str, str, Occ | None]] = []  # line, code, field, kind (debit|credit|set), tainted occ
        self.paid: list[tuple[int, str]] = []
        self.success_cmp: list[tuple[int, str]] = []
        self.price_compared = False
        self.server_price = False
        self.saw_request = False

    # -- taint

    def _seed_params(self) -> None:
        if not self.eps:
            return
        if self.lang in ("javascript", "typescript"):  # `async ({ params, body }: Request, res) => ...`
            m = re.search(r"\(\s*\{([^}]*)\}\s*(?::\s*\w+)?\s*[,)]", self.header)
            if m:
                for part in m.group(1).split(","):
                    name = part.split(":")[-1].strip()
                    if part.split(":")[0].strip() in ("params", "body", "query", "headers", "cookies") and name:
                        self.env[name] = self.seen_vars[name] = Taint(frozenset({"*"}), self.fn.start, self.header.strip()[:160])
        for p in self.fn.params:
            bare = p.lstrip("$@*&")
            key = norm_key(bare)
            framework = key in _FRAMEWORK_PARAMS or (key == "req" and self.lang not in _REQ_IS_DTO)
            if not bare or bare.startswith("_") or framework:
                continue
            if re.search(rf"\b{re.escape(bare)}\s*:[^,)]*Depends\(|\b{re.escape(bare)}\s*=\s*Depends\(", self.header):
                continue
            m = re.search(rf"\b{re.escape(bare)}\s*:\s*(?:Annotated\[\s*)?([A-Z]\w*)", self.header) or \
                re.search(rf"\b([A-Z]\w*)(?:<[^>]*>)?\s+{re.escape(p)}\b", self.header)
            if m:
                self.models.append(m.group(1))
            t = Taint(frozenset({key}), self.fn.start, self.header.strip()[:160])
            self.env[p] = self.seen_vars[p] = t

    def occurrences(self, text: str, line: int) -> list[Occ]:
        out: list[Occ] = []
        for m in self.source.finditer(text):
            keys, end = _chain(text, m.end())
            out.append(Occ(_origins(keys, frozenset({"*"})), m.start(), end, line, text.strip()[:200], ""))
        for var, t in self.env.items():
            for m in _var_rx(var).finditer(text):
                if any(o.start <= m.start() < o.end for o in out):
                    continue
                keys, end = _chain(text, m.end())
                o = Occ(_origins(keys, t.origins), m.start(), end, t.line, t.code, var)
                if not _is_key_position(text, o):
                    out.append(o)
        return out

    def _set(self, var: str, t: Taint) -> None:
        self.env[var] = self.seen_vars[var] = t

    def _propagate(self, text: str, line: int) -> None:
        code = text.strip()[:200]
        for rx in _FOR:
            m = rx.match(text)
            if m:
                occ = [o for o in self.occurrences(m.group(2), line) if _first_call(m.group(2), o.start) is None]
                if occ:
                    for v in re.findall(r"[$\w]+", m.group(1)):
                        self._set(v, Taint(frozenset({"*"}), occ[0].src_line, occ[0].src_code))
                return
        m = _FOREACH_PHP.match(text)
        if m:
            if self.occurrences(m.group(1), line):
                self._set(m.group(2), Taint(frozenset({"*"}), line, code))
            return
        for m in _CALLBACK.finditer(text):
            prefix = text[:m.start()]
            if any(o.end >= len(prefix.rstrip()) for o in self.occurrences(prefix, line)):
                self._set(m.group(1), Taint(frozenset({"*"}), line, code))
        if _COND.match(text):
            return
        m = _AUG.match(text)
        if m:
            occ = [o for o in self.occurrences(m.group(2), line) if _first_call(m.group(2), o.start) is None]
            if occ and m.group(1) not in self.env:
                self._set(m.group(1), Taint(frozenset().union(*(o.origins for o in occ)), occ[0].src_line, occ[0].src_code))
            return
        m = _ASSIGN.match(text)
        if not m:
            return
        target, rhs = m.group(1).strip(), m.group(2)
        occ = [o for o in self.occurrences(rhs, line) if _first_call(rhs, o.start) is None]
        res = [norm_key(r) for r in (x.group(1) for x in _RES_ACCESS.finditer(rhs)) if norm_key(r) in _RESOURCE]
        if target.startswith("{"):
            pairs = []
            for part in target.strip("{} ").split(","):
                part = part.strip()
                if not part or part.startswith("..."):
                    continue
                key, _, alias = part.partition(":")
                pairs.append((key.strip(), (alias or key).strip().split("=")[0].strip()))
            for key, var in pairs:
                if occ:
                    self._set(var, Taint(frozenset({norm_key(key)}), occ[0].src_line, occ[0].src_code))
                else:
                    self.env.pop(var, None)
            return
        names = re.findall(r"[$@]?[A-Za-z_][\w$]*", target)
        for var in names:
            if occ:
                self._set(var, Taint(frozenset().union(*(o.origins for o in occ)), occ[0].src_line, occ[0].src_code))
            else:
                self.env.pop(var, None)
            if res and len(names) == 1:
                self.aliases[var] = res[0]

    # -- uses

    def _sink(self, text: str, occ: Occ, attr: re.Match[str] | None) -> tuple[str, str] | None:
        """(kind, key) when the value at `occ` is stored, charged or written; None when it is only computed with."""
        callee = _first_call(text, occ.start)
        if callee is None:
            if attr is not None and occ.start >= attr.start(4) and norm_key(attr.group(1).split(".")[0].split("->")[0]) not in self.env:
                return "attribute", attr.group(2)
            return None
        sm = re.match(r"^set_?([A-Z]\w*|[a-z]\w*)$", callee)
        if sm and callee != "set":
            return "setter", sm.group(1)
        if _PAY_CALLEES.match(callee) or (PAYMENT_CALL.search(text) and _WRITE_CALLEES.match(callee)):
            return "payment", _key_before(text, occ.start)
        if _WRITE_CALLEES.match(callee) and re.search(r"\b(?:Order|Invoice|Cart|LineItem|OrderItem|OrderLine|Payment|Charge|Transaction|"
                                                      r"Subscription|Booking|Purchase)\w*\s*(?:\.objects)?\s*(?:\.|->|::)\s*"
                                                      + re.escape(callee) + r"\s*\(", text):
            return "order", _key_before(text, occ.start)
        if _WRITE_CALLEES.match(callee) or (callee.lower() in ("execute", "query", "exec", "run") and _SQL_WRITE.search(text)):
            return "write", _key_before(text, occ.start)
        if _ORDER_CTOR.match(callee):
            return "order", _key_before(text, occ.start)
        return None

    def walk(self) -> None:
        self._seed_params()
        for line, text in self.stmts:
            occs = self.occurrences(text, line)
            if occs:
                self.saw_request = True
            cond = bool(_COND.match(text))
            for m in SERVER_PRICE.finditer(text):
                if not any(o.start <= m.start() < o.end for o in occs):
                    self.server_price = True
            if cond:
                self._conditional(text, line, occs)
            else:
                self._uses(text, line, occs)
            self._resource_writes(text, line, occs, cond)
            if PAID_MARK.search(text):
                self.paid.append((line, text.strip()[:200]))
            self._propagate(text, line)

    def _conditional(self, text: str, line: int, occs: list[Occ]) -> None:
        if _CMP.search(text) or "!=" in text or "==" in text:
            if any(is_price(f) or (is_amount(f)) for o in occs for f in o.origins):
                self.price_compared = True
        if _CMP.search(text):
            for m in _RES_ACCESS.finditer(text):
                f = norm_key(m.group(1))
                if f in _RESOURCE and not any(o.start <= m.start() < o.end for o in occs):
                    self.checks.setdefault(f, (line, text.strip()[:200]))
            for var, f in self.aliases.items():
                if _var_rx(var).search(text):
                    self.checks.setdefault(f, (line, text.strip()[:200]))
        if (occs or self.source.search(text)) and SUCCESS_LIT.search(text):
            self.success_cmp.append((line, text.strip()[:200]))

    def _uses(self, text: str, line: int, occs: list[Occ]) -> None:
        attr = _ATTR_WRITE.match(text)
        aug = _AUG.match(text)
        for o in occs:
            sink = self._sink(text, o, attr)
            for f in o.origins:
                if f == "*":
                    continue
                if sink and (is_price(f) or is_amount(f)):
                    self.events.append(_Event("price", line, text.strip()[:200], f, o, f"{sink[0]}:{sink[1]}"))
                if is_qty(f):
                    before = text[:o.start].rstrip()
                    after = text[o.end:].lstrip()
                    arith = before.endswith(("*", "-")) and not before.endswith("->") or after.startswith("*") or \
                        (after.startswith("-") and not after.startswith("->")) or bool(aug and o.start >= aug.start(2)) or \
                        bool(attr and attr.group(3) in ("+=", "-=") and o.start >= attr.start(4))
                    if sink or arith:
                        self.events.append(_Event("qty", line, text.strip()[:200], f, o, sink[0] if sink else "arithmetic"))
            if sink:
                key = norm_key(sink[1]) if sink[1] else ""
                if key in _STATE_FIELDS and "?" not in text[o.start:] and not re.search(r"\bif\b", text[o.end:]):
                    self.events.append(_Event("state", line, text.strip()[:200], key, o, sink[0]))
                if REFUND_CALL.search(text) and any(is_amount(f) or is_qty(f) for f in o.origins):
                    self.events.append(_Event("refund", line, text.strip()[:200], next(iter(o.origins)), o, "refund"))
        # JS shorthand `{ status }` inside a write call
        for m in re.finditer(r"[{,]\s*(\w+)\s*(?=[,}])", text):
            var = m.group(1)
            key = norm_key(var)
            if key in _STATE_FIELDS and var in self.env:
                callee = _first_call(text, m.start(1))
                if callee and (_WRITE_CALLEES.match(callee) or _ORDER_CTOR.match(callee)):
                    t = self.env[var]
                    o = Occ(t.origins, m.start(1), m.end(1), t.line, t.code, var)
                    self.events.append(_Event("state", line, text.strip()[:200], key, o, "write"))

    def _resource_writes(self, text: str, line: int, occs: list[Occ], cond: bool) -> None:
        if cond:
            return
        found: list[tuple[str, str]] = []
        m = _ATTR_WRITE.match(text)
        if m:
            f, op, rhs = norm_key(m.group(2)), m.group(3), m.group(4)
            root = m.group(1).split(".")[0].split("->")[0]
            if f in _RESOURCE and root not in self.env:
                debit = op == "-=" or bool(re.search(rf"(?:\.|->){re.escape(m.group(2))}\s*-|\.subtract\s*\(", rhs))
                credit = op == "+=" or bool(re.search(rf"(?:\.|->){re.escape(m.group(2))}\s*\+|\.add\s*\(", rhs))
                found.append((f, "debit" if debit else "credit" if credit else "set"))
        for sm in re.finditer(r"(?:\.|->)set_?([A-Za-z]\w*)\s*\(", text):
            f = norm_key(sm.group(1))
            if f in _RESOURCE:
                args = text[sm.end():]
                found.append((f, "debit" if re.search(r"-\s*[\w$(]|\.subtract\s*\(", args) else "credit" if re.search(r"\+|\.add\s*\(", args) else "set"))
        for dm in re.finditer(r"""(increment|decrement)\s*\(\s*['"](\w+)['"]""", text):
            if norm_key(dm.group(2)) in _RESOURCE:
                found.append((norm_key(dm.group(2)), "debit" if dm.group(1) == "decrement" else "credit"))
        for om in re.finditer(r"""(increment|decrement)\s*\(\s*\{\s*['"]?(\w+)['"]?\s*:""", text):
            if norm_key(om.group(2)) in _RESOURCE:
                found.append((norm_key(om.group(2)), "debit" if om.group(1) == "decrement" else "credit"))
        for im in re.finditer(r"""\$inc['"]?\s*:\s*\{\s*['"]?(\w+)['"]?\s*:\s*(-)?""", text):
            if norm_key(im.group(1)) in _RESOURCE:
                found.append((norm_key(im.group(1)), "debit" if im.group(2) else "credit"))
        for qm in re.finditer(r"(?i)\bset\s+(\w+)\s*=\s*(\w+)\s*([-+])", text):
            if norm_key(qm.group(1)) in _RESOURCE and qm.group(1).lower() == qm.group(2).lower():
                found.append((norm_key(qm.group(1)), "debit" if qm.group(3) == "-" else "credit"))
        for km in re.finditer(r"""(?<![\w$.])['"]?(\w+)['"]?\s*(?:=(?![=>])|:(?!:)|=>)\s*F\(\s*['"](\w+)['"]\s*\)\s*([-+])""", text):
            if norm_key(km.group(1)) in _RESOURCE:
                found.append((norm_key(km.group(1)), "debit" if km.group(3) == "-" else "credit"))
        tainted = occs[0] if occs else None  # the amount in a debit statement is an argument of the update, so any use counts
        for f, kind in found:
            self.writes.append((line, text.strip()[:200], f, kind, tainted))


_USE_DESC = {"payment": "a payment request", "order": "a new order record", "write": "a database write", "attribute": "a stored field",
             "setter": "a stored field", "arithmetic": "an arithmetic expression"}

# ------------------------------------------------------------------------------------------------ engine

class _Engine:
    def __init__(self, files: list[SourceFile], endpoints: list[Endpoint], checkpoint: Callable[[], None]) -> None:
        self.files = [f for f in files if f.language in SUPPORTED]
        self.endpoints = endpoints
        self.checkpoint = checkpoint
        self.res = LogicResult(routes_total=len(endpoints))
        self.by_path = {f.path: f for f in self.files}
        self._classes: dict[str, list[str]] | None = None
        self._bounded: dict[str, set[str]] = {}
        self.res.repo_rate_limited = any(RATE_LIMIT.search(f.text) for f in files)

    def _join(self, sym: symbols.Symbols, endpoints: list[Endpoint]) -> tuple[dict[str, list[Endpoint]], list[Endpoint]]:
        """Route -> handler function: the call graph's resolution, then the function that starts just below the registration
        (an annotation such as @PostMapping sits above its method), then a synthetic inline handler with a body."""
        roots, unresolved = reach.route_roots(sym, endpoints)
        files_by_path = self.by_path
        out: dict[str, list[Endpoint]] = {}
        for r in roots:
            fn = sym.funcs[r.fid]
            if fn.name.startswith("<route") and fn.end <= fn.start:
                unresolved.append(r.entry)
                continue
            out.setdefault(r.fid, []).append(r.entry)
        still: list[Endpoint] = []
        lines_of: dict[str, list[str]] = {}
        for ep in unresolved:
            # a wrapped handler on the registration line: `app.put('/x', utils.asyncHandler(applyCoupon()))`
            src = files_by_path.get(ep.file)
            if src is not None:
                ls = lines_of.setdefault(ep.file, src.text.splitlines())
                reg = ls[ep.line - 1] if 0 < ep.line <= len(ls) else ""
                tail = reg[reg.find(ep.path) + len(ep.path):] if ep.path in reg else reg
                named = [n for n in re.findall(r"([A-Za-z_$][\w$]*)\s*\(", tail) if len(sym.by_name.get(n, ())) == 1]
                if named:
                    out.setdefault(sym.by_name[named[-1]][0], []).append(ep)
                    continue
            below = [sym.funcs[f] for f in sym.by_file.get(ep.file, []) if ep.line < sym.funcs[f].start <= ep.line + 6
                     and not sym.funcs[f].name.startswith("<route")]
            if below:
                out.setdefault(min(below, key=lambda f: f.start).fid, []).append(ep)
            else:
                still.append(ep)
        # A handler factory (`function addItem() { return async (req, res) => {...} }`) holds no logic itself: the route
        # belongs to the closure it returns, which the lexical splitter sees as the next function.
        moved: dict[str, list[Endpoint]] = {}
        for fid, eps in out.items():
            fn = sym.funcs[fid]
            nxt = [sym.funcs[f] for f in sym.by_file.get(fn.path, []) if fn.start < sym.funcs[f].start <= fn.start + 2]
            if fn.language != "python" and fn.end - fn.start <= 2 and nxt:
                moved.setdefault(nxt[0].fid, []).extend(eps)
            else:
                moved.setdefault(fid, []).extend(eps)
        return moved, still

    def classes(self) -> dict[str, list[str]]:
        if self._classes is None:
            self._classes = {}
            for f in self.files:
                lines = f.text.splitlines()
                for m in _CLASS_DEF.finditer(f.text):
                    ln = f.text.count("\n", 0, m.start())
                    self._classes.setdefault(m.group(1), []).append("\n".join(lines[ln:ln + 80]))
        return self._classes

    def bounded(self, path: str) -> set[str]:
        if path not in self._bounded:
            sf = self.by_path.get(path)
            self._bounded[path] = _bounded_names(sf.text) if sf else set()
        return self._bounded[path]

    def repo_bounded(self, name: str) -> bool:
        return any(name in self.bounded(p) for p in self.by_path)

    def run(self) -> LogicResult:
        sym = symbols.build_symbols(self.files, self.checkpoint)
        eps_by_fid, unresolved = self._join(sym, self.endpoints)
        anon: dict[str, list[tuple[str, int]]] = {}
        for ep in unresolved:
            sf = self.by_path.get(ep.file)
            if sf is not None and sf.language != "python":
                anon.setdefault(ep.file, []).append((f"<route {ep.method} {ep.path}>", ep.line))
        if anon:  # inline handlers (closures registered on the route line) become functions of their own
            sym = symbols.build_symbols(self.files, self.checkpoint, anon)
            eps_by_fid, unresolved = self._join(sym, self.endpoints)
        self.res.routes_joined = len(self.endpoints) - len(unresolved)
        if sym.parse_errors:
            self.res.warnings.append(f"{len(sym.parse_errors)} Python file(s) could not be parsed and were not analysed for business logic")
        analysed_files: set[str] = set()
        for path, fids in sym.by_file.items():
            self.checkpoint()
            sf = self.by_path.get(path)
            if sf is None:
                continue
            funcs = [sym.funcs[f] for f in fids]
            for fn in funcs:
                inner = {ln for g in funcs if g is not fn and fn.start < g.start and g.end <= fn.end for ln in range(g.start, g.end + 1)}
                fa = _Func(self, sf, fn, eps_by_fid.get(fn.fid, []), inner)
                fa.walk()
                n = self._decide(fa)
                self._flow(fa, n)
                self.res.functions_analysed += 1
                analysed_files.add(path)
        self.res.files_analysed = len(analysed_files)
        self._rate_limits(eps_by_fid, sym)
        for sf in self.files:
            self._float_money(sf)
        if len(self.res.flows) > MAX_FLOWS:
            self.res.warnings.append(f"more than {MAX_FLOWS} business flows were found; only the first {MAX_FLOWS} are listed")
            self.res.flows = self.res.flows[:MAX_FLOWS]
        return self.res

    # -- emit

    def _emit(self, rule: str, fa: _Func | None, path: str, line: int, code: str, message: str, *, confidence: str, anchor: str,
              trace: list[TraceStep] | None = None, severity: str | None = None, extra: dict[str, str] | None = None) -> None:
        r = RULES[rule]
        subject = fa.fn.qual if fa else ""
        ex: dict[str, str] = {}
        if fa is not None:
            ex["function"] = fa.fn.qual
            if fa.eps:
                ex["route"] = f"{fa.eps[0].method} {fa.eps[0].path}"
                ex["method"] = fa.eps[0].method.upper()
        ex.update(extra or {})
        self.res.findings.append(EngineFinding(
            rule_id=rule, engine="business_logic", title=(f"{r['title']} in {subject}" if subject else r["title"])[:200], message=message,
            severity=severity or r["severity"], confidence=confidence, path=path, line=max(1, line), cwe=list(r["cwe"]), owasp=list(r["owasp"]),
            category="business_logic", code=code[:200], trace=trace or [], remediation=r["remediation"], secure_example=r.get("secure_example", ""),
            impact=r["impact"], explanation=r["explanation"], extra=ex, anchor=anchor))

    @staticmethod
    def _trace(fa: _Func, ev: _Event, sink_desc: str) -> list[TraceStep]:
        steps = []
        if ev.occ is not None and ev.occ.src_line != ev.line:
            steps.append(TraceStep(fa.sf.path, ev.occ.src_line, "source", "request value read", ev.occ.src_code[:200]))
        steps.append(TraceStep(fa.sf.path, ev.line, "sink", sink_desc, ev.code))
        return steps

    def _decide(self, fa: _Func) -> int:  # noqa: C901 - one block per rule keeps the conditions readable
        before = len(self.res.findings)
        q, path, ctx, ftext = fa.fn.qual, fa.sf.path, fa.ctx, fa.ftext
        # CG-BL-001: client price into an order / payment / stored record
        if (_ORDERISH.search(ctx) or _PAYISH.search(ctx)) and not fa.server_price and not fa.price_compared:
            done: set[str] = set()
            for ev in fa.events:
                if ev.rule != "price" or ev.field in done:
                    continue
                kind, key = ev.detail.split(":", 1)
                key = norm_key(key)
                if is_amount(ev.field) and not is_price(ev.field) and (not _ORDERISH.search(ctx) or _CLIENT_AMOUNT.search(fa.name_ctx)):
                    continue
                if kind == "attribute" and not (is_price(key) or is_amount(key)):
                    continue
                done.add(ev.field)
                where = {"payment": "a payment request", "order": "a new order record", "write": "a database write",
                         "attribute": f"the stored field '{key}'", "setter": f"the stored field '{key}'"}[kind]
                strong = kind in ("payment", "order", "attribute", "setter")
                self._emit("CG-BL-001", fa, path, ev.line, ev.code,
                           f"{q} puts '{ev.field}' taken from the request into {where}; no server-side price lookup or comparison with one "
                           "was found in the function.", confidence="potential" if strong else "needs_review",
                           severity="high" if is_price(ev.field) else "medium", anchor=f"CG-BL-001|{q}|{ev.field}",
                           trace=self._trace(fa, ev, f"stored/charged as {where}"), extra={"param": ev.field, "sink": kind})
        # CG-BL-002: quantity / amount without a minimum check
        if any(rx.search(ctx) for rx in (_ORDERISH, _PAYISH, _WALLETISH, _INVENTORYISH, _COUPONISH)):
            done = set()
            file_bounded = self.bounded(path)
            model_text = "\n".join(t for m in fa.models for t in self.classes().get(m, []))
            for ev in fa.events:
                if ev.rule != "qty" or ev.field in done:
                    continue
                done.add(ev.field)
                names = _spellings(ev.field) | {v for v, t in fa.seen_vars.items() if ev.field in t.origins}
                names |= {ev.occ.var} if ev.occ and ev.occ.var else set()
                if _min_checked(names, ftext) or _min_checked(names, model_text) or {norm_key(n) for n in names} & file_bounded \
                        or {norm_key(n) for n in names} & _bounded_names(model_text):
                    continue
                elsewhere = any(self.repo_bounded(norm_key(n)) for n in names)
                use = _USE_DESC[ev.detail]
                self._emit("CG-BL-002", fa, path, ev.line, ev.code,
                           f"'{ev.field}' from the request is used in {use} in {q}, and no check that it is greater than zero was found in "
                           "the function, its file or its input model" + (" (a bound on a field of that name exists elsewhere in the "
                                                                            "repository)" if elsewhere else "") + ".",
                           confidence="needs_review" if elsewhere else "potential", anchor=f"CG-BL-002|{q}|{ev.field}",
                           trace=self._trace(fa, ev, f"used in {use}"), extra={"param": ev.field})
        # CG-BL-003: check-then-act on a resource without a lock; CG-BL-009: debit without any check
        locked = bool(LOCK.search(ftext))
        txn = bool(TXN.search(ftext))
        reported: set[str] = set()
        for line, code, f, kind, occ in fa.writes:
            conditional = re.search(rf"(?i){re.escape(f)}__gte?\b|WHERE[^;\n]{{0,200}}\b{re.escape(f)}\s*>=?|\b{re.escape(f)}['\"]?\s*:\s*\{{\s*['\"]?\$gte?|"
                                    rf"\.where\(\s*['\"]{re.escape(f)}['\"]\s*,\s*['\"]>=?", ftext)
            if conditional or f in reported:
                continue
            chk = fa.checks.get(f)
            if chk and chk[0] < line and not locked:
                reported.add(f)
                wallet = f in _WALLET_FIELDS
                self._emit("CG-BL-003", fa, path, line, code,
                           f"{q} checks '{f}' at line {chk[0]} and updates it at line {line} with no row lock, conditional update or "
                           "optimistic version check, so concurrent requests can both pass the check before either writes."
                           + (" A transaction is used, but at the default isolation level it does not stop two transactions from reading "
                              "the same value." if txn else ""),
                           confidence="needs_review" if txn else "potential", severity="high" if wallet else "medium",
                           anchor=f"CG-BL-003|{q}|{f}", extra={"param": f, "check_line": str(chk[0])},
                           trace=[TraceStep(path, chk[0], "propagation", f"'{f}' compared", chk[1]), TraceStep(path, line, "sink", f"'{f}' updated", code)])
            elif not chk and kind == "debit" and f in _WALLET_FIELDS and occ is not None and not INSUFFICIENT.search(ftext) and \
                    (_WALLETISH.search(ctx) or _PAYISH.search(ctx) or _ORDERISH.search(ctx)):
                reported.add(f)
                self._emit("CG-BL-009", fa, path, line, code,
                           f"{q} subtracts a request-derived amount from '{f}' and no comparison of '{f}' with the amount (or an "
                           "insufficient-funds check) was found in the function.", confidence="potential",
                           anchor=f"CG-BL-009|{q}|{f}", extra={"param": f},
                           trace=([TraceStep(path, occ.src_line, "source", "request value read", occ.src_code)] if occ and occ.src_line != line else [])
                           + [TraceStep(path, line, "sink", f"'{f}' debited", code)])
        if _REFUNDISH.search(fa.name_ctx):
            for ev in fa.events:
                if ev.rule != "refund":
                    continue
                names = _spellings(ev.field) | ({ev.occ.var} if ev.occ and ev.occ.var else set())
                compared = any(re.search(rf"(?<![\w$]){re.escape(n)}(?![\w$])\s*(?:<=?|>=?)\s*(?![01]\b)[\w$(]|"
                                         rf"(?<![\w.])(?![01]\b)[\w$.)\]]+\s*(?:<=?|>=?)\s*(?<![\w$]){re.escape(n)}(?![\w$])|"
                                         rf"\bmin\s*\([^)]*(?<![\w$]){re.escape(n)}(?![\w$])", ftext) for n in names)
                if not compared:
                    self._emit("CG-BL-009", fa, path, ev.line, ev.code,
                               f"{q} refunds '{ev.field}' taken from the request and no comparison with the amount paid or still refundable "
                               "was found in the function.", confidence="potential", anchor=f"CG-BL-009|{q}|refund|{ev.field}",
                               trace=self._trace(fa, ev, "refund issued"), extra={"param": ev.field})
                    break
        # CG-BL-004: workflow state from the request
        authz_role = any(e.authz == "role-check" for e in fa.eps) or "admin" in fa.name_ctx
        if not authz_role and not ROLE.search(ftext) and not TRANSITION.search(ftext):
            done = set()
            for ev in fa.events:
                if ev.rule != "state" or ev.field in done:
                    continue
                done.add(ev.field)
                origin = ", ".join(sorted(o for o in (ev.occ.origins if ev.occ else ()) if o != "*")) or "request body"
                self._emit("CG-BL-004", fa, path, ev.line, ev.code,
                           f"{q} sets '{ev.field}' from the request value '{origin}' with no visible allow-list of transitions or role check.",
                           confidence="potential", severity="high" if ev.field in _HIGH_STATE else "medium",
                           anchor=f"CG-BL-004|{q}|{ev.field}", trace=self._trace(fa, ev, f"'{ev.field}' written"), extra={"param": ev.field})
        # CG-BL-005: payment success from the client
        if fa.paid and not VERIFY.search(ftext) and (_PAYISH.search(ctx) or re.search(r"(?i)paid", " ".join(c for _l, c in fa.paid))):
            route_cb = [e for e in fa.eps if CALLBACK_PATH.search(e.path)]
            hook = any(WEBHOOKISH.search(e.path) for e in fa.eps) or bool(WEBHOOKISH.search(fa.fn.qual))
            line, code = fa.paid[0]
            if fa.success_cmp or route_cb:
                if hook:
                    msg = (f"{q} handles a payment notification and marks the payment complete without verifying the notification's "
                           "signature or retrieving the payment from the provider.")
                    conf = "needs_review" if VERIFY.search(fa.sf.text) else "potential"
                elif fa.success_cmp:
                    msg = (f"{q} marks the payment complete because a request value says it succeeded (line {fa.success_cmp[0][0]}); the "
                           "payment is not retrieved from or verified with the provider.")
                    conf = "potential"
                else:
                    msg = (f"{q} serves {route_cb[0].method} {route_cb[0].path}, a return/success URL, and marks the payment complete "
                           "without retrieving or verifying the payment with the provider.")
                    conf = "potential"
                steps = ([TraceStep(path, fa.success_cmp[0][0], "source", "client-reported result checked", fa.success_cmp[0][1])]
                         if fa.success_cmp else []) + [TraceStep(path, line, "sink", "payment marked complete", code)]
                self._emit("CG-BL-005", fa, path, line, code, msg, confidence=conf, anchor=f"CG-BL-005|{q}", trace=steps)
        # CG-BL-006: coupon without usage tracking
        if _COUPONISH.search(fa.name_ctx) and fa.saw_request and not USAGE.search(ftext):
            m = APPLY.search(ftext)
            if m:
                ln = fa.lo + ftext.count("\n", 0, m.start())
                code = ftext[m.start():].splitlines()[0].strip()
                self._emit("CG-BL-006", fa, path, ln, code,
                           f"{q} applies a coupon/voucher benefit but nothing in the function records or checks earlier use (used flag, "
                           "redemption record, usage count or limit).", confidence="needs_review", anchor=f"CG-BL-006|{q}")
        return len(self.res.findings) - before

    def _flow(self, fa: _Func, n: int) -> None:
        cats = [name for name, rx in CATEGORIES if rx.search(fa.name_ctx)]
        if not cats or not (fa.eps or n):
            return
        controls = []
        for label, rx in (("lock", LOCK), ("transaction", TXN), ("provider verification", VERIFY), ("role check", ROLE),
                          ("transition check", TRANSITION)):
            if rx.search(fa.ftext):
                controls.append(label)
        if fa.server_price:
            controls.append("server-side price")
        if fa.checks:
            controls.append("balance/stock check")
        if "coupon" in cats and USAGE.search(fa.ftext):
            controls.append("usage tracking")
        if any("rate-limited" in e.notes for e in fa.eps) or RATE_LIMIT.search(fa.ftext):
            controls.append("rate limit")
        self.res.flows.append({"function": fa.fn.qual, "file": fa.sf.path, "line": fa.fn.start,
                               "routes": [f"{e.method} {e.path}" for e in fa.eps][:5], "categories": cats,
                               "request_input": fa.saw_request, "controls": controls, "findings": n})

    def _rate_limits(self, eps_by_fid: dict[str, list[Endpoint]], sym: symbols.Symbols) -> None:
        if self.res.repo_rate_limited:
            return
        for e in self.endpoints:
            if e.method.upper() not in ("POST", "PUT", "PATCH") or not FLOW_ROUTE.search(e.path) or AUTH_ENDPOINT.search(e.path):
                continue
            if "rate-limited" in e.notes:
                continue
            sf = self.by_path.get(e.file)
            code = sf.text.splitlines()[e.line - 1].strip() if sf and 0 < e.line <= len(sf.text.splitlines()) else ""
            self._emit("CG-BL-007", None, e.file, e.line, code,
                       f"{e.method} {e.path} is a business flow that automated clients can abuse (redeeming, buying, transferring or "
                       "inviting) and no rate limiting was found anywhere in the repository.",
                       confidence="needs_review", anchor=f"CG-BL-007|{e.method}|{e.path}",
                       extra={"route": f"{e.method} {e.path}", "method": e.method.upper()})

    def _float_money(self, sf: SourceFile) -> None:
        pats = _FLOAT_MONEY.get(sf.language)
        if not pats or _TEST_PATH.search(sf.path) or (sf.language in ("javascript", "typescript") and _CLIENT_PATH.search(sf.path)):
            return
        hits = 0
        seen: set[str] = set()
        for i, ln in enumerate(sf.text.splitlines(), 1):
            if _COMMENT.match(ln) or _DISPLAY.search(ln):
                continue
            for rx in pats:
                m = rx.search(ln)
                if not m:
                    continue
                name = m.group("n")
                if re.search(r"(?i)rate|ratio|percent|pct|factor|weight|count|_id\b|Id\b", name) or name.lower() in seen:
                    continue
                seen.add(name.lower())
                hits += 1
                self._emit("CG-BL-008", None, sf.path, i, ln.strip(),
                           f"'{name}' holds a money value as binary floating point ({ln.strip()[:80]}).", confidence="potential",
                           anchor=f"CG-BL-008|{name.lower()}", extra={"param": name})
                break
            if hits >= MAX_FLOAT_PER_FILE:
                return


_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|spec|specs|__tests__|test_\w+\.py)(?:/|$)|\.(?:spec|test)\.\w+$|_test\.(?:go|py)$|Tests?\.(?:java|cs|kt)$")
_CLIENT_PATH = re.compile(r"(?i)(?:^|/)(?:frontend|client|public|static|web|ui|components?|pages|views|src/app)/|\.(?:component|page)\.ts$|\.(?:tsx|jsx|vue|svelte)$")
_DISPLAY = re.compile(r"\.toFixed\s*\(|toLocaleString|Intl\.NumberFormat|number_format\s*\(|format\s*\(|\.format\(|f['\"].*\{")
_MONEY = r"(?:price|amount|subtotal|balance|cost|fee|salary|payment|tax|discount|refund|payout|wage|total_price|total_amount|grand_total)"
_N = rf"(?P<n>\w*{_MONEY}\w*)"
_FLOAT_MONEY: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (re.compile(rf"(?i)\bfloat\s*\([^)\n]*?\b{_N}"),
               re.compile(rf"(?i)^\s*{_N}\s*=\s*(?:models\.FloatField|db\.Column\(\s*(?:db\.)?Float|Column\(\s*Float|mapped_column\(\s*Float|fields\.Float|FloatField)"),
               re.compile(rf"(?i)^\s*{_N}\s*:\s*float\b")),
    "java": (re.compile(rf"\b(?:double|float|Double|Float)\s+(?i:{_N})\s*[;=,)]"),),
    "csharp": (re.compile(rf"\b(?:double|float|Double|Single)\s+(?i:{_N})\s*[;=,){{]"),),
    "kotlin": (re.compile(rf"(?i:{_N})\s*:\s*(?:Double|Float)\b"),),
    "scala": (re.compile(rf"(?i:{_N})\s*:\s*(?:Double|Float)\b"),),
    "swift": (re.compile(rf"(?i:{_N})\s*:\s*(?:Double|Float)\b"),),
    "go": (re.compile(rf"(?i:{_N})\s+float(?:32|64)\b"), re.compile(rf"(?i:{_N})\s*:?=\s*strconv\.ParseFloat")),
    "rust": (re.compile(rf"(?i:{_N})\s*:\s*f(?:32|64)\b"),),
    "javascript": (re.compile(rf"\bparseFloat\s*\([^)\n]*?(?i:{_N})"),),
    "typescript": (re.compile(rf"\bparseFloat\s*\([^)\n]*?(?i:{_N})"),),
    "php": (re.compile(rf"\bfloatval\s*\([^)\n]*?(?i:{_N})"), re.compile(rf"\(float\)\s*\$(?i:{_N})")),
    "ruby": (re.compile(rf"(?i:{_N})\]?\)?\.to_f\b"),),
}


def analyze(files: list[SourceFile], endpoints: list[Endpoint] | None = None, checkpoint: Callable[[], None] = lambda: None) -> LogicResult:
    return _Engine(files, endpoints or [], checkpoint).run()
