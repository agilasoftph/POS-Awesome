# -*- coding: utf-8 -*-
# Authorization tests for the shift invoice list.
#
# These tests fail while get_pos_invoices and make_closing_shift_from_opening
# return sales invoices the caller is not allowed to read. They pass once those
# methods refuse that read (and do not submit printed drafts first).
#
# Run from the repository root:
#   python -m unittest tests.test_shift_invoice_authorization
#
# The harness below is the permission behavior of Frappe v13.0.2 (the ERPNext
# 13 line this app documents), transcribed from the files read for this test:
#   frappe/__init__.py whitelist, call/get_newargs, has_permission, get_list,
#     get_all, get_doc, _dict
#   frappe/handler.py is_whitelisted
#   frappe/database/database.py sql and fetch_as_dict
#   frappe/model/document.py get_doc, load_from_db, check_permission, submit, save
#   frappe/model/base_document.py as_dict
#   frappe/permissions.py has_permission, get_doc_permissions, has_user_permission,
#     get_role_permissions (permlevel 0), get_roles
#   frappe/model/db_query.py DatabaseQuery.execute permission gate
# DocType role rows are the ones shipped by this app and by ERPNext v13.0.2
# Sales Invoice. Raw SQL and get_doc do not consult those rows. get_list and
# has_permission do.

from __future__ import unicode_literals

import copy
import importlib
import inspect
import json
import os
import sys
import types
import unittest


SHIFT_ALLOWED = "POSA-OS-21-0000001"
SHIFT_SECRET = "POSA-OS-21-0000002"
CUSTOMER_ALLOWED = "Allowed Customer"
CUSTOMER_SECRET = "Secret Customer"
ITEM_SECRET = "Secret Item"
RATE_SECRET = 87.65
TAX_ACCOUNT_SECRET = "Output Tax - SC"
PAYMENT_SECRET = "Secret Card"
OUTSIDER = "outsider@example.com"
MANAGER = "manager@example.com"
LIMITED = "limited@example.com"
SHIFTBOUND = "shiftbound@example.com"

# permlevel 0 only. "All" has Sales Invoice read at permlevel 1, which
# get_role_permissions ignores. POS Opening Shift rows are this app's JSON.
# Sales Invoice rows are ERPNext v13.0.2.
ROLE_PERMS = {
    "POS Opening Shift": {
        "System Manager": {"read": 1, "write": 1, "create": 1, "submit": 1, "cancel": 1, "delete": 1},
        "Sales Manager": {"read": 1, "write": 1, "create": 1, "submit": 1, "cancel": 1},
        "Administrator": {"read": 1, "write": 1, "create": 1, "submit": 1, "cancel": 1, "delete": 1},
    },
    "Sales Invoice": {
        "Accounts Manager": {
            "read": 1, "write": 1, "create": 1, "submit": 1, "cancel": 1, "delete": 1, "amend": 1,
        },
        "Accounts User": {
            "read": 1, "write": 1, "create": 1, "submit": 1, "amend": 1,
        },
    },
}

LINK_FIELDS = {
    "Sales Invoice": (("customer", "Customer"), ("company", "Company")),
    "POS Opening Shift": (("company", "Company"), ("pos_profile", "POS Profile"), ("user", "User")),
}

# Has Role rows. get_roles adds All and Guest for every non-Administrator.
HAS_ROLE = {
    OUTSIDER: ["Employee"],
    MANAGER: ["Sales Manager", "Accounts Manager"],
    LIMITED: ["Sales Manager", "Accounts User"],
    SHIFTBOUND: ["Sales Manager", "Accounts Manager"],
}

USER_PERMISSIONS = {
    LIMITED: {
        "Customer": [{"doc": CUSTOMER_ALLOWED, "applicable_for": None, "is_default": 1}],
    },
    SHIFTBOUND: {
        "POS Opening Shift": [{"doc": SHIFT_ALLOWED, "applicable_for": None, "is_default": 1}],
    },
}


def _invoice(name, shift, customer, item_code, rate, docstatus, printed=0):
    amount = rate
    return {
        "doctype": "Sales Invoice",
        "name": name,
        "owner": "cashier@example.com",
        "docstatus": docstatus,
        "posa_pos_opening_shift": shift,
        "posa_is_printed": printed,
        "customer": customer,
        "company": "Secret Co",
        "posting_date": "2021-03-07",
        "grand_total": amount,
        "net_total": amount,
        "total_qty": 1,
        "change_amount": 0,
        "items": [{
            "item_code": item_code,
            "qty": 1,
            "rate": rate,
            "amount": amount,
        }],
        "taxes": [{
            "account_head": TAX_ACCOUNT_SECRET if customer == CUSTOMER_SECRET else "VAT - AC",
            "rate": 0,
            "tax_amount": 0,
        }],
        "payments": [{
            "mode_of_payment": PAYMENT_SECRET if customer == CUSTOMER_SECRET else "Cash",
            "amount": amount,
        }],
    }


def _shift(name):
    return {
        "doctype": "POS Opening Shift",
        "name": name,
        "owner": "cashier@example.com",
        "user": "cashier@example.com",
        "company": "Secret Co",
        "pos_profile": "Main POS",
        "status": "Open",
        "docstatus": 1,
    }


INITIAL_STORE = {
    "POS Opening Shift": {
        SHIFT_ALLOWED: _shift(SHIFT_ALLOWED),
        SHIFT_SECRET: _shift(SHIFT_SECRET),
    },
    "Sales Invoice": {
        "ACC-SINV-2021-00001": _invoice(
            "ACC-SINV-2021-00001", SHIFT_ALLOWED, CUSTOMER_ALLOWED, "Allowed Item", 10,
            docstatus=1,
        ),
        "ACC-SINV-2021-00002": _invoice(
            "ACC-SINV-2021-00002", SHIFT_SECRET, CUSTOMER_SECRET, ITEM_SECRET, RATE_SECRET,
            docstatus=1,
        ),
        "ACC-SINV-2021-00003": _invoice(
            "ACC-SINV-2021-00003", SHIFT_SECRET, CUSTOMER_SECRET, "Draft Item", 5,
            docstatus=0, printed=1,
        ),
    },
}


class _dict(dict):
    """frappe._dict from frappe/__init__.py."""

    def __getattr__(self, key):
        ret = self.get(key)
        if not ret and key.startswith("__"):
            raise AttributeError()
        return ret

    def __setattr__(self, key, value):
        self[key] = value

    def update(self, d):
        super(_dict, self).update(d)
        return self

    def copy(self):
        return _dict(dict(self).copy())


class PermissionError(Exception):
    pass


class FlipStr(str):
    """String that yields a different value on each str() call.

    A check that converts the id, then converts it again for the query, acts
    on a different shift than the one it authorized. Capturing str() once and
    using that value for both the check and the query stays on the first id.
    """

    def __new__(cls, first, second):
        obj = str.__new__(cls, first)
        obj._values = (first, second)
        obj._index = 0
        return obj

    def __str__(self):
        index = self._index
        if index < len(self._values) - 1:
            self._index = index + 1
        return self._values[index]


whitelisted = []
guest_methods = []
allowed_http_methods = {}
STORE = {}


def coerce_id(value):
    """One string conversion, matching a single cursor.execute / query bind."""
    if isinstance(value, FlipStr):
        return str(value)
    return value


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def innerfn(fn):
        whitelisted.append(fn)
        allowed_http_methods[fn] = methods
        if allow_guest:
            guest_methods.append(fn)
        return fn

    return innerfn


def throw(msg, exc=None, title=None, is_minimizable=None, wide=None, as_list=False):
    if exc is None:
        raise Exception(msg)
    raise exc(msg)


def get_roles(user=None):
    user = user or frappe.session.user
    if user == "Administrator":
        names = set()
        for perms in ROLE_PERMS.values():
            names.update(perms)
        return sorted(names)
    if user == "Guest":
        return ["Guest"]
    roles = list(HAS_ROLE.get(user, []))
    return roles + ["All", "Guest"]


def role_allows(doctype, user, ptype):
    if user == "Administrator":
        return True
    for role in get_roles(user):
        if ROLE_PERMS.get(doctype, {}).get(role, {}).get(ptype):
            return True
    return False


def _allowed_docs(rules, doctype):
    allowed = []
    for doc in rules:
        if not doc.get("applicable_for") or doc.get("applicable_for") == doctype:
            allowed.append(doc.get("doc"))
    return allowed


def has_user_permission(doc, user=None):
    user = user or frappe.session.user
    rules = USER_PERMISSIONS.get(user) or {}
    if not rules:
        return True
    doctype = doc.get("doctype")
    docname = doc.get("name")
    if doctype in rules:
        allowed_docs = _allowed_docs(rules.get(doctype, []), doctype)
        if allowed_docs and docname not in allowed_docs:
            return False
    for fieldname, option in LINK_FIELDS.get(doctype, ()):
        if option not in rules:
            continue
        if not doc.get(fieldname):
            continue
        allowed_docs = _allowed_docs(rules.get(option, []), doctype)
        if allowed_docs and doc.get(fieldname) not in allowed_docs:
            return False
    return True


def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False, raise_exception=True):
    """frappe.has_permission / frappe.permissions.has_permission.

    Returns a false value when the role or user-permission check fails.
    Does not raise; frappe.throw is separate. raise_exception only affects
    log printing in v13.0.2, which this harness omits.
    """
    user = user or frappe.session.user
    if not doctype and doc is not None and not isinstance(doc, str):
        doctype = doc.doctype
    if user == "Administrator":
        return True
    if doc is not None:
        if isinstance(doc, str):
            doc = get_doc(doctype, coerce_id(doc))
        allowed = role_allows(doctype, user, ptype) and has_user_permission(doc, user)
        if throw and not allowed:
            throw_permission(doctype)
        return allowed
    return role_allows(doctype, user, ptype)


def throw_permission(doctype):
    raise PermissionError("Insufficient Permission for {0}".format(doctype))


class Document(object):
    def __init__(self, *args, **kwargs):
        self.flags = _dict()
        self.doctype = None
        self.name = None
        if args and isinstance(args[0], str):
            self.doctype = args[0]
            if len(args) > 1 and not isinstance(args[1], dict):
                self.name = args[1]
                self.load_from_db()
                return
        data = None
        if args and isinstance(args[0], dict):
            data = args[0]
        elif kwargs:
            data = kwargs
        if data:
            self.doctype = data.get("doctype")
            for key, value in data.items():
                setattr(self, key, value)

    def load_from_db(self):
        table = STORE.get(self.doctype) or {}
        if self.name not in table:
            raise PermissionError("{0} {1} not found".format(self.doctype, self.name))
        data = copy.deepcopy(table[self.name])
        for key, value in data.items():
            if isinstance(value, list):
                setattr(self, key, [_dict(row) for row in value])
            else:
                setattr(self, key, value)

    def get(self, key, default=None):
        if isinstance(self.__dict__.get(key), type(None)) and key not in self.__dict__ and key not in getattr(self, "flags", {}):
            return default
        if key in self.__dict__:
            value = self.__dict__[key]
            return default if value is None else value
        return default

    def set(self, field, value):
        setattr(self, field, value)

    def as_dict(self, no_nulls=False, no_default_fields=False, convert_dates_to_str=False):
        doc = _dict()
        doc["doctype"] = self.doctype
        for key, value in list(self.__dict__.items()):
            if key == "flags":
                continue
            if isinstance(value, list):
                children = []
                for child in value:
                    if isinstance(child, _dict):
                        children.append(child.copy())
                    elif hasattr(child, "as_dict"):
                        children.append(child.as_dict())
                    else:
                        children.append(child)
                doc[key] = children
            else:
                doc[key] = value
        return doc

    def check_permission(self, permtype="read", permlevel=None):
        if not self.has_permission(permtype):
            self.raise_no_permission_to(permlevel or permtype)

    def has_permission(self, permtype="read", verbose=False):
        if self.flags.get("ignore_permissions"):
            return True
        return has_permission(self.doctype, permtype, self)

    def raise_no_permission_to(self, perm_type):
        raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

    def save(self, *args, **kwargs):
        return self._save(*args, **kwargs)

    def _save(self, ignore_permissions=None, ignore_version=None):
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        if self.flags.get("ignore_permissions"):
            pass
        else:
            self.check_permission("write")
        table = STORE.setdefault(self.doctype, {})
        current = table.get(self.name) or {"doctype": self.doctype, "name": self.name}
        current = copy.deepcopy(current)
        current["docstatus"] = self.docstatus
        table[self.name] = current
        return self

    def _submit(self):
        self.docstatus = 1
        self.save()

    def submit(self):
        self._submit()


def get_doc(*args, **kwargs):
    return Document(*args, **kwargs)


def new_doc(doctype, parent_doc=None, parentfield=None, as_dict=False):
    doc = Document()
    doc.doctype = doctype
    doc.flags = _dict()
    return doc


def _iter_rows(doctype, filters):
    prepared = {}
    shift_key = "posa_pos_opening_shift"
    if filters:
        for key, expected in filters.items():
            if key == shift_key:
                prepared[key] = coerce_id(expected)
            else:
                prepared[key] = expected
    matched = []
    for row in (STORE.get(doctype) or {}).values():
        if all(row.get(key) == expected for key, expected in prepared.items()):
            matched.append(copy.deepcopy(row))
    return matched


def get_list(doctype, *args, **kwargs):
    filters = kwargs.get("filters")
    fields = kwargs.get("fields")
    ignore_permissions = kwargs.get("ignore_permissions", False)
    if args:
        # DatabaseQuery allows fields/filters in either position. These tests
        # and the app pass them as keywords.
        pass
    if not ignore_permissions:
        if not has_permission(doctype, "select") and not has_permission(doctype, "read"):
            throw_permission(doctype)
    rows = _iter_rows(doctype, filters)
    if not ignore_permissions:
        visible = []
        for row in rows:
            probe = Document()
            probe.doctype = doctype
            for key, value in row.items():
                if isinstance(value, list):
                    setattr(probe, key, [_dict(item) for item in value])
                else:
                    setattr(probe, key, value)
            if has_permission(doctype, "read", probe):
                visible.append(row)
        rows = visible
    projected = []
    for row in rows:
        if not fields or fields == "*" or fields == ["*"]:
            projected.append(_dict(row))
        else:
            projected.append(_dict({key: row.get(key) for key in fields}))
    return projected


def get_all(doctype, *args, **kwargs):
    kwargs["ignore_permissions"] = True
    if "limit_page_length" not in kwargs:
        kwargs["limit_page_length"] = 0
    return get_list(doctype, *args, **kwargs)


def get_value(doctype, name, fieldname, as_dict=False):
    if doctype == "POS Profile":
        if fieldname == "posa_cash_mode_of_payment":
            return "Cash"
        return None
    table = STORE.get(doctype) or {}
    row = table.get(name)
    if not row:
        return None
    if isinstance(fieldname, str):
        return row.get(fieldname)
    return None


def sql(query, values=(), as_dict=0, as_list=0, formatted=0, debug=0, ignore_ddl=0,
        as_utf8=0, auto_commit=0, update=None, explain=False):
    """frappe.db.sql. No permission check. Parameters are bound once."""
    if values != () and not isinstance(values, (dict, tuple, list)):
        values = (values,)
    compact = " ".join(query.split())
    if "tabSales Invoice" in compact and "posa_pos_opening_shift" in compact:
        shift = coerce_id(values[0])
        if "docstatus = 1" in compact:
            rows = [
                row for row in _iter_rows("Sales Invoice", {"posa_pos_opening_shift": shift, "docstatus": 1})
            ]
        elif "docstatus = 0" in compact:
            rows = _iter_rows("Sales Invoice", {"posa_pos_opening_shift": shift, "docstatus": 0, "posa_is_printed": 0})
        else:
            rows = _iter_rows("Sales Invoice", {"posa_pos_opening_shift": shift})
        if as_dict:
            return [_dict(name=row["name"]) for row in rows]
        return [(row["name"],) for row in rows]
    if as_dict:
        return []
    return ()


def get_datetime(arg=None):
    import datetime
    return datetime.datetime(2021, 3, 7, 12, 0, 0)


def getdate(arg=None):
    import datetime
    return datetime.date(2021, 3, 7)


def flt(val, precision=None):
    if val in (None, ""):
        return 0.0
    return float(val)


def _install_stubs():
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.whitelist = whitelist
    frappe_mod._dict = _dict
    frappe_mod._ = lambda msg, *args, **kwargs: msg
    frappe_mod.throw = throw
    frappe_mod.PermissionError = PermissionError
    frappe_mod.get_doc = get_doc
    frappe_mod.get_all = get_all
    frappe_mod.get_list = get_list
    frappe_mod.get_value = get_value
    frappe_mod.has_permission = has_permission
    frappe_mod.new_doc = new_doc
    frappe_mod.get_roles = get_roles
    frappe_mod.session = _dict(user="Guest")
    frappe_mod.flags = _dict()
    frappe_mod.local = _dict(session=_dict(user="Guest"), form_dict=_dict())
    frappe_mod.whitelisted = whitelisted
    frappe_mod.guest_methods = guest_methods
    frappe_mod.db = _dict(sql=sql, get_value=get_value)

    model_mod = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = Document
    document_mod.get_doc = get_doc
    model_mod.document = document_mod

    utils_mod = types.ModuleType("frappe.utils")
    utils_mod.getdate = getdate
    utils_mod.get_datetime = get_datetime
    utils_mod.flt = flt
    frappe_mod.model = model_mod
    frappe_mod.utils = utils_mod

    permissions_mod = types.ModuleType("frappe.permissions")
    permissions_mod.has_permission = has_permission
    permissions_mod.get_roles = get_roles
    frappe_mod.permissions = permissions_mod

    erpnext_mod = types.ModuleType("erpnext")
    controllers_mod = types.ModuleType("erpnext.controllers")
    taxes_mod = types.ModuleType("erpnext.controllers.taxes_and_totals")

    def get_itemised_tax_breakup_data(*args, **kwargs):
        return []

    taxes_mod.get_itemised_tax_breakup_data = get_itemised_tax_breakup_data
    controllers_mod.taxes_and_totals = taxes_mod
    erpnext_mod.controllers = controllers_mod

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.model"] = model_mod
    sys.modules["frappe.model.document"] = document_mod
    sys.modules["frappe.utils"] = utils_mod
    sys.modules["frappe.permissions"] = permissions_mod
    sys.modules["erpnext"] = erpnext_mod
    sys.modules["erpnext.controllers"] = controllers_mod
    sys.modules["erpnext.controllers.taxes_and_totals"] = taxes_mod
    return frappe_mod


frappe = _install_stubs()
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

closing = importlib.import_module(
    "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift"
)


def is_whitelisted(method):
    """frappe.handler.is_whitelisted."""
    if frappe.session.user == "Guest":
        if method not in guest_methods:
            raise PermissionError("Not permitted")
        return
    if method not in whitelisted:
        raise PermissionError("Not permitted")


def call(fn, **kwargs):
    """frappe.call / get_newargs: drop cmd and anything the function does not take."""
    spec = inspect.getfullargspec(fn)
    newargs = {}
    for key, value in kwargs.items():
        if key in spec.args or spec.varkw:
            newargs[key] = value
    newargs.pop("ignore_permissions", None)
    newargs.pop("flags", None)
    return fn(**newargs)


def dispatch(user, method, form):
    """POST /api/method/... as frappe.api.handle + handler.execute_cmd.

    validate_auth does not run when no Authorization header is set; the
    session user is whoever logged in. is_whitelisted is the only gate.
    """
    frappe.session.user = user
    frappe.local.session.user = user
    is_whitelisted(method)
    return call(method, **form)


def flatten(value):
    if isinstance(value, dict):
        return {key: flatten(item) for key, item in value.items()}
    if isinstance(value, list):
        return [flatten(item) for item in value]
    if hasattr(value, "__dict__"):
        return flatten({key: item for key, item in value.__dict__.items() if key != "flags"})
    return value


def dumped(value):
    return json.dumps(flatten(value), default=str, sort_keys=True)


def reset_store():
    STORE.clear()
    STORE.update(copy.deepcopy(INITIAL_STORE))


def opening_payload(name):
    return json.dumps({
        "name": name,
        "period_start_date": "2021-03-07 08:00:00",
        "pos_profile": "Main POS",
        "user": "cashier@example.com",
        "company": "Secret Co",
        "balance_details": [],
    })


class ShiftInvoiceAuthorizationTest(unittest.TestCase):
    def setUp(self):
        reset_store()
        frappe.session.user = "Guest"

    def assert_denied_or_without(self, user, method, form, forbidden):
        try:
            result = dispatch(user, method, form)
        except PermissionError:
            return
        text = dumped(result)
        for secret in forbidden:
            self.assertNotIn(
                secret,
                text,
                "{0} received {1} from {2}".format(user, secret, method.__name__),
            )

    def test_guest_cannot_call_shift_invoice_methods(self):
        with self.assertRaises(PermissionError):
            dispatch("Guest", closing.get_pos_invoices, {
                "cmd": "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift.get_pos_invoices",
                "pos_opening_shift": SHIFT_SECRET,
            })
        with self.assertRaises(PermissionError):
            dispatch("Guest", closing.make_closing_shift_from_opening, {
                "cmd": "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift.make_closing_shift_from_opening",
                "opening_shift": opening_payload(SHIFT_SECRET),
            })

    def test_outsider_get_pos_invoices_hides_other_shifts_invoice(self):
        # No printed draft on this path: remove it so submit_printed_invoices
        # does not abort the read that the raw query performs.
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        self.assert_denied_or_without(
            OUTSIDER,
            closing.get_pos_invoices,
            {
                "cmd": "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift.get_pos_invoices",
                "pos_opening_shift": SHIFT_SECRET,
            },
            [CUSTOMER_SECRET, ITEM_SECRET, str(RATE_SECRET), TAX_ACCOUNT_SECRET, PAYMENT_SECRET],
        )

    def test_outsider_closing_preview_hides_customer_taxes_and_payments(self):
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        self.assert_denied_or_without(
            OUTSIDER,
            closing.make_closing_shift_from_opening,
            {
                "cmd": "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift.make_closing_shift_from_opening",
                "opening_shift": opening_payload(SHIFT_SECRET),
            },
            [CUSTOMER_SECRET, ITEM_SECRET, str(RATE_SECRET), TAX_ACCOUNT_SECRET, PAYMENT_SECRET, "ACC-SINV-2021-00002"],
        )

    def test_doctype_read_is_not_enough_for_a_different_shift(self):
        """Sales Manager + Accounts Manager still cannot read a shift that
        user permissions do not allow. A doctype-level check then a raw query
        of the supplied id would return SHIFT_SECRET."""
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        self.assert_denied_or_without(
            SHIFTBOUND,
            closing.get_pos_invoices,
            {"pos_opening_shift": SHIFT_SECRET, "cmd": "get_pos_invoices"},
            [CUSTOMER_SECRET, ITEM_SECRET, PAYMENT_SECRET],
        )
        self.assert_denied_or_without(
            SHIFTBOUND,
            closing.make_closing_shift_from_opening,
            {"opening_shift": opening_payload(SHIFT_SECRET), "cmd": "make_closing_shift_from_opening"},
            [CUSTOMER_SECRET, PAYMENT_SECRET, TAX_ACCOUNT_SECRET],
        )

    def test_customer_user_permission_hides_other_invoices_on_a_readable_shift(self):
        """The caller may read the opening shift, and may read Sales Invoice,
        but a Customer user permission excludes the secret invoice. Both
        invoices are on SHIFT_ALLOWED for this case."""
        STORE["Sales Invoice"]["ACC-SINV-2021-00002"]["posa_pos_opening_shift"] = SHIFT_ALLOWED
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        self.assert_denied_or_without(
            LIMITED,
            closing.get_pos_invoices,
            {"pos_opening_shift": SHIFT_ALLOWED, "cmd": "get_pos_invoices"},
            [CUSTOMER_SECRET, ITEM_SECRET, str(RATE_SECRET), PAYMENT_SECRET],
        )
        result = None
        try:
            result = dispatch(LIMITED, closing.get_pos_invoices, {
                "pos_opening_shift": SHIFT_ALLOWED,
                "cmd": "get_pos_invoices",
            })
        except PermissionError:
            result = None
        if result is not None:
            self.assertIn(CUSTOMER_ALLOWED, dumped(result))

    def test_checked_shift_is_the_shift_that_is_queried(self):
        """The first id is allowed. A second conversion of the same argument
        is a different shift. The response must not contain that other shift."""
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        flipping = FlipStr(SHIFT_ALLOWED, SHIFT_SECRET)
        self.assert_denied_or_without(
            SHIFTBOUND,
            closing.get_pos_invoices,
            {"pos_opening_shift": flipping, "cmd": "get_pos_invoices"},
            [CUSTOMER_SECRET, ITEM_SECRET, PAYMENT_SECRET, TAX_ACCOUNT_SECRET],
        )

    def test_outsider_does_not_submit_printed_draft(self):
        draft = STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        self.assertEqual(draft["docstatus"], 0)
        try:
            dispatch(OUTSIDER, closing.get_pos_invoices, {
                "pos_opening_shift": SHIFT_SECRET,
                "cmd": "get_pos_invoices",
            })
        except PermissionError:
            pass
        self.assertEqual(
            STORE["Sales Invoice"]["ACC-SINV-2021-00003"]["docstatus"],
            0,
            "printed draft was submitted before the read was refused",
        )
        try:
            dispatch(OUTSIDER, closing.make_closing_shift_from_opening, {
                "opening_shift": opening_payload(SHIFT_SECRET),
                "cmd": "make_closing_shift_from_opening",
            })
        except PermissionError:
            pass
        self.assertEqual(STORE["Sales Invoice"]["ACC-SINV-2021-00003"]["docstatus"], 0)

    def test_permitted_caller_still_receives_readable_invoice(self):
        del STORE["Sales Invoice"]["ACC-SINV-2021-00003"]
        result = dispatch(MANAGER, closing.get_pos_invoices, {
            "pos_opening_shift": SHIFT_ALLOWED,
            "cmd": "get_pos_invoices",
        })
        text = dumped(result)
        self.assertIn(CUSTOMER_ALLOWED, text)
        self.assertIn("Allowed Item", text)
        self.assertNotIn(CUSTOMER_SECRET, text)

        preview = dispatch(MANAGER, closing.make_closing_shift_from_opening, {
            "opening_shift": opening_payload(SHIFT_ALLOWED),
            "cmd": "make_closing_shift_from_opening",
        })
        preview_text = dumped(preview)
        self.assertIn(CUSTOMER_ALLOWED, preview_text)
        self.assertNotIn(CUSTOMER_SECRET, preview_text)


if __name__ == "__main__":
    unittest.main()
