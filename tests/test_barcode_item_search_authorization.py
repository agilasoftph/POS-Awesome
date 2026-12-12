# -*- coding: utf-8 -*-
"""Authorization tests for barcode item search.

These tests fail while the lookup returns item and price data without the
caller's Item read permission, Item Price read permission, and selling-price-list
authorization. They are the spec for the fix. Run:

    python -m pytest tests/test_barcode_item_search_authorization.py -q

The Frappe permission gate below follows the v13.4.0 (and version-12 get_all)
behavior used by this app: frappe.get_all sets ignore_permissions and
DatabaseQuery.execute skips the permission check; @frappe.whitelist() exposes
/api/method/<dotted.path> to every signed-in user and does not consult the
POS page role list. Guest calls are rejected.
"""

from __future__ import unicode_literals

import json
import sys
import types

import pytest


BUYING_SECRET = 91001
BUYING_ALLOWED = 91002
SELL_STD_SECRET = 91003
SELL_STD_ALLOWED = 91004
SELL_STORE_SECRET = 91005
SELL_STORE_ALLOWED = 91006
SELL_DISABLED = 91007
SELL_NOTSALE = 91008

SECRET_DESC = "SECRET-ITEM-DESCRIPTION"
ALLOWED_DESC = "ALLOWED-ITEM-DESCRIPTION"
DISABLED_DESC = "DISABLED-ITEM-DESCRIPTION"
NOTSALE_DESC = "NOT-FOR-SALE-ITEM-DESCRIPTION"
SECRET_GROUP = "Secret Item Group"
ALLOWED_GROUP = "Allowed Item Group"

# Desk page roles on posawesome/posawesome/page/posapp/posapp.json.
# Whitelisted methods are not filtered by this list.
POS_PAGE_ROLES = {
    "Sales User",
    "Sales Manager",
    "System Manager",
    "Accounts Manager",
    "Accounts User",
}

# DocPerm rows read from ERPNext v13.4.0 (same Item Price roles on version-12).
ITEM_PERMISSIONS = [
    {"role": "Item Manager", "read": 1, "select": 0},
    {"role": "Stock Manager", "read": 1, "select": 0},
    {"role": "Stock User", "read": 1, "select": 0},
    {"role": "Sales User", "read": 1, "select": 0},
    {"role": "Purchase User", "read": 1, "select": 0},
    {"role": "Maintenance User", "read": 1, "select": 0},
    {"role": "Accounts User", "read": 1, "select": 0},
    {"role": "Manufacturing User", "read": 1, "select": 0},
    {"role": "All", "read": 0, "select": 1},
]
ITEM_PRICE_PERMISSIONS = [
    {"role": "Sales Master Manager", "read": 1, "select": 0},
    {"role": "Purchase Master Manager", "read": 1, "select": 0},
]
PRICE_LIST_PERMISSIONS = [
    {"role": "Sales User", "read": 1, "select": 0},
    {"role": "Sales Master Manager", "read": 1, "select": 0},
    {"role": "Purchase User", "read": 1, "select": 0},
    {"role": "Purchase Master Manager", "read": 1, "select": 0},
    {"role": "Manufacturing User", "read": 1, "select": 0},
]


class PermissionError(Exception):
    pass


class ValidationError(Exception):
    pass


class _dict(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


def _as_bool(value):
    if value in (None, "", 0, False, "0"):
        return 0
    return 1


STATE = {
    "user": "Guest",
    "http_method": "POST",
    "writes": [],
    "barcode_reads": 0,
    "item_price_reads": 0,
    "swap_barcode_parent_after_first_read": False,
    "swap_price_on_second_read": False,
    "user_permissions": {},
    "roles": {},
}


def _roles_for(user):
    if user == "Guest":
        return ["Guest"]
    if user == "Administrator":
        return ["Administrator"]
    # frappe.permissions.get_roles adds All and Guest for every signed-in user.
    assigned = list(STATE["roles"].get(user, []))
    return assigned + ["All", "Guest"]


TABLES = {
    "Item Barcode": [
        {"name": "BC-ROW-SECRET", "parent": "SECRET-ITEM", "barcode": "BC-SECRET", "posa_uom": "Nos"},
        {"name": "BC-ROW-ALLOWED", "parent": "ALLOWED-ITEM", "barcode": "BC-ALLOWED", "posa_uom": "Nos"},
        {"name": "BC-ROW-DISABLED", "parent": "DISABLED-ITEM", "barcode": "BC-DISABLED", "posa_uom": "Nos"},
        {"name": "BC-ROW-NOTSALE", "parent": "NOT-FOR-SALE", "barcode": "BC-NOTSALE", "posa_uom": "Nos"},
    ],
    "Item": [
        {
            "name": "SECRET-ITEM",
            "item_name": "Secret Item",
            "description": SECRET_DESC,
            "stock_uom": "Nos",
            "image": None,
            "is_stock_item": 1,
            "has_variants": 0,
            "variant_of": None,
            "item_group": SECRET_GROUP,
            "has_batch_no": 0,
            "has_serial_no": 0,
            "disabled": 0,
            "is_sales_item": 1,
            "is_fixed_asset": 0,
            "owner": "Administrator",
        },
        {
            "name": "ALLOWED-ITEM",
            "item_name": "Allowed Item",
            "description": ALLOWED_DESC,
            "stock_uom": "Nos",
            "image": None,
            "is_stock_item": 1,
            "has_variants": 0,
            "variant_of": None,
            "item_group": ALLOWED_GROUP,
            "has_batch_no": 0,
            "has_serial_no": 0,
            "disabled": 0,
            "is_sales_item": 1,
            "is_fixed_asset": 0,
            "owner": "Administrator",
        },
        {
            "name": "DISABLED-ITEM",
            "item_name": "Disabled Item",
            "description": DISABLED_DESC,
            "stock_uom": "Nos",
            "image": None,
            "is_stock_item": 1,
            "has_variants": 0,
            "variant_of": None,
            "item_group": SECRET_GROUP,
            "has_batch_no": 0,
            "has_serial_no": 0,
            "disabled": 1,
            "is_sales_item": 1,
            "is_fixed_asset": 0,
            "owner": "Administrator",
        },
        {
            "name": "NOT-FOR-SALE",
            "item_name": "Not For Sale",
            "description": NOTSALE_DESC,
            "stock_uom": "Nos",
            "image": None,
            "is_stock_item": 1,
            "has_variants": 0,
            "variant_of": None,
            "item_group": SECRET_GROUP,
            "has_batch_no": 0,
            "has_serial_no": 0,
            "disabled": 0,
            "is_sales_item": 0,
            "is_fixed_asset": 0,
            "owner": "Administrator",
        },
    ],
    "Item Price": [
        {"name": "IP-SEC-BUY", "item_code": "SECRET-ITEM", "price_list": "Standard Buying", "price_list_rate": BUYING_SECRET, "currency": "USD"},
        {"name": "IP-ALL-BUY", "item_code": "ALLOWED-ITEM", "price_list": "Standard Buying", "price_list_rate": BUYING_ALLOWED, "currency": "USD"},
        {"name": "IP-DIS-BUY", "item_code": "DISABLED-ITEM", "price_list": "Standard Buying", "price_list_rate": BUYING_SECRET, "currency": "USD"},
        {"name": "IP-NFS-BUY", "item_code": "NOT-FOR-SALE", "price_list": "Standard Buying", "price_list_rate": BUYING_SECRET, "currency": "USD"},
        {"name": "IP-SEC-SELL", "item_code": "SECRET-ITEM", "price_list": "Standard Selling", "price_list_rate": SELL_STD_SECRET, "currency": "USD"},
        {"name": "IP-ALL-SELL", "item_code": "ALLOWED-ITEM", "price_list": "Standard Selling", "price_list_rate": SELL_STD_ALLOWED, "currency": "USD"},
        {"name": "IP-DIS-SELL", "item_code": "DISABLED-ITEM", "price_list": "Standard Selling", "price_list_rate": SELL_DISABLED, "currency": "USD"},
        {"name": "IP-NFS-SELL", "item_code": "NOT-FOR-SALE", "price_list": "Standard Selling", "price_list_rate": SELL_NOTSALE, "currency": "USD"},
        {"name": "IP-SEC-STORE", "item_code": "SECRET-ITEM", "price_list": "Store Selling", "price_list_rate": SELL_STORE_SECRET, "currency": "USD"},
        {"name": "IP-ALL-STORE", "item_code": "ALLOWED-ITEM", "price_list": "Store Selling", "price_list_rate": SELL_STORE_ALLOWED, "currency": "USD"},
    ],
    "Price List": [
        {"name": "Standard Buying", "price_list_name": "Standard Buying", "enabled": 1, "buying": 1, "selling": 0, "currency": "USD"},
        {"name": "Standard Selling", "price_list_name": "Standard Selling", "enabled": 1, "buying": 0, "selling": 1, "currency": "USD"},
        {"name": "Store Selling", "price_list_name": "Store Selling", "enabled": 1, "buying": 0, "selling": 1, "currency": "USD"},
    ],
}

META = {
    "Item Barcode": {
        "name": "Item Barcode",
        "istable": 1,
        "permissions": [],
        "link_fields": [{"fieldname": "parent", "options": "Item", "ignore_user_permissions": 0}],
    },
    "Item": {
        "name": "Item",
        "istable": 0,
        "permissions": ITEM_PERMISSIONS,
        "link_fields": [{"fieldname": "item_group", "options": "Item Group", "ignore_user_permissions": 0}],
    },
    "Item Price": {
        "name": "Item Price",
        "istable": 0,
        "permissions": ITEM_PRICE_PERMISSIONS,
        "link_fields": [
            {"fieldname": "item_code", "options": "Item", "ignore_user_permissions": 0},
            {"fieldname": "price_list", "options": "Price List", "ignore_user_permissions": 0},
        ],
    },
    "Price List": {
        "name": "Price List",
        "istable": 0,
        "permissions": PRICE_LIST_PERMISSIONS,
        "link_fields": [],
    },
}


def _meta(doctype):
    meta = META.get(doctype)
    if not meta:
        meta = {"name": doctype, "istable": 0, "permissions": [], "link_fields": []}
    return _dict(
        name=meta["name"],
        istable=meta["istable"],
        permissions=[_dict(p) for p in meta["permissions"]],
        link_fields=list(meta["link_fields"]),
    )


def _get_link_fields(meta):
    return [_dict(df) for df in meta.link_fields]


def _is_table(doctype):
    return bool(_meta(doctype).istable)


def _role_permissions(doctype, user=None):
    user = user or STATE["user"]
    if user == "Administrator":
        return _dict(read=1, select=1, write=1)
    roles = set(_roles_for(user))
    perms = _dict(read=0, select=0, write=0)
    for perm in _meta(doctype).permissions:
        if perm.role in roles and int(perm.get("permlevel") or 0) == 0:
            for ptype in ("read", "select", "write"):
                if perm.get(ptype):
                    perms[ptype] = 1
    return perms


def _allowed_docs(rules, for_doctype):
    allowed = []
    for doc in rules:
        applicable = doc.get("applicable_for")
        if not applicable or applicable == for_doctype:
            allowed.append(doc.get("doc"))
    return allowed


def _user_permissions(user):
    return STATE["user_permissions"].get(user) or {}


def _has_user_permission(doc, user):
    rules = _user_permissions(user)
    if not rules:
        return True
    doctype = doc.get("doctype")
    docname = doc.get("name")
    if doctype in rules:
        allowed = _allowed_docs(rules.get(doctype) or [], doctype)
        if allowed and docname not in allowed:
            return False
    meta = _meta(doctype)
    for field in _get_link_fields(meta):
        if field.get("ignore_user_permissions"):
            continue
        linked = field.options
        if linked not in rules:
            continue
        value = doc.get(field.fieldname)
        if not value:
            continue
        allowed = _allowed_docs(rules.get(linked) or [], doctype)
        if allowed and value not in allowed:
            return False
    return True


def _has_permission(doctype, ptype="read", doc=None, user=None, verbose=False, throw=False):
    user = user or STATE["user"]
    if not doctype and doc is not None:
        doctype = doc.get("doctype") if not isinstance(doc, str) else None
    if _is_table(doctype):
        return True
    if user == "Administrator":
        return True
    if isinstance(doc, str):
        doc = _load_doc(doctype, doc)
    if doc is not None and not isinstance(doc, str):
        if doc.get("doctype") is None:
            doc.doctype = doctype
        perms = _role_permissions(doc.get("doctype") or doctype, user)
        if not _has_user_permission(doc, user) and (doc.get("owner") or "").lower() != user.lower():
            perms = _dict(read=0, select=0, write=0)
        allowed = bool(perms.get(ptype))
    else:
        allowed = bool(_role_permissions(doctype, user).get(ptype))
    if throw and not allowed:
        raise PermissionError(doctype)
    return allowed


def _load_doc(doctype, name):
    for row in TABLES.get(doctype, []):
        if row.get("name") == name:
            doc = Doc(doctype, row)
            return doc
    raise PermissionError("missing {0} {1}".format(doctype, name))


class Doc(object):
    def __init__(self, doctype, data):
        self.doctype = doctype
        self.flags = _dict()
        self._data = dict(data)
        for key, value in data.items():
            setattr(self, key, value)
        if not getattr(self, "name", None):
            self.name = data.get("name")

    def get(self, key, default=None):
        if key == "doctype":
            return self.doctype
        return getattr(self, key, self._data.get(key, default))

    def get_all_children(self):
        return []

    def has_permission(self, permtype="read", verbose=False):
        if self.flags.get("ignore_permissions"):
            return True
        return _has_permission(self.doctype, permtype, doc=self)

    def as_dict(self):
        data = dict(self._data)
        data["doctype"] = self.doctype
        return _dict(data)


def _row_matches(row, filters):
    if not filters:
        return True
    if isinstance(filters, dict):
        conditions = [filters]
    elif isinstance(filters, (list, tuple)):
        conditions = list(filters)
    else:
        return row.get("name") == filters

    for condition in conditions:
        if isinstance(condition, dict):
            for key, expected in condition.items():
                if not _value_matches(row.get(key), expected):
                    return False
        elif isinstance(condition, (list, tuple)) and len(condition) == 3:
            field, operator, expected = condition
            if not _value_matches(row.get(field), expected, operator):
                return False
        elif isinstance(condition, (list, tuple)) and len(condition) == 4:
            _doctype, field, operator, expected = condition
            if not _value_matches(row.get(field), expected, operator):
                return False
        else:
            return False
    return True


def _value_matches(actual, expected, operator="="):
    operator = (operator or "=").lower()
    if operator in ("=", "=="):
        if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
            return actual in expected[1]
        return actual == expected
    if operator == "in":
        return actual in (expected or [])
    if operator == "!=":
        return actual != expected
    return actual == expected


def _project(row, fields):
    if not fields or fields == "*":
        return _dict(row)
    if isinstance(fields, str):
        fields = [fields]
    projected = _dict()
    for field in fields:
        name = field
        alias = field
        if " as " in field.lower():
            left, right = field.split(" as " if " as " in field else " AS ")
            name = left.strip()
            alias = right.strip()
        projected[alias] = row.get(name)
    return projected


def _query(doctype, fields=None, filters=None, ignore_permissions=False, user=None):
    user = user or STATE["user"]
    if doctype == "Item Barcode":
        STATE["barcode_reads"] += 1
    if doctype == "Item Price":
        STATE["item_price_reads"] += 1

    # DatabaseQuery.execute permission gate. ignore_permissions skips it.
    if not ignore_permissions and not _has_permission(doctype, "select", user=user) and not _has_permission(doctype, "read", user=user):
        raise PermissionError(doctype)

    rows = []
    for row in TABLES.get(doctype, []):
        if not _row_matches(row, filters):
            continue
        if not ignore_permissions and not _is_table(doctype):
            doc = Doc(doctype, row)
            if not _has_permission(doctype, "read", doc=doc, user=user) and not _has_permission(doctype, "select", doc=doc, user=user):
                continue
        rows.append(dict(row))

    if doctype == "Item Barcode" and STATE["swap_barcode_parent_after_first_read"] and STATE["barcode_reads"] >= 2:
        for row in rows:
            row["parent"] = "SECRET-ITEM"
    if doctype == "Item Price" and STATE["swap_price_on_second_read"] and STATE["item_price_reads"] >= 2:
        for row in rows:
            row["price_list_rate"] = BUYING_SECRET
            row["item_code"] = "SECRET-ITEM"

    return [_project(row, fields) for row in rows]


def _get_list(doctype, *args, **kwargs):
    fields = kwargs.get("fields")
    filters = kwargs.get("filters")
    if args:
        if fields is None and len(args) >= 1:
            fields = args[0]
        if filters is None and len(args) >= 2:
            filters = args[1]
    ignore_permissions = bool(kwargs.get("ignore_permissions"))
    user = kwargs.get("user") or STATE["user"]
    return _query(doctype, fields=fields, filters=filters, ignore_permissions=ignore_permissions, user=user)


def _get_all(doctype, *args, **kwargs):
    # frappe.get_all always sets ignore_permissions before calling get_list.
    kwargs["ignore_permissions"] = True
    if "limit_page_length" not in kwargs:
        kwargs["limit_page_length"] = 0
    return _get_list(doctype, *args, **kwargs)


def _get_value(doctype, filters=None, fieldname="name", ignore=None, as_dict=False, **kwargs):
    # frappe.db.get_value does not check permissions.
    if isinstance(fieldname, (list, tuple)):
        fields = list(fieldname)
    elif fieldname in (None, "*"):
        fields = None
    else:
        fields = [fieldname]
    rows = _query(doctype, fields=fields if fields else None, filters=filters, ignore_permissions=True)
    if not rows:
        return None
    row = rows[0]
    if as_dict or fieldname == "*":
        return row
    if isinstance(fieldname, (list, tuple)):
        return tuple(row.get(field) for field in fieldname)
    return row.get(fieldname)


def _sql(query, values=None, as_dict=0, **kwargs):
    normalized = " ".join(query.split())
    lower = normalized.lower()
    if lower.startswith(("insert", "update", "delete", "replace")):
        STATE["writes"].append(normalized)
        return []
    if "from `tabitem`" in lower or "from tabitem" in lower:
        if "tabitem price" in lower or "tabitem barcode" in lower:
            return []
        rows = []
        for item in TABLES["Item"]:
            if "disabled = 0" in lower and item.get("disabled"):
                continue
            if "is_sales_item = 1" in lower and not item.get("is_sales_item"):
                continue
            if "is_fixed_asset = 0" in lower and item.get("is_fixed_asset"):
                continue
            if "name = '" in lower or 'name = "' in lower:
                if "name = '{0}'".format(item["name"]).lower() not in lower and 'name = "{0}"'.format(item["name"]).lower() not in lower:
                    continue
            rows.append(_dict(
                item_code=item["name"],
                item_name=item["item_name"],
                description=item["description"],
                stock_uom=item["stock_uom"],
                image=item["image"],
                is_stock_item=item["is_stock_item"],
                has_variants=item["has_variants"],
                variant_of=item["variant_of"],
                item_group=item["item_group"],
                idx=0,
                has_batch_no=item["has_batch_no"],
                has_serial_no=item["has_serial_no"],
                name=item["name"],
                disabled=item["disabled"],
                is_sales_item=item["is_sales_item"],
            ))
        return rows
    return []


def _exists(doctype, name=None, **kwargs):
    if isinstance(doctype, dict):
        filters = {key: value for key, value in doctype.items() if key != "doctype"}
        return bool(_query(doctype.get("doctype"), filters=filters, ignore_permissions=True))
    if isinstance(name, dict):
        return bool(_query(doctype, filters=name, ignore_permissions=True))
    if name:
        return bool(_query(doctype, filters={"name": name}, ignore_permissions=True))
    return bool(TABLES.get(doctype))


def _throw(msg, exc=None):
    raise (exc or ValidationError)(str(msg))


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def innerfn(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn

    return innerfn


def _is_whitelisted(method):
    is_guest = STATE["user"] == "Guest"
    if method not in frappe.whitelisted or (is_guest and method not in frappe.guest_methods):
        _throw("Not permitted", PermissionError)


def _get_newargs(fn, kwargs):
    import inspect
    spec = inspect.getfullargspec(fn)
    fnargs = spec.args
    varkw = spec.varkw
    newargs = {}
    for key in kwargs:
        if key in fnargs or varkw:
            newargs[key] = kwargs.get(key)
    newargs.pop("ignore_permissions", None)
    newargs.pop("flags", None)
    return newargs


def _call(fn, *args, **kwargs):
    if isinstance(fn, str):
        fn = _resolve(fn)
    return fn(*args, **_get_newargs(fn, kwargs))


def _resolve(method_string):
    module_name, func_name = method_string.rsplit(".", 1)
    module = __import__(module_name, fromlist=[func_name])
    return getattr(module, func_name)


def _install_stubs():
    global frappe
    frappe = types.ModuleType("frappe")
    frappe.whitelisted = []
    frappe.guest_methods = []
    frappe.allowed_http_methods_for_whitelisted_func = {}
    frappe.whitelist = _whitelist
    frappe.get_all = _get_all
    frappe.get_list = _get_list
    frappe.get_value = _get_value
    frappe.get_doc = lambda doctype, name=None, **kwargs: _load_doc(doctype, name)
    frappe.has_permission = _has_permission
    frappe.throw = _throw
    frappe._ = lambda text, *args, **kwargs: text
    frappe.PermissionError = PermissionError
    frappe.ValidationError = ValidationError
    frappe._dict = _dict
    frappe.session = _dict(user="Guest")
    frappe.flags = _dict()
    frappe.local = _dict(form_dict=_dict(), role_permissions={})
    frappe.publish_realtime = lambda *args, **kwargs: None
    frappe.get_roles = _roles_for
    frappe.get_meta = _meta
    frappe.is_table = _is_table
    frappe.call = _call

    database = types.ModuleType("frappe.database")
    frappe.db = database
    database.get_all = _get_all
    database.get_list = _get_list
    database.get_value = _get_value
    database.sql = _sql
    database.exists = _exists
    database.set_value = lambda *args, **kwargs: STATE["writes"].append(("set_value", args, kwargs))

    utils = types.ModuleType("frappe.utils")
    utils.getdate = lambda value=None: value
    utils.now_datetime = lambda: "2021-03-07 00:00:00"
    utils.nowdate = lambda: "2021-03-07"
    utils.get_datetime_str = lambda value=None: str(value or "")
    utils.flt = lambda value, precision=None: 0.0 if value in (None, "") else float(value)
    utils.cint = lambda value: int(value or 0)

    def _enqueue(*args, **kwargs):
        STATE["writes"].append(("enqueue", args, kwargs))

    jobs = types.ModuleType("frappe.utils.background_jobs")
    jobs.enqueue = _enqueue
    utils.background_jobs = jobs

    model = types.ModuleType("frappe.model")
    document = types.ModuleType("frappe.model.document")
    document.Document = Doc

    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *args, **kwargs: None
    details = types.ModuleType("erpnext.stock.get_item_details")
    details.get_item_details = lambda *args, **kwargs: {}
    stock = types.ModuleType("erpnext.stock")
    accounts = types.ModuleType("erpnext.accounts")
    erpnext = types.ModuleType("erpnext")

    sys.modules["frappe"] = frappe
    sys.modules["frappe.database"] = database
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.utils.background_jobs"] = jobs
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.accounts"] = accounts
    sys.modules["erpnext.accounts.party"] = party
    sys.modules["erpnext.stock"] = stock
    sys.modules["erpnext.stock.get_item_details"] = details
    frappe.utils = utils
    frappe.model = model
    return frappe


frappe = _install_stubs()

# Import the product module only after the Frappe stand-in is installed.
from posawesome.posawesome.api import posapp  # noqa: E402


def _sync_session():
    frappe.session.user = STATE["user"]


def dispatch(method, args):
    """Walk the v13 /api/method path: set cmd, reject guests, drop unknown args, call."""
    _sync_session()
    form = _dict(cmd=method)
    form.update(args)
    frappe.local.form_dict = form
    # frappe/api.py sets cmd from /api/method/{methodname} then handler.execute_cmd.
    fn = _resolve(method)
    _is_whitelisted(fn)
    allowed = frappe.allowed_http_methods_for_whitelisted_func[fn]
    if STATE["http_method"] not in allowed:
        raise PermissionError("method")
    return _call(fn, **form)


def _reset_runtime():
    STATE["writes"] = []
    STATE["barcode_reads"] = 0
    STATE["item_price_reads"] = 0
    STATE["swap_barcode_parent_after_first_read"] = False
    STATE["swap_price_on_second_read"] = False
    STATE["http_method"] = "POST"


def _login(user, roles, user_permissions=None):
    _reset_runtime()
    STATE["user"] = user
    STATE["roles"][user] = list(roles)
    STATE["user_permissions"][user] = user_permissions or {}
    _sync_session()


def _call_barcode(price_list, barcode, currency="USD"):
    try:
        return dispatch(
            "posawesome.posawesome.api.posapp.get_items_from_barcode",
            {"selling_price_list": price_list, "currency": currency, "barcode": barcode},
        )
    except PermissionError:
        return None


def _call_get_items(price_list, currency="USD"):
    profile = json.dumps({
        "selling_price_list": price_list,
        "currency": currency,
        "item_groups": [],
    })
    try:
        return dispatch(
            "posawesome.posawesome.api.posapp.get_items",
            {"pos_profile": profile},
        )
    except PermissionError:
        return None


def _blob(result):
    return json.dumps(result, default=str, sort_keys=True)


def _assert_hidden(result, *needles):
    assert not STATE["writes"], STATE["writes"]
    if result in ("", None, [], {}):
        return
    blob = _blob(result)
    for needle in needles:
        assert str(needle) not in blob, blob


def _assert_match(result, item_code, rate, description):
    assert not STATE["writes"], STATE["writes"]
    assert isinstance(result, dict), result
    assert result.get("item_code") == item_code
    assert result.get("rate") == rate
    assert result.get("description") == description
    assert result.get("item_code") != "SECRET-ITEM" or item_code == "SECRET-ITEM"


@pytest.fixture(autouse=True)
def _clean_state():
    _reset_runtime()
    STATE["user"] = "Guest"
    _sync_session()
    yield
    _reset_runtime()


def test_guest_is_rejected_before_barcode_lookup():
    STATE["user"] = "Guest"
    _sync_session()
    with pytest.raises(PermissionError):
        dispatch(
            "posawesome.posawesome.api.posapp.get_items_from_barcode",
            {"selling_price_list": "Standard Buying", "currency": "USD", "barcode": "BC-SECRET"},
        )
    assert STATE["barcode_reads"] == 0
    assert not STATE["writes"]


def test_signed_in_user_without_page_role_cannot_read_buying_rate():
    """Role All can sign in. It is not on the POS page, and it has no Item read or Item Price read."""
    _login("outsider@example.com", [])
    assert not (set(_roles_for("outsider@example.com")) & POS_PAGE_ROLES)
    result = _call_barcode("Standard Buying", "BC-SECRET")
    _assert_hidden(result, BUYING_SECRET, SELL_STD_SECRET, SECRET_DESC, SECRET_GROUP, "SECRET-ITEM")


def test_sales_user_with_item_read_cannot_read_selling_or_buying_rate():
    """Sales User may open Items and the POS page, and still has no Item Price read."""
    _login("sales.user@example.com", ["Sales User"])
    selling = _call_barcode("Standard Selling", "BC-SECRET")
    _assert_hidden(selling, SELL_STD_SECRET, BUYING_SECRET, SECRET_DESC, "SECRET-ITEM")
    _reset_runtime()
    buying = _call_barcode("Standard Buying", "BC-SECRET")
    _assert_hidden(buying, BUYING_SECRET, SELL_STD_SECRET, SECRET_DESC, "SECRET-ITEM")


def test_price_reader_cannot_read_buying_list_or_unsalable_items():
    _login("cashier@example.com", ["Sales User", "Sales Master Manager"])
    buying = _call_barcode("Standard Buying", "BC-SECRET")
    _assert_hidden(buying, BUYING_SECRET, BUYING_ALLOWED)

    _reset_runtime()
    disabled = _call_barcode("Standard Selling", "BC-DISABLED")
    _assert_hidden(disabled, DISABLED_DESC, SELL_DISABLED, "DISABLED-ITEM")

    _reset_runtime()
    not_for_sale = _call_barcode("Standard Selling", "BC-NOTSALE")
    _assert_hidden(not_for_sale, NOTSALE_DESC, SELL_NOTSALE, "NOT-FOR-SALE")


def test_authorized_caller_receives_only_the_selling_rate_for_the_scanned_item():
    _login("cashier@example.com", ["Sales User", "Sales Master Manager"])
    result = _call_barcode("Standard Selling", "BC-ALLOWED")
    _assert_match(result, "ALLOWED-ITEM", SELL_STD_ALLOWED, ALLOWED_DESC)
    assert SECRET_DESC not in _blob(result)
    assert str(BUYING_ALLOWED) not in _blob(result)
    assert str(SELL_STD_SECRET) not in _blob(result)


def test_user_permission_does_not_authorize_a_different_item_or_price_list():
    _login(
        "limited.master@example.com",
        ["Sales User", "Sales Master Manager"],
        {
            "Item": [{"doc": "ALLOWED-ITEM"}],
            "Price List": [{"doc": "Store Selling"}],
        },
    )
    other_item = _call_barcode("Store Selling", "BC-SECRET")
    _assert_hidden(other_item, SECRET_DESC, SELL_STORE_SECRET, BUYING_SECRET, "SECRET-ITEM")

    _reset_runtime()
    other_list = _call_barcode("Standard Selling", "BC-ALLOWED")
    _assert_hidden(other_list, SELL_STD_ALLOWED, BUYING_ALLOWED, ALLOWED_DESC)

    _reset_runtime()
    allowed = _call_barcode("Store Selling", "BC-ALLOWED")
    _assert_match(allowed, "ALLOWED-ITEM", SELL_STORE_ALLOWED, ALLOWED_DESC)


def test_second_lookup_cannot_swap_the_authorized_item_or_rate():
    """A check against one row must not be followed by a second lookup that returns another row."""
    _login(
        "limited.master@example.com",
        ["Sales User", "Sales Master Manager"],
        {
            "Item": [{"doc": "ALLOWED-ITEM"}],
            "Price List": [{"doc": "Store Selling"}],
        },
    )
    STATE["swap_barcode_parent_after_first_read"] = True
    STATE["swap_price_on_second_read"] = True
    result = _call_barcode("Store Selling", "BC-ALLOWED")
    _assert_match(result, "ALLOWED-ITEM", SELL_STORE_ALLOWED, ALLOWED_DESC)
    assert "SECRET-ITEM" not in _blob(result)
    assert str(BUYING_SECRET) not in _blob(result)


def test_unknown_barcode_returns_no_item():
    _login("cashier@example.com", ["Sales User", "Sales Master Manager"])
    result = _call_barcode("Standard Selling", "BC-DOES-NOT-EXIST")
    assert result in ("", None)


def test_get_items_shares_the_price_list_permission_skip():
    """get_items takes the price list from caller-supplied JSON and reads Item Price with get_all."""
    _login("outsider@example.com", [])
    outsider = _call_get_items("Standard Buying")
    _assert_hidden(outsider, BUYING_SECRET, BUYING_ALLOWED, SELL_STD_SECRET, SELL_STD_ALLOWED)

    _login("cashier@example.com", ["Sales User", "Sales Master Manager"])
    buying = _call_get_items("Standard Buying")
    _assert_hidden(buying, BUYING_SECRET, BUYING_ALLOWED)

    selling = _call_get_items("Standard Selling")
    assert isinstance(selling, list) and selling
    codes = {row.get("item_code") for row in selling}
    assert "ALLOWED-ITEM" in codes
    assert "SECRET-ITEM" in codes
    assert "DISABLED-ITEM" not in codes
    assert "NOT-FOR-SALE" not in codes
    rates = {row.get("item_code"): row.get("rate") for row in selling}
    assert rates["ALLOWED-ITEM"] == SELL_STD_ALLOWED
    assert rates["SECRET-ITEM"] == SELL_STD_SECRET

    _login(
        "limited.master@example.com",
        ["Sales User", "Sales Master Manager"],
        {
            "Item": [{"doc": "ALLOWED-ITEM"}],
            "Price List": [{"doc": "Store Selling"}],
        },
    )
    limited = _call_get_items("Store Selling")
    _assert_hidden(limited, SECRET_DESC, SELL_STORE_SECRET, BUYING_SECRET, "SECRET-ITEM")
    if limited:
        assert any(row.get("item_code") == "ALLOWED-ITEM" and row.get("rate") == SELL_STORE_ALLOWED for row in limited)

    other_list = _call_get_items("Standard Selling")
    _assert_hidden(other_list, SELL_STD_ALLOWED, SELL_STD_SECRET, BUYING_ALLOWED)
