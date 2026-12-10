# -*- coding: utf-8 -*-
"""Stand-in for the Frappe and ERPNext calls POS Awesome makes.

Built from the sources this app declares support for (ERPNext 12 and 13),
pinned to the version-13 and version-12 commits on 2021-03-07 / 2021-03-05:

- frappe ae360132bced0827fdde13db1a7af37cda9ba177 (version-13)
- frappe 57e3c88940544fd60866810387d768d716aed88c (version-12)
- erpnext 48b0f0da96d7ed70bbbd03299fa768c9b483ff0f (version-13)

The behaviors copied here are the ones that decide whether a signed-in
caller can run the item queries and how many rows those queries return.
"""

from __future__ import unicode_literals

import re
import sys
import types


class ValidationError(Exception):
    pass


class PermissionError(Exception):
    pass


class TooManyRequestsError(Exception):
    pass


class _dict(dict):
    """Attribute access for rows returned as_dict, matching frappe._dict use."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def __setattr__(self, name, value):
        self[name] = value


class SimpleDoc(object):
    def __init__(self, doctype, name):
        self.doctype = doctype
        self.name = name
        self.flags = _dict()

    def as_dict(self):
        return _dict({"doctype": self.doctype, "name": self.name})

    def submit(self):
        RUNTIME.submit_log.append((self.doctype, self.name))
        return None


class Runtime(object):
    def __init__(self):
        self.whitelisted = []
        self.guest_methods = []
        self.xss_safe_methods = []
        self.allowed_http_methods = {}
        self.session_user = "cashier@example.com"
        self.has_permission_result = True
        self.permission_checks = []
        self.sql_log = []
        self.get_all_log = []
        self.get_list_log = []
        self.get_value_log = []
        self.get_doc_log = []
        self.submit_log = []
        self.catalog = []
        self.invoices = []

    def reset_logs(self):
        self.sql_log = []
        self.get_all_log = []
        self.get_list_log = []
        self.get_value_log = []
        self.get_doc_log = []
        self.submit_log = []
        self.permission_checks = []

    def set_catalog(self, size):
        rows = []
        for i in range(size):
            rows.append(_dict({
                "item_code": "ITEM-{0}".format(i),
                "item_name": "Item {0}".format(i),
                "description": "desc",
                "stock_uom": "Nos",
                "image": None,
                "is_stock_item": 1,
                "has_variants": 0,
                "variant_of": None,
                "item_group": "Products",
                "idx": i,
                "has_batch_no": 0,
                "has_serial_no": 0,
            }))
        self.catalog = rows

    def set_invoices(self, drafts, submitted, company="Wind Power LLC", shift="SHIFT-1", printed=0):
        rows = []
        for i in range(printed):
            rows.append(_dict({
                "name": "PRINTED-{0}".format(i),
                "docstatus": 0,
                "posa_is_printed": 1,
                "posa_pos_opening_shift": shift,
                "company": company,
            }))
        for i in range(drafts):
            rows.append(_dict({
                "name": "DRAFT-{0}".format(i),
                "docstatus": 0,
                "posa_is_printed": 0,
                "posa_pos_opening_shift": shift,
                "company": company,
            }))
        for i in range(submitted):
            rows.append(_dict({
                "name": "SINV-{0}".format(i),
                "docstatus": 1,
                "posa_is_printed": 0,
                "posa_pos_opening_shift": shift,
                "company": company,
            }))
        self.invoices = rows


RUNTIME = Runtime()


def _limit_of(query):
    """Return the row cap written into SQL, or None when the statement has no LIMIT.

    Mirrors DatabaseQuery.add_limit: a missing or falsy page length adds no
    LIMIT clause (frappe/model/db_query.py add_limit, v13 and v12).
    """
    match = re.search(r"limit\s+(\d+)\s*,\s*(\d+)", query, flags=re.IGNORECASE)
    if match:
        return int(match.group(2))
    match = re.search(r"limit\s+(\d+)\s+offset\s+\d+", query, flags=re.IGNORECASE)
    if match:
        return int(match.group(1))
    match = re.search(r"limit\s+(\d+)\b", query, flags=re.IGNORECASE)
    if match:
        return int(match.group(1))
    return None


def _effective_page_length(limit_page_length):
    """frappe.get_all sets a missing limit to 0, and DatabaseQuery drops falsy limits."""
    if not limit_page_length:
        return None
    return int(limit_page_length)


def _like(value, pattern):
    expression = "^" + re.escape(pattern).replace("%", ".*").replace("_", ".") + "$"
    return re.match(expression, "" if value is None else str(value)) is not None


def _matches(row, filters):
    if not filters:
        return True
    for key, expected in filters.items():
        actual = row.get(key)
        if isinstance(expected, (list, tuple)) and expected and expected[0] == "like":
            if not _like(actual, expected[1]):
                return False
        elif actual != expected:
            return False
    return True


def sql(query, values=(), as_dict=0, *args, **kwargs):
    """Execute the statement as written and fetch every returned row.

    frappe/database/database.py Database.sql runs cursor.execute on the query
    it is given and then fetchall(). It does not add a page size.
    """
    RUNTIME.sql_log.append((query, values))
    lowered = query.lower()
    if "`tabitem`" in lowered and "is_sales_item" in lowered:
        rows = list(RUNTIME.catalog)
        limit = _limit_of(query)
        if limit is not None:
            rows = rows[:limit]
        return rows
    if "qty_after_transaction" in lowered:
        return [_dict({"qty_after_transaction": 5})]
    if "group by batch_no" in lowered:
        return []
    if "`tabsales invoice`" in lowered or "tabsales invoice" in lowered:
        rows = [row for row in RUNTIME.invoices if row.get("docstatus") == 1]
        if values not in ((), None, []):
            shift = values[0] if isinstance(values, (list, tuple)) else values
            rows = [row for row in rows if row.get("posa_pos_opening_shift") == shift]
        limit = _limit_of(query)
        if limit is not None:
            rows = rows[:limit]
        return [_dict({"name": row.get("name")}) for row in rows]
    return []


def get_all(doctype, *args, **kwargs):
    """frappe.get_all: ignore permissions, and unlimited when limit_page_length is omitted.

    v13 frappe/__init__.py get_all and v12 frappe/__init__.py get_all both set
    limit_page_length to 0 when the caller does not pass one. DatabaseQuery
    then adds no LIMIT.
    """
    kwargs = dict(kwargs)
    kwargs["ignore_permissions"] = True
    if "limit_page_length" not in kwargs:
        kwargs["limit_page_length"] = 0
    limit = _effective_page_length(kwargs.get("limit_page_length"))
    RUNTIME.get_all_log.append((doctype, kwargs, limit))
    return _rows_for(doctype, kwargs.get("filters"), limit)


def get_list(doctype, *args, **kwargs):
    """frappe.get_list checks select/read permission, then applies the same limit rule."""
    RUNTIME.permission_checks.append((doctype, "read"))
    if not RUNTIME.has_permission_result:
        raise PermissionError(doctype)
    kwargs = dict(kwargs)
    limit = _effective_page_length(kwargs.get("limit_page_length"))
    RUNTIME.get_list_log.append((doctype, kwargs, limit))
    return _rows_for(doctype, kwargs.get("filters"), limit)


def _rows_for(doctype, filters, limit):
    if doctype == "Item":
        rows = list(RUNTIME.catalog)
    elif doctype == "Sales Invoice":
        rows = [row for row in RUNTIME.invoices if _matches(row, filters)]
    else:
        rows = []
    if limit is not None:
        rows = rows[:limit]
    return rows


def get_value(doctype, filters=None, fieldname="name", *args, **kwargs):
    RUNTIME.get_value_log.append((doctype, filters, fieldname))
    if doctype == "Item" and fieldname == ["has_batch_no", "has_serial_no"]:
        return (0, 0)
    return None


def get_doc(doctype, name=None, *args, **kwargs):
    if isinstance(doctype, dict):
        name = doctype.get("name")
        doctype = doctype.get("doctype")
    RUNTIME.get_doc_log.append((doctype, name))
    return SimpleDoc(doctype, name)


def has_permission(doctype=None, ptype="read", *args, **kwargs):
    RUNTIME.permission_checks.append((doctype, ptype))
    return RUNTIME.has_permission_result


def throw(msg, exc=ValidationError, *args, **kwargs):
    raise exc(msg)


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    """Same registration rules as frappe.whitelist (v13 frappe/__init__.py)."""
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def inner(fn):
        RUNTIME.whitelisted.append(fn)
        RUNTIME.allowed_http_methods[fn] = methods
        if allow_guest:
            RUNTIME.guest_methods.append(fn)
            if xss_safe:
                RUNTIME.xss_safe_methods.append(fn)
        return fn

    return inner


def _ (message):
    return message


def install():
    """Register stub modules so posawesome can be imported without a bench site."""
    RUNTIME.whitelisted = []
    RUNTIME.guest_methods = []
    RUNTIME.allowed_http_methods = {}

    frappe = types.ModuleType("frappe")
    frappe.whitelist = whitelist
    frappe._ = _
    frappe._dict = _dict
    frappe.throw = throw
    frappe.ValidationError = ValidationError
    frappe.PermissionError = PermissionError
    frappe.TooManyRequestsError = TooManyRequestsError
    frappe.get_all = get_all
    frappe.get_list = get_list
    frappe.get_value = get_value
    frappe.get_doc = get_doc
    frappe.has_permission = has_permission
    frappe.generate_hash = lambda *a, **k: "session-hash"
    frappe.publish_realtime = lambda *a, **k: None
    frappe.flags = _dict()

    session = types.SimpleNamespace(user=RUNTIME.session_user)
    frappe.session = session

    database = types.ModuleType("frappe.database")
    db = types.SimpleNamespace(
        sql=sql,
        get_all=get_all,
        get_list=get_list,
        get_value=get_value,
    )
    frappe.db = db
    database.get_db = lambda *a, **k: db

    model = types.ModuleType("frappe.model")
    model.__path__ = []
    document = types.ModuleType("frappe.model.document")

    class Document(object):
        pass

    document.Document = Document
    model.document = document

    utils = types.ModuleType("frappe.utils")
    utils.__path__ = []
    utils.getdate = lambda *a, **k: "2021-03-07"
    utils.nowdate = lambda: "2021-03-07"
    utils.now_datetime = lambda: "2021-03-07 00:00:00"
    utils.get_datetime_str = lambda value=None: "2021-03-07 00:00:00"
    utils.flt = lambda value=0, precision=None: float(value or 0)
    utils.cint = lambda value=0: int(value or 0)
    utils.get_datetime = lambda value=None: value or "2021-03-07 00:00:00"

    frappe.bold = lambda text: text

    jobs = types.ModuleType("frappe.utils.background_jobs")
    jobs.enqueue = lambda *a, **k: None

    erpnext = types.ModuleType("erpnext")
    erpnext.__path__ = []
    accounts = types.ModuleType("erpnext.accounts")
    accounts.__path__ = []
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *a, **k: None
    stock = types.ModuleType("erpnext.stock")
    stock.__path__ = []
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *a, **k: None
    doctype = types.ModuleType("erpnext.stock.doctype")
    doctype.__path__ = []
    batch_pkg = types.ModuleType("erpnext.stock.doctype.batch")
    batch_pkg.__path__ = []
    batch_mod = types.ModuleType("erpnext.stock.doctype.batch.batch")
    batch_mod.get_batch_qty = _get_batch_qty

    controllers = types.ModuleType("erpnext.controllers")
    controllers.__path__ = []
    taxes = types.ModuleType("erpnext.controllers.taxes_and_totals")
    taxes.get_itemised_tax_breakup_data = lambda *a, **k: []

    modules = {
        "frappe": frappe,
        "frappe.database": database,
        "frappe.model": model,
        "frappe.model.document": document,
        "frappe.utils": utils,
        "frappe.utils.background_jobs": jobs,
        "erpnext": erpnext,
        "erpnext.accounts": accounts,
        "erpnext.accounts.party": party,
        "erpnext.stock": stock,
        "erpnext.stock.get_item_details": item_details,
        "erpnext.stock.doctype": doctype,
        "erpnext.stock.doctype.batch": batch_pkg,
        "erpnext.stock.doctype.batch.batch": batch_mod,
        "erpnext.controllers": controllers,
        "erpnext.controllers.taxes_and_totals": taxes,
    }
    for name, module in modules.items():
        sys.modules[name] = module
    return frappe


def _get_batch_qty(batch_no=None, warehouse=None, item_code=None, posting_date=None, posting_time=None):
    """erpnext/stock/doctype/batch/batch.py get_batch_qty at erpnext 48b0f0da.

    The item-detail path calls it with item_code and warehouse, which runs one
    Stock Ledger Entry aggregate per item.
    """
    import frappe

    out = 0
    if batch_no and warehouse:
        cond = ""
        if posting_date and posting_time:
            cond = " and timestamp(posting_date, posting_time) <= timestamp('{0}', '{1}')".format(
                posting_date, posting_time)
        out = float(frappe.db.sql(
            """select sum(actual_qty)
            from `tabStock Ledger Entry`
            where warehouse=%s and batch_no=%s {0}""".format(cond),
            (warehouse, batch_no))[0][0] or 0)

    if batch_no and not warehouse:
        out = frappe.db.sql(
            """select warehouse, sum(actual_qty) as qty
            from `tabStock Ledger Entry`
            where batch_no=%s
            group by warehouse""",
            batch_no, as_dict=1)

    if not batch_no and item_code and warehouse:
        out = frappe.db.sql(
            """select batch_no, sum(actual_qty) as qty
            from `tabStock Ledger Entry`
            where item_code = %s and warehouse=%s
            group by batch_no""",
            (item_code, warehouse), as_dict=1)

    return out


def bind_session():
    import frappe
    frappe.session.user = RUNTIME.session_user
