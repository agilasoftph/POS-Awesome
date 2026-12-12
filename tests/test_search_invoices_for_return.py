# -*- coding: utf-8 -*-
# These tests are the spec for search_invoices_for_return.
# They fail while a short or broad return search loads every matching
# submitted Sales Invoice, then loads each invoice in full.

from __future__ import unicode_literals

import ast
import inspect
import os
import re
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


# Frappe v12.15.0 and the version-13 commit shipped with this app both treat a
# falsy limit_page_length as "no SQL LIMIT" (DatabaseQuery.execute /
# add_limit). get_all defaults limit_page_length to 0, which takes that path.
# An empty Link equality does not match a blank value: the "=" branch
# substitutes the literal "''" when the value is falsy.
MAX_RESULTS = 20
MIN_SEARCH_LENGTH = 2
SUMMARY_FIELDS = ("name", "customer", "posting_date", "grand_total")
LINK_FIELDS = ("company", "return_against")
METHOD = "posawesome.posawesome.api.posapp.search_invoices_for_return"


def sql_like(actual, pattern):
    """SQL LIKE: '%' is any sequence and '_' is one character."""
    if actual is None:
        return False
    pattern = "" if pattern is None else str(pattern)
    regex = "^" + "".join(
        ".*" if char == "%" else "." if char == "_" else re.escape(char)
        for char in pattern
    ) + "$"
    return re.search(regex, str(actual), re.IGNORECASE) is not None


def values_equal(fieldname, actual, expected):
    if fieldname in LINK_FIELDS and not expected:
        return actual == "''"
    return actual == expected


class LoadedInvoice(object):
    """A Sales Invoice document with its child tables, as get_doc loads them."""

    def __init__(self, row):
        self._row = row
        for key, value in row.items():
            setattr(self, key, value)

    def as_dict(self):
        return dict(self._row)


class FrappeStub(object):
    """Records list and document loads using the Frappe 12/13 rules above."""

    def __init__(self):
        self.rows = []
        self.list_calls = []
        self.doc_loads = []
        self.sales_invoice_read = True
        self.PermissionError = type("PermissionError", (Exception,), {})
        self.ValidationError = type("ValidationError", (Exception,), {})
        self.session = types.SimpleNamespace(user="cashier@example.com")

    def reset_calls(self):
        self.list_calls = []
        self.doc_loads = []

    def whitelist(self, allow_guest=False, xss_safe=False, methods=None):
        def inner(fn):
            fn.whitelisted = True
            fn.allow_guest = allow_guest
            return fn
        return inner

    def _(self, message, *args, **kwargs):
        return message

    def throw(self, message, exc=None, title=None, is_minimizable=False, wide=False, as_list=False):
        raise (exc or self.ValidationError)(message)

    def has_permission(self, doctype, permtype="read", *args, **kwargs):
        if doctype == "Sales Invoice" and permtype == "read":
            return self.sales_invoice_read
        return True

    def get_all(self, doctype, *args, **kwargs):
        kwargs = dict(kwargs)
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return self.get_list(doctype, *args, **kwargs)

    def get_list(self, doctype, *args, **kwargs):
        filters = kwargs.get("filters") or {}
        limit = kwargs.get("limit_page_length", None)
        fields = kwargs.get("fields") or ["name"]
        ignore_permissions = kwargs.get("ignore_permissions", False)
        self.list_calls.append({
            "doctype": doctype,
            "filters": filters,
            "fields": fields,
            "limit_page_length": limit,
            "ignore_permissions": ignore_permissions,
        })
        if not ignore_permissions and not self.has_permission(doctype, "read"):
            raise self.PermissionError(doctype)

        matched = [
            row for row in self.rows
            if row.get("doctype") == doctype and self._matches(row, filters)
        ]
        order_field = str(kwargs.get("order_by") or "name").split()[0]
        matched.sort(key=lambda row: (str(row.get(order_field) or ""), row.get("name") or ""))
        if not limit:
            page = matched
        else:
            page = matched[:int(limit)]
        return [self._project(row, fields) for row in page]

    def get_doc(self, doctype, name=None, **kwargs):
        self.doc_loads.append((doctype, name))
        for row in self.rows:
            if row.get("doctype") == doctype and row.get("name") == name:
                return LoadedInvoice(row)
        raise self.ValidationError("{0} {1} not found".format(doctype, name))

    def _matches(self, row, filters):
        if isinstance(filters, dict):
            pairs = list(filters.items())
        else:
            pairs = []
        for fieldname, value in pairs:
            actual = row.get(fieldname)
            if isinstance(value, (list, tuple)):
                operator, expected = value[0], value[1]
                operator = str(operator).lower()
                if operator == "like":
                    if not sql_like(actual, expected):
                        return False
                elif operator == "=":
                    if not values_equal(fieldname, actual, expected):
                        return False
                else:
                    raise AssertionError("unsupported filter operator {0}".format(operator))
            elif not values_equal(fieldname, actual, value):
                return False
        return True

    def _project(self, row, fields):
        if fields in ("*", ["*"]):
            return {
                key: value for key, value in row.items()
                if key not in ("items", "taxes", "payments", "doctype")
            }
        projected = {}
        for field in fields:
            projected[field] = row.get(field)
        return projected


def _module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


def install_frappe_stub():
    stub = FrappeStub()
    frappe_module = _module("frappe")
    frappe_module.__path__ = []
    frappe_module.whitelist = stub.whitelist
    frappe_module.get_list = stub.get_list
    frappe_module.get_all = stub.get_all
    frappe_module.get_doc = stub.get_doc
    frappe_module.has_permission = stub.has_permission
    frappe_module.throw = stub.throw
    frappe_module._ = stub._
    frappe_module.session = stub.session
    frappe_module.PermissionError = stub.PermissionError
    frappe_module.ValidationError = stub.ValidationError
    frappe_module.flags = types.SimpleNamespace()
    frappe_module._stub = stub

    utils = _module(
        "frappe.utils",
        getdate=lambda *args, **kwargs: None,
        now_datetime=lambda *args, **kwargs: None,
        nowdate=lambda *args, **kwargs: "2021-03-07",
        flt=lambda value, *args, **kwargs: float(value or 0),
        cint=lambda value, *args, **kwargs: int(float(value)) if str(value).strip() not in ("", "None") else 0,
        get_datetime_str=lambda *args, **kwargs: "",
    )
    background = _module("frappe.utils.background_jobs", enqueue=lambda *args, **kwargs: None)
    utils.background_jobs = background
    frappe_module.utils = utils

    document = _module("frappe.model.document", Document=type("Document", (object,), {}))
    model = _module("frappe.model", document=document)
    model.__path__ = []
    frappe_module.model = model

    accounts = _module("erpnext.accounts")
    accounts.__path__ = []
    party = _module("erpnext.accounts.party", get_party_account=lambda *args, **kwargs: None)
    accounts.party = party
    stock = _module("erpnext.stock")
    stock.__path__ = []
    item_details = _module(
        "erpnext.stock.get_item_details",
        get_item_details=lambda *args, **kwargs: {},
    )
    stock.get_item_details = item_details
    erpnext = _module("erpnext", accounts=accounts, stock=stock)
    erpnext.__path__ = []
    return stub


frappe_stub = install_frappe_stub()

import frappe
from posawesome.posawesome.api import posapp


def call_like_whitelisted_method(fn, invoice_name, company):
    """Match frappe.call: only arguments the method declares reach the function."""
    form = {
        "cmd": METHOD,
        "invoice_name": invoice_name,
        "company": company,
    }
    spec = inspect.getfullargspec(fn)
    newargs = {}
    for key, value in form.items():
        if key in spec.args or spec.varkw:
            newargs[key] = value
    newargs.pop("ignore_permissions", None)
    newargs.pop("flags", None)
    return fn(**newargs)


def as_mapping(row):
    if isinstance(row, dict):
        return dict(row)
    if hasattr(row, "as_dict") and callable(row.as_dict):
        data = row.as_dict()
        if isinstance(data, dict):
            return dict(data)
    keys = SUMMARY_FIELDS + ("items", "taxes", "payments", "company", "docstatus")
    return {key: getattr(row, key) for key in keys if hasattr(row, key)}


def _filter_pairs(filters):
    if isinstance(filters, dict):
        return list(filters.items())
    return []


def is_name_like_query(call):
    if call["doctype"] != "Sales Invoice":
        return False
    for fieldname, value in _filter_pairs(call["filters"]):
        if fieldname == "name" and isinstance(value, (list, tuple)) and str(value[0]).lower() == "like":
            return True
    return False


def seed_invoices():
    """25 submitted invoices per company, plus one return and one draft."""
    rows = []
    for company, prefix, customer in (
        ("Company A", "SHARED-A", "Alpha Customer"),
        ("Company B", "SHARED-B", "Aaa Customer"),
    ):
        for index in range(1, 26):
            rows.append({
                "doctype": "Sales Invoice",
                "name": "{0}-{1:02d}".format(prefix, index),
                "customer": customer,
                "posting_date": "2021-03-01",
                "grand_total": float(index),
                "company": company,
                "docstatus": 1,
                "return_against": "",
                "items": [
                    {"item_code": "ITEM-{0}".format(line), "qty": line}
                    for line in range(1, 4)
                ],
                "taxes": [{"account_head": "VAT", "rate": 5, "tax_amount": 1}],
                "payments": [{"mode_of_payment": "Cash", "amount": float(index)}],
            })
    rows.append({
        "doctype": "Sales Invoice",
        "name": "RET-1",
        "customer": "Alpha Customer",
        "posting_date": "2021-03-02",
        "grand_total": -1,
        "company": "Company A",
        "docstatus": 1,
        "return_against": "SHARED-A-01",
        "items": [{"item_code": "ITEM-1", "qty": -1}],
        "taxes": [],
        "payments": [],
    })
    rows.append({
        "doctype": "Sales Invoice",
        "name": "SHARED-A-DRAFT",
        "customer": "Alpha Customer",
        "posting_date": "2021-03-03",
        "grand_total": 99,
        "company": "Company A",
        "docstatus": 0,
        "return_against": "",
        "items": [{"item_code": "ITEM-1", "qty": 1}],
        "taxes": [],
        "payments": [],
    })
    frappe_stub.rows = rows


class TestSearchInvoicesForReturn(unittest.TestCase):
    def setUp(self):
        seed_invoices()
        frappe_stub.sales_invoice_read = True
        frappe_stub.reset_calls()

    def search(self, invoice_name, company="Company A"):
        frappe_stub.reset_calls()
        try:
            result = call_like_whitelisted_method(
                posapp.search_invoices_for_return, invoice_name, company
            )
        except frappe.ValidationError:
            result = []
        self.assert_no_unbounded_load()
        return list(result or [])

    def assert_no_unbounded_load(self):
        like_queries = [call for call in frappe_stub.list_calls if is_name_like_query(call)]
        for call in like_queries:
            limit = call["limit_page_length"]
            self.assertTrue(
                limit,
                "name search used limit_page_length={0!r}, which adds no SQL LIMIT".format(limit),
            )
            self.assertGreater(int(limit), 0)
            self.assertLessEqual(int(limit), MAX_RESULTS)
            self.assertFalse(
                call["ignore_permissions"],
                "return search must not ignore Sales Invoice read permission",
            )
        self.assertEqual(
            frappe_stub.doc_loads,
            [],
            "return search loaded full invoices: {0}".format(frappe_stub.doc_loads),
        )

    def assert_summary_rows(self, result, company_names):
        self.assertLessEqual(len(result), MAX_RESULTS)
        for row in result:
            data = as_mapping(row)
            self.assertTrue(set(SUMMARY_FIELDS).issubset(data.keys()), data.keys())
            self.assertTrue(set(data.keys()).issubset(set(SUMMARY_FIELDS)), sorted(data.keys()))
            for child in ("items", "taxes", "payments"):
                self.assertNotIn(child, data)
            self.assertIn(data["name"], company_names)
            self.assertTrue(data["customer"])
            self.assertTrue(data["posting_date"])
            self.assertIsNotNone(data["grand_total"])

    def test_blank_search_does_not_load_company_history(self):
        # The return dialog opens with an empty invoice id and sends it on Search.
        result = self.search("")
        self.assertEqual(result, [])

    def test_one_character_search_does_not_load_company_history(self):
        result = self.search("S")
        self.assertEqual(result, [])

    def test_two_character_wildcard_search_is_capped_summary(self):
        company_a_names = {
            row["name"] for row in frappe_stub.rows
            if row["company"] == "Company A" and row["docstatus"] == 1
        }
        result = self.search("%%")
        self.assertLessEqual(len(result), MAX_RESULTS)
        self.assert_summary_rows(result, company_a_names)

    def test_broad_search_returns_at_most_one_page_of_summaries(self):
        company_a_names = {
            row["name"] for row in frappe_stub.rows if row["name"].startswith("SHARED-A-")
            and row["docstatus"] == 1
        }
        result = self.search("SHARED")
        self.assertGreaterEqual(len(result), 1)
        self.assertLessEqual(len(result), MAX_RESULTS)
        self.assert_summary_rows(result, company_a_names)
        self.assertTrue(len(company_a_names) > MAX_RESULTS)

    def test_exact_invoice_search_returns_one_summary_without_children(self):
        result = self.search("SHARED-A-03")
        self.assertEqual(len(result), 1)
        data = as_mapping(result[0])
        self.assertEqual(data["name"], "SHARED-A-03")
        self.assertEqual(data["customer"], "Alpha Customer")
        self.assertEqual(data["posting_date"], "2021-03-01")
        self.assertEqual(data["grand_total"], 3.0)
        self.assert_summary_rows(result, {"SHARED-A-03"})

    def test_reader_without_sales_invoice_permission_cannot_load_invoices(self):
        frappe_stub.sales_invoice_read = False
        with self.assertRaises(frappe.PermissionError):
            call_like_whitelisted_method(
                posapp.search_invoices_for_return, "SHARED", "Company A"
            )
        self.assertEqual(frappe_stub.doc_loads, [])

    def test_search_method_stays_whitelisted(self):
        source = inspect.getsource(posapp)
        self.assertIn("def search_invoices_for_return", source)
        tree = ast.parse(source)
        functions = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "search_invoices_for_return"
        ]
        self.assertEqual(len(functions), 1)
        decorator_names = []
        for decorator in functions[0].decorator_list:
            func = decorator.func if isinstance(decorator, ast.Call) else decorator
            decorator_names.append(getattr(func, "attr", None))
        self.assertIn("whitelist", decorator_names)


if __name__ == "__main__":
    unittest.main()
