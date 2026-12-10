# -*- coding: utf-8 -*-
"""Bounds for POS Awesome item search and the other caller-driven query storms.

These tests fail while the vulnerability is present. They pass once item
search is paged, barcodes are loaded in one query, item details are capped,
the same cap covers the other per-document loops, and each method is
rate-limited per user.

Run from the repository root:

    python -m unittest tests.test_unbounded_item_queries
"""

from __future__ import unicode_literals

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.frappe_runtime import RUNTIME, install, bind_session

install()

from posawesome.posawesome.api import posapp
from posawesome.posawesome.doctype.pos_closing_shift import pos_closing_shift


# A page of items the register can render. Larger caller input must not be scanned.
MAX_ITEM_PAGE = 100
# A single detail request may price stock for one visible page, not an arbitrary array.
MAX_DETAIL_ITEMS = 40
# One request may load a page of invoices, not every matching document.
MAX_INVOICE_DOCS = 50
# Repeated calls from one user stop before this many executions of each method.
MAX_CALLS_PER_USER = 25

LARGE_CATALOG = 250
LARGE_INVOICE_SET = 300


def _profile(**overrides):
    data = {
        "selling_price_list": "Standard Selling",
        "currency": "USD",
        "warehouse": "Stores - WP",
    }
    data.update(overrides)
    return json.dumps(data)


def _items(count):
    return json.dumps([{"item_code": "REQ-{0}".format(i)} for i in range(count)])


def _item_scan_queries():
    found = []
    for query, values in RUNTIME.sql_log:
        lowered = query.lower()
        if "`tabitem`" in lowered and "is_sales_item" in lowered:
            found.append(query)
    return found


def _sql_limit(query):
    import re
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


def _barcode_queries():
    return [entry for entry in RUNTIME.get_all_log if entry[0] == "Item Barcode"]


def _stock_availability_queries():
    return [
        query for query, values in RUNTIME.sql_log
        if "qty_after_transaction" in query.lower()
    ]


def _batch_aggregate_queries():
    return [
        query for query, values in RUNTIME.sql_log
        if "group by batch_no" in query.lower()
    ]


def _sales_invoice_docs():
    return [entry for entry in RUNTIME.get_doc_log if entry[0] == "Sales Invoice"]


def _is_whitelisted(method):
    """frappe/handler.py is_whitelisted at frappe ae360132 (v13) and 57e3c889 (v12).

    A non-Guest session may call any method registered with @frappe.whitelist().
    There is no role check. Guest is rejected unless allow_guest=True.
    """
    import frappe

    if frappe.session.user == "Guest":
        if method not in RUNTIME.guest_methods:
            raise frappe.PermissionError("Not permitted")
    else:
        if method not in RUNTIME.whitelisted:
            raise frappe.PermissionError("Not permitted")


def _dispatch(method, kwargs, user, http_method="POST"):
    """frappe/app.py application -> frappe/api.py handle -> frappe/handler.py execute_cmd.

    hooks.py does not override these methods. Server Script API hooks are empty
    unless an operator added one, so the whitelisted function runs.
    """
    import frappe

    RUNTIME.session_user = user
    bind_session()
    _is_whitelisted(method)
    allowed = RUNTIME.allowed_http_methods.get(method) or []
    if http_method not in allowed:
        raise frappe.PermissionError("Not permitted")
    return method(**kwargs)


class UnboundedItemQueryTests(unittest.TestCase):
    def setUp(self):
        RUNTIME.reset_logs()
        RUNTIME.has_permission_result = True
        RUNTIME.session_user = "cashier@example.com"
        bind_session()
        RUNTIME.set_catalog(LARGE_CATALOG)
        RUNTIME.set_invoices(drafts=0, submitted=0)

    def test_guest_is_rejected_before_any_item_query(self):
        with self.assertRaises(Exception):
            _dispatch(posapp.get_items, {"pos_profile": _profile()}, user="Guest")
        self.assertEqual(_item_scan_queries(), [])
        self.assertEqual(_barcode_queries(), [])

    def test_signed_in_user_without_item_permission_cannot_scan_the_catalog(self):
        RUNTIME.has_permission_result = False
        RUNTIME.session_user = "website-user@example.com"
        bind_session()
        try:
            _dispatch(posapp.get_items, {"pos_profile": _profile()}, user="website-user@example.com")
        except Exception:
            self.assertEqual(_item_scan_queries(), [])
            self.assertEqual(_barcode_queries(), [])
            return
        self._assert_item_search_bounded()

    def test_ordinary_user_item_search_is_paged_and_barcodes_load_once(self):
        profile = _profile(posa_display_items_in_stock=1)
        _dispatch(
            posapp.get_items,
            {"pos_profile": profile},
            user="cashier@example.com",
        )
        self._assert_item_search_bounded()

    def test_small_catalog_is_still_returned(self):
        RUNTIME.set_catalog(3)
        result = posapp.get_items(_profile())
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0]["item_code"], "ITEM-0")

    def test_item_details_reject_or_cap_a_caller_sized_array_before_the_extra_work(self):
        RUNTIME.session_user = "cashier@example.com"
        bind_session()
        try:
            result = _dispatch(
                posapp.get_items_details,
                {"pos_profile": _profile(), "items_data": _items(LARGE_CATALOG)},
                user="cashier@example.com",
            )
        except Exception:
            result = None
            self.assertEqual(_stock_availability_queries(), [])
            self.assertEqual(RUNTIME.get_value_log, [])
            self.assertEqual(_batch_aggregate_queries(), [])
            self.assertEqual(
                [entry for entry in RUNTIME.get_all_log if entry[0] == "Serial No"],
                [],
            )
            return
        self.assertLessEqual(len(_stock_availability_queries()), MAX_DETAIL_ITEMS)
        self.assertLessEqual(len(RUNTIME.get_value_log), MAX_DETAIL_ITEMS)
        self.assertLessEqual(len(_batch_aggregate_queries()), MAX_DETAIL_ITEMS)
        serial_queries = [entry for entry in RUNTIME.get_all_log if entry[0] == "Serial No"]
        self.assertLessEqual(len(serial_queries), MAX_DETAIL_ITEMS)
        self.assertIsNotNone(result)
        self.assertLessEqual(len(result), MAX_DETAIL_ITEMS)

    def test_small_item_detail_request_still_returns_each_item(self):
        result = posapp.get_items_details(_profile(), _items(8))
        self.assertEqual(len(result), 8)
        self.assertEqual(result[0]["actual_qty"], 5)
        self.assertEqual(result[7]["item_code"], "REQ-7")

    def test_item_search_is_rate_limited_per_user(self):
        RUNTIME.set_catalog(3)
        user = "rate-search@example.com"
        for _ in range(MAX_CALLS_PER_USER):
            _dispatch(posapp.get_items, {"pos_profile": _profile()}, user=user)
        RUNTIME.reset_logs()
        with self.assertRaises(Exception):
            _dispatch(posapp.get_items, {"pos_profile": _profile()}, user=user)
        self.assertEqual(_item_scan_queries(), [])
        RUNTIME.session_user = "other-search@example.com"
        bind_session()
        other = posapp.get_items(_profile())
        self.assertEqual(len(other), 3)

    def test_item_details_are_rate_limited_per_user(self):
        user = "rate-details@example.com"
        payload = {"pos_profile": _profile(), "items_data": _items(2)}
        for _ in range(MAX_CALLS_PER_USER):
            _dispatch(posapp.get_items_details, payload, user=user)
        RUNTIME.reset_logs()
        with self.assertRaises(Exception):
            _dispatch(posapp.get_items_details, payload, user=user)
        self.assertEqual(_stock_availability_queries(), [])
        RUNTIME.session_user = "someone-else@example.com"
        bind_session()
        other = posapp.get_items_details(_profile(), _items(2))
        self.assertEqual(len(other), 2)

    def test_return_invoice_search_does_not_load_every_match(self):
        RUNTIME.set_invoices(drafts=0, submitted=LARGE_INVOICE_SET)
        try:
            result = _dispatch(
                posapp.search_invoices_for_return,
                {"invoice_name": "", "company": "Wind Power LLC"},
                user="cashier@example.com",
            )
        except Exception:
            result = None
            self.assertEqual(_sales_invoice_docs(), [])
            return
        self.assertLessEqual(len(_sales_invoice_docs()), MAX_INVOICE_DOCS)
        self.assertLessEqual(len(result), MAX_INVOICE_DOCS)

    def test_narrow_return_invoice_search_still_returns_matches(self):
        RUNTIME.set_invoices(drafts=0, submitted=2)
        result = posapp.search_invoices_for_return("SINV", "Wind Power LLC")
        self.assertEqual(len(result), 2)

    def test_draft_invoice_list_does_not_load_every_draft(self):
        RUNTIME.set_invoices(drafts=LARGE_INVOICE_SET, submitted=0)
        try:
            result = _dispatch(
                posapp.get_draft_invoices,
                {"pos_opening_shift": "SHIFT-1"},
                user="cashier@example.com",
            )
        except Exception:
            result = None
            self.assertEqual(_sales_invoice_docs(), [])
            return
        self.assertLessEqual(len(_sales_invoice_docs()), MAX_INVOICE_DOCS)
        self.assertLessEqual(len(result), MAX_INVOICE_DOCS)

    def test_small_draft_list_is_still_returned(self):
        RUNTIME.set_invoices(drafts=2, submitted=0)
        result = posapp.get_draft_invoices("SHIFT-1")
        self.assertEqual(len(result), 2)

    def test_opening_shift_invoice_load_does_not_fetch_every_document(self):
        RUNTIME.set_invoices(drafts=0, submitted=LARGE_INVOICE_SET)
        try:
            result = _dispatch(
                pos_closing_shift.get_pos_invoices,
                {"pos_opening_shift": "SHIFT-1"},
                user="cashier@example.com",
            )
        except Exception:
            result = None
            self.assertEqual(_sales_invoice_docs(), [])
            return
        self.assertLessEqual(len(_sales_invoice_docs()), MAX_INVOICE_DOCS)
        self.assertLessEqual(len(result), MAX_INVOICE_DOCS)

    def test_printed_drafts_are_not_all_submitted_for_a_large_shift(self):
        RUNTIME.set_invoices(drafts=0, submitted=0, printed=LARGE_INVOICE_SET)
        try:
            _dispatch(
                pos_closing_shift.get_pos_invoices,
                {"pos_opening_shift": "SHIFT-1"},
                user="cashier@example.com",
            )
        except Exception:
            pass
        self.assertLessEqual(len(RUNTIME.submit_log), MAX_INVOICE_DOCS)

    def test_small_opening_shift_invoice_load_is_still_returned(self):
        RUNTIME.set_invoices(drafts=0, submitted=2)
        result = pos_closing_shift.get_pos_invoices("SHIFT-1")
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["name"], "SINV-0")

    def _assert_item_search_bounded(self):
        scans = _item_scan_queries()
        self.assertEqual(len(scans), 1)
        limit = _sql_limit(scans[0])
        self.assertIsNotNone(limit)
        self.assertLessEqual(limit, MAX_ITEM_PAGE)
        self.assertGreater(limit, 0)
        self.assertLessEqual(len(_barcode_queries()), 1)
        self.assertLessEqual(len(_stock_availability_queries()), MAX_ITEM_PAGE)


if __name__ == "__main__":
    unittest.main()
