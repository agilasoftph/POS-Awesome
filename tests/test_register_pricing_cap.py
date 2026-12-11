# -*- coding: utf-8 -*-
"""Server-side register pricing cap.

The desk page locks rate edits and caps the additional discount in the
browser. These tests call the whitelisted invoice methods the page calls
and require the same limits to be enforced from the stored POS Profile
and Item Price before anything is written.

The invoice math below follows ERPNext v12.18.0 and v12.19.0
(the releases on either side of this app revision) and v13.0.0:

- erpnext/controllers/taxes_and_totals.py calculate_item_values
  keeps a positive rate that has no margin and no pricing rule, and
  forces the rate to 0 when the item discount percentage is 100
- erpnext/controllers/taxes_and_totals.py apply_discount_amount
  reduces the grand total by the invoice discount_amount once
  apply_discount_on is set
- erpnext/accounts/doctype/sales_invoice/sales_invoice.py set_pos_fields
  copies update_stock, apply_discount_on, and the profile selling price
  list onto the invoice
- erpnext/controllers/selling_controller.py update_stock_ledger
  posts a negative actual quantity on submit when update_stock is 1
- erpnext/accounts/doctype/sales_invoice/sales_invoice.py
  make_customer_gl_entry debits the customer for the grand total
- frappe/handler.py is_whitelisted allows every non-Guest session to
  call a @frappe.whitelist() method, and Guest is refused
- frappe/model/document.py has_permission returns True without a
  permission check when flags.ignore_permissions is set

A refusal must happen before the invoice is inserted or updated and
before stock or an accounting entry is written.
"""

from __future__ import unicode_literals

import copy
import json
import sys
import types
import unittest


REPO_ROOT = "/agent/repos/POS-Awesome"
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


class ValidationError(Exception):
    pass


class PermissionError(Exception):
    pass


class _Flags(object):
    def __init__(self):
        self.ignore_permissions = False
        self.ignore_account_permission = False
        self.in_insert = False


class _Child(object):
    def __init__(self, data):
        self.doctype = data.get("doctype") or "Sales Invoice Item"
        self.idx = data.get("idx")
        self.name = data.get("name")
        self.item_code = data.get("item_code")
        self.qty = _flt(data.get("qty") or 0)
        self.rate = _flt(data.get("rate") or 0)
        self.price_list_rate = data.get("price_list_rate")
        self.discount_percentage = _flt(data.get("discount_percentage") or 0)
        self.discount_amount = _flt(data.get("discount_amount") or 0)
        self.warehouse = data.get("warehouse")
        self.uom = data.get("uom")
        self.conversion_factor = data.get("conversion_factor") or 1
        self.amount = _flt(data.get("amount") or 0)
        self.net_amount = _flt(data.get("net_amount") or 0)
        self.net_rate = _flt(data.get("net_rate") or 0)
        self.pricing_rules = data.get("pricing_rules")
        self.margin_type = data.get("margin_type")
        self.margin_rate_or_amount = data.get("margin_rate_or_amount")

    def get(self, key, default=None):
        return getattr(self, key, default)

    def set(self, key, value):
        setattr(self, key, value)

    def precision(self, _field):
        return None

    def as_dict(self):
        return {
            "doctype": self.doctype,
            "item_code": self.item_code,
            "qty": self.qty,
            "rate": self.rate,
            "price_list_rate": self.price_list_rate,
            "discount_percentage": self.discount_percentage,
            "discount_amount": self.discount_amount,
            "warehouse": self.warehouse,
            "amount": self.amount,
            "net_amount": self.net_amount,
            "net_rate": self.net_rate,
        }


class _Payment(object):
    def __init__(self, data):
        self.mode_of_payment = data.get("mode_of_payment")
        self.amount = _flt(data.get("amount") or 0)
        self.base_amount = _flt(data.get("base_amount") or 0)
        self.default = data.get("default") or 0
        self.account = data.get("account") or ""
        self.type = data.get("type")

    def get(self, key, default=None):
        return getattr(self, key, default)


class SalesInvoiceDoc(object):
    def __init__(self, data):
        self.doctype = "Sales Invoice"
        self.flags = _Flags()
        self._action = "save"
        self.name = data.get("name")
        self.docstatus = data.get("docstatus") or 0
        self.is_pos = data.get("is_pos") or 0
        self.pos_profile = data.get("pos_profile")
        self.company = data.get("company")
        self.customer = data.get("customer")
        self.currency = data.get("currency")
        self.conversion_rate = data.get("conversion_rate") or 1
        self.selling_price_list = data.get("selling_price_list")
        self.update_stock = data.get("update_stock") or 0
        self.apply_discount_on = data.get("apply_discount_on")
        self.discount_amount = _flt(data.get("discount_amount") or 0)
        self.additional_discount_percentage = _flt(
            data.get("additional_discount_percentage") or 0
        )
        self.loyalty_amount = data.get("loyalty_amount")
        self.redeem_loyalty_points = data.get("redeem_loyalty_points")
        self.loyalty_points = data.get("loyalty_points")
        self.due_date = data.get("due_date")
        self.posa_is_printed = data.get("posa_is_printed") or 0
        self.posa_pos_opening_shift = data.get("posa_pos_opening_shift")
        self.is_return = data.get("is_return") or 0
        self.grand_total = _flt(data.get("grand_total") or 0)
        self.net_total = _flt(data.get("net_total") or 0)
        self.total = _flt(data.get("total") or 0)
        self.base_grand_total = _flt(data.get("base_grand_total") or 0)
        self.items = [_Child(row) for row in (data.get("items") or [])]
        self.payments = [_Payment(row) for row in (data.get("payments") or [])]
        self.taxes = list(data.get("taxes") or [])
        # Caller-supplied cap values must not be treated as the profile.
        self.posa_max_discount_allowed = data.get("posa_max_discount_allowed")
        self.posa_allow_user_to_edit_rate = data.get("posa_allow_user_to_edit_rate")

    def get(self, key, default=None):
        if key == "items":
            return self.items
        if key == "payments":
            return self.payments
        if key == "taxes":
            return self.taxes
        return getattr(self, key, default)

    def set(self, key, value):
        setattr(self, key, value)

    def update(self, values):
        for key, value in values.items():
            if key == "items":
                self.items = [
                    row if isinstance(row, _Child) else _Child(row) for row in (value or [])
                ]
            elif key == "payments":
                self.payments = [
                    row if isinstance(row, _Payment) else _Payment(row)
                    for row in (value or [])
                ]
            else:
                setattr(self, key, value)

    def precision(self, _field):
        return None

    def round_floats_in(self, _doc, _fields=None):
        return None

    def set_missing_values(self, for_validate=False):
        # sales_invoice.py set_pos_fields, v12.19.0 lines 393-448 and the
        # same update_stock / price-list assignments in v12.18.0 and v13.0.0.
        if _cint(self.is_pos) != 1 or not self.pos_profile:
            return
        pos = _load("POS Profile", self.pos_profile)
        customer = _load("Customer", self.customer) if self.customer else None
        if customer:
            selling_price_list = customer.get("default_price_list") or pos.get(
                "selling_price_list"
            )
        else:
            selling_price_list = pos.get("selling_price_list")
        if selling_price_list:
            self.selling_price_list = selling_price_list
        if not for_validate:
            self.update_stock = _cint(pos.get("update_stock"))
            self.apply_discount_on = pos.get("apply_discount_on")
        for item in self.items:
            # get_pos_profile_item_details copies warehouse only when the
            # row does not already have one. It does not set the rate.
            if not item.get("warehouse") and pos.get("warehouse"):
                item.warehouse = pos.get("warehouse")

    def save(self, *args, **kwargs):
        # document.py save/insert checks permission unless
        # flags.ignore_permissions is set (document.py lines 187-188).
        if not self.flags.ignore_permissions:
            perm = "create" if not self.get("name") else "write"
            if not frappe.has_permission(self.doctype, perm, self):
                raise PermissionError(self.doctype)
        # AccountsController.validate calls set_missing_values(for_validate=True)
        # and then calculate_taxes_and_totals before the row is written.
        self.set_missing_values(for_validate=True)
        _apply_invoice_totals(self)
        if not self.name:
            STORE.seq += 1
            self.name = "SINV-{0:04d}".format(STORE.seq)
        STORE.invoices[self.name] = self.as_dict()
        return self

    def submit(self):
        # document.py submit sets docstatus to 1 and saves. Sales Invoice
        # on_submit then updates the stock ledger and posts the customer
        # debit for grand_total.
        self.docstatus = 1
        self._action = "submit"
        self.save()
        if _cint(self.update_stock) == 1:
            for item in self.items:
                if not _flt(item.qty):
                    continue
                key = (item.item_code, item.warehouse)
                STORE.stock[key] = _flt(STORE.stock.get(key, 0)) - _flt(item.qty)
        STORE.gl.append(
            {
                "voucher_no": self.name,
                "debit": _flt(self.grand_total),
                "docstatus": self.docstatus,
            }
        )

    def as_dict(self):
        return {
            "doctype": self.doctype,
            "name": self.name,
            "docstatus": self.docstatus,
            "is_pos": self.is_pos,
            "pos_profile": self.pos_profile,
            "company": self.company,
            "customer": self.customer,
            "currency": self.currency,
            "conversion_rate": self.conversion_rate,
            "selling_price_list": self.selling_price_list,
            "update_stock": self.update_stock,
            "apply_discount_on": self.apply_discount_on,
            "discount_amount": self.discount_amount,
            "grand_total": self.grand_total,
            "net_total": self.net_total,
            "items": [row.as_dict() for row in self.items],
            "payments": [
                {"mode_of_payment": row.mode_of_payment, "amount": row.amount}
                for row in self.payments
            ],
            "loyalty_amount": self.loyalty_amount,
            "posa_is_printed": self.posa_is_printed,
            "posa_pos_opening_shift": self.posa_pos_opening_shift,
        }


def _flt(value, _precision=None):
    if value in (None, ""):
        return 0.0
    return float(value)


def _cint(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _apply_invoice_totals(doc):
    """Subset of calculate_taxes_and_totals that changes rate and grand total.

    Transcribed from erpnext v12.18.0 and v12.19.0
    erpnext/controllers/taxes_and_totals.py calculate_item_values and
    apply_discount_amount. v13.0.0 uses the same rate rules for a Sales
    Invoice Item that has no margin and no pricing rule.
    """
    gross = 0.0
    for item in doc.get("items"):
        if _flt(item.discount_percentage) == 100:
            item.rate = 0.0
        elif item.price_list_rate and (
            not item.rate or (item.pricing_rules and _flt(item.discount_percentage) > 0)
        ):
            item.rate = _flt(item.price_list_rate) * (
                1.0 - (_flt(item.discount_percentage) / 100.0)
            )
        item.net_rate = item.rate
        item.amount = _flt(item.rate) * _flt(item.qty)
        item.net_amount = item.amount
        gross += item.amount
    doc.total = gross
    doc.net_total = gross
    discount = _flt(doc.discount_amount)
    if not doc.additional_discount_percentage and discount:
        if not doc.apply_discount_on:
            frappe.throw("Please select Apply Discount On")
        # No taxes: the discounted net total becomes the grand total.
        doc.grand_total = gross - discount
        doc.net_total = doc.grand_total
        if gross:
            for item in doc.get("items"):
                share = discount * (_flt(item.amount) / gross)
                item.net_amount = _flt(item.amount) - share
                item.net_rate = (
                    _flt(item.net_amount) / _flt(item.qty) if _flt(item.qty) else 0
                )
    else:
        doc.grand_total = gross
    doc.base_grand_total = doc.grand_total


class _Store(object):
    def __init__(self):
        self.reset()

    def reset(self):
        self.invoices = {}
        self.profiles = {}
        self.customers = {}
        self.prices = {}
        self.stock = {}
        self.gl = []
        self.enqueued = []
        self.seq = 0


STORE = _Store()


class _Map(dict):
    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def get(self, name, default=None):
        return dict.get(self, name, default)


def _load(doctype, name):
    if doctype == "POS Profile":
        return STORE.profiles[name]
    if doctype == "Customer":
        return STORE.customers[name]
    if doctype == "Sales Invoice":
        return STORE.invoices[name]
    raise KeyError(doctype)


def _install_stubs():
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.ValidationError = ValidationError
    frappe_mod.PermissionError = PermissionError
    frappe_mod._ = lambda message: message
    frappe_mod.session = types.SimpleNamespace(user="cashier@example.com")
    frappe_mod.flags = types.SimpleNamespace(ignore_account_permission=False)
    frappe_mod.throw = lambda msg, exc=ValidationError, title=None, is_minimizable=None: (
        _raise(exc, msg)
    )
    frappe_mod.whitelist = _whitelist

    def has_permission(doctype, permtype="read", doc=None, verbose=False):
        # The cashier fixture has no Sales Invoice permission. Desk saves
        # would be refused. The invoice methods set ignore_permissions.
        if frappe_mod.session.user == "Guest":
            return False
        if doctype == "Sales Invoice":
            return False
        return False

    frappe_mod.has_permission = has_permission

    def get_doc(*args, **kwargs):
        if len(args) == 1 and isinstance(args[0], dict):
            data = args[0]
            if data.get("doctype") == "Sales Invoice":
                return SalesInvoiceDoc(copy.deepcopy(data))
            loaded = _load(data.get("doctype"), data.get("name"))
            return types.SimpleNamespace(**copy.deepcopy(loaded))
        doctype, name = args[0], args[1]
        if doctype == "Sales Invoice":
            return SalesInvoiceDoc(copy.deepcopy(STORE.invoices[name]))
        return _Map(copy.deepcopy(_load(doctype, name)))

    frappe_mod.get_doc = get_doc
    frappe_mod.get_cached_doc = get_doc

    def get_value(doctype, name, fieldname=None):
        if doctype == "Item Price" and isinstance(name, dict):
            for row in STORE.prices.values():
                if row.get("item_code") == name.get("item_code") and row.get(
                    "price_list"
                ) == name.get("price_list"):
                    if fieldname is None:
                        return row.get("name")
                    return row.get(fieldname)
            return None
        doc = _load(doctype, name)
        if isinstance(fieldname, (list, tuple)):
            return tuple(doc.get(field) for field in fieldname)
        return doc.get(fieldname)

    frappe_mod.get_value = get_value

    def get_all(doctype, filters=None, fields=None, **kwargs):
        filters = filters or {}
        if doctype == "Item Price":
            rows = []
            for row in STORE.prices.values():
                if filters.get("item_code") and row.get("item_code") != filters.get(
                    "item_code"
                ):
                    continue
                if filters.get("price_list") and row.get("price_list") != filters.get(
                    "price_list"
                ):
                    continue
                rows.append(copy.deepcopy(row))
            return rows
        if doctype == "Sales Invoice":
            rows = []
            for row in STORE.invoices.values():
                if all(row.get(key) == value for key, value in filters.items()):
                    # frappe v12.16.0 database.py fetch_as_dict wraps rows in
                    # frappe._dict, so invoice.name works in submit_invoice.
                    rows.append(_Map({"name": row.get("name")}))
            return rows
        return []

    frappe_mod.get_all = get_all
    frappe_mod.get_cached_value = get_value

    db_mod = types.ModuleType("frappe.database")
    database_mod = types.ModuleType("frappe.database.database")

    class _DB(object):
        def get_value(self, doctype, name, fieldname=None, cache=False):
            return get_value(doctype, name, fieldname)

        def set_value(self, *args, **kwargs):
            raise AssertionError("pricing cap tests do not expect db.set_value")

        def sql(self, *args, **kwargs):
            raise AssertionError("pricing cap tests do not expect raw sql")

        def exists(self, *args, **kwargs):
            return False

    frappe_mod.db = _DB()

    model_mod = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = SalesInvoiceDoc

    utils_mod = types.ModuleType("frappe.utils")
    utils_mod.flt = _flt
    utils_mod.cint = _cint
    utils_mod.getdate = lambda value=None: value
    utils_mod.nowdate = lambda: "2021-03-07"
    utils_mod.now_datetime = lambda: "2021-03-07 00:00:00"
    utils_mod.get_datetime_str = lambda value=None: str(value)

    jobs_mod = types.ModuleType("frappe.utils.background_jobs")

    def enqueue(method, **kwargs):
        STORE.enqueued.append({"method": method, "kwargs": kwargs})

    jobs_mod.enqueue = enqueue

    erpnext_mod = types.ModuleType("erpnext")
    accounts_mod = types.ModuleType("erpnext.accounts")
    party_mod = types.ModuleType("erpnext.accounts.party")
    party_mod.get_party_account = lambda *args, **kwargs: "Debtors"

    stock_mod = types.ModuleType("erpnext.stock")
    item_details_mod = types.ModuleType("erpnext.stock.get_item_details")

    def get_item_details(*args, **kwargs):
        raise AssertionError("invoice save must not reprice through get_item_details here")

    item_details_mod.get_item_details = get_item_details

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.model"] = model_mod
    sys.modules["frappe.model.document"] = document_mod
    sys.modules["frappe.utils"] = utils_mod
    sys.modules["frappe.utils.background_jobs"] = jobs_mod
    sys.modules["frappe.database"] = db_mod
    sys.modules["frappe.database.database"] = database_mod
    sys.modules["erpnext"] = erpnext_mod
    sys.modules["erpnext.accounts"] = accounts_mod
    sys.modules["erpnext.accounts.party"] = party_mod
    sys.modules["erpnext.stock"] = stock_mod
    sys.modules["erpnext.stock.get_item_details"] = item_details_mod
    return frappe_mod


def _raise(exc, msg):
    raise exc(msg)


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
    # frappe/__init__.py whitelist, v12.16.0 lines 499-530.
    def inner(fn):
        frappe.whitelisted.append(fn)
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn

    return inner


def _handler_allows(method):
    """frappe/handler.py is_whitelisted, v12.16.0 lines 66-83."""
    if frappe.session.user == "Guest":
        if method not in frappe.guest_methods:
            raise PermissionError("Not Allowed, {0}".format(method))
        return False
    if method not in frappe.whitelisted:
        raise PermissionError("Not Allowed, {0}".format(method))
    return True


frappe = _install_stubs()

from posawesome.posawesome.api.posapp import (  # noqa: E402
    save_draft_invoice,
    submit_invoice,
    update_invoice,
)


LIST_RATE = 100.0
CHEAP_RATE = 40.0
ITEM = "ITEM-1"
WAREHOUSE = "Stores"
CAPPED = "Register-Capped"
LOOSE = "Register-Loose"
CUSTOMER = "Walk-in Customer"
MAX_PERCENT = 10.0


def _ui_additional_discount_percent(discount_amount, gross):
    """Invoice.vue validate: discount_amount / subtotal * 100, and subtotal
    already subtracts discount_amount."""
    subtotal = _flt(gross) - _flt(discount_amount)
    return (_flt(discount_amount) / subtotal) * 100.0


def _profile(name, **overrides):
    data = {
        "name": name,
        "company": "Demo",
        "warehouse": WAREHOUSE,
        "selling_price_list": "Standard Selling",
        "currency": "USD",
        "update_stock": 1,
        "apply_discount_on": "Grand Total",
        "posa_allow_user_to_edit_rate": 0,
        "posa_allow_user_to_edit_item_discount": 0,
        "posa_allow_user_to_edit_additional_discount": 1,
        "posa_max_discount_allowed": MAX_PERCENT,
        "posa_allow_submissions_in_background_job": 0,
        "customer": CUSTOMER,
    }
    data.update(overrides)
    return data


def _seed():
    STORE.reset()
    frappe.session.user = "cashier@example.com"
    STORE.profiles[CAPPED] = _profile(CAPPED)
    STORE.profiles[LOOSE] = _profile(
        LOOSE,
        posa_allow_user_to_edit_rate=1,
        posa_allow_user_to_edit_item_discount=1,
        posa_allow_user_to_edit_additional_discount=1,
        posa_max_discount_allowed=90,
    )
    STORE.customers[CUSTOMER] = {
        "name": CUSTOMER,
        "default_price_list": None,
        "customer_group": "Individual",
    }
    STORE.prices["PRICE-STD"] = {
        "name": "PRICE-STD",
        "item_code": ITEM,
        "price_list": "Standard Selling",
        "price_list_rate": LIST_RATE,
        "currency": "USD",
    }
    STORE.prices["PRICE-CHEAP"] = {
        "name": "PRICE-CHEAP",
        "item_code": ITEM,
        "price_list": "Cheap Selling",
        "price_list_rate": CHEAP_RATE,
        "currency": "USD",
    }
    STORE.stock[(ITEM, WAREHOUSE)] = 5.0


def _invoice(**overrides):
    data = {
        "doctype": "Sales Invoice",
        "is_pos": 1,
        "pos_profile": CAPPED,
        "company": "Demo",
        "customer": CUSTOMER,
        "currency": "USD",
        "conversion_rate": 1,
        "selling_price_list": "Standard Selling",
        "update_stock": 0,
        "items": [
            {
                "item_code": ITEM,
                "qty": 1,
                "rate": LIST_RATE,
                "price_list_rate": LIST_RATE,
                "discount_percentage": 0,
                "discount_amount": 0,
                "uom": "Nos",
                "conversion_factor": 1,
            }
        ],
        "discount_amount": 0,
        "payments": [
            {"mode_of_payment": "Cash", "amount": LIST_RATE, "default": 1}
        ],
        "taxes": [],
        "loyalty_amount": 0,
        # Values a caller might add. They are not the stored profile.
        "posa_max_discount_allowed": 100,
        "posa_allow_user_to_edit_rate": 1,
    }
    data.update(overrides)
    return data


def _plant(data):
    """Insert a draft without going through the invoice methods."""
    doc = SalesInvoiceDoc(data)
    doc.set_missing_values(for_validate=False)
    _apply_invoice_totals(doc)
    if not doc.name:
        STORE.seq += 1
        doc.name = "SINV-{0:04d}".format(STORE.seq)
    doc.docstatus = 0
    STORE.invoices[doc.name] = doc.as_dict()
    return doc.name


class RegisterPricingCapTests(unittest.TestCase):
    def setUp(self):
        _seed()
        self.user_can_create_sales_invoice = frappe.has_permission(
            "Sales Invoice", "create"
        )

    def assert_refused(self, callback):
        invoices = copy.deepcopy(STORE.invoices)
        stock = copy.deepcopy(STORE.stock)
        gl = copy.deepcopy(STORE.gl)
        queued = copy.deepcopy(STORE.enqueued)
        try:
            callback()
        except ValidationError:
            pass
        else:
            self.fail(
                "expected ValidationError before write; invoices={0} stock={1} gl={2} queued={3}".format(
                    STORE.invoices, STORE.stock, STORE.gl, STORE.enqueued
                )
            )
        self.assertEqual(STORE.invoices, invoices)
        self.assertEqual(STORE.stock, stock)
        self.assertEqual(STORE.gl, gl)
        self.assertEqual(STORE.enqueued, queued)
        self.assertFalse(self.user_can_create_sales_invoice)

    def test_whitelisted_for_logged_in_user_and_refused_for_guest(self):
        self.assertIn(save_draft_invoice, frappe.whitelisted)
        self.assertIn(update_invoice, frappe.whitelisted)
        self.assertIn(submit_invoice, frappe.whitelisted)
        self.assertNotIn(save_draft_invoice, frappe.guest_methods)
        self.assertTrue(_handler_allows(save_draft_invoice))
        frappe.session.user = "Guest"
        with self.assertRaises(PermissionError):
            _handler_allows(save_draft_invoice)
        frappe.session.user = "cashier@example.com"

    def test_save_draft_rejects_rate_below_stored_price_list(self):
        # The request points at a cheaper price list and repeats that cheap
        # rate as price_list_rate. The capped profile's list is Standard
        # Selling at LIST_RATE. set_pos_fields replaces the request price
        # list with the profile price list, and a missing check that reads
        # the request list would accept this rate.
        payload = _invoice(
            selling_price_list="Cheap Selling",
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": CHEAP_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
        )
        self.assert_refused(lambda: save_draft_invoice(json.dumps(payload)))

    def test_save_draft_rejects_item_discount_that_zeroes_rate_on_save(self):
        # Incoming rate matches the stored list rate, so a check that only
        # compares those two numbers passes. calculate_item_values then
        # sets the rate to 0 because the item discount percentage is 100.
        payload = _invoice(
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": LIST_RATE,
                    "price_list_rate": LIST_RATE,
                    "discount_percentage": 100,
                    "uom": "Nos",
                }
            ]
        )
        self.assert_refused(lambda: save_draft_invoice(json.dumps(payload)))

    def test_save_draft_rejects_additional_discount_above_profile_maximum(self):
        gross = LIST_RATE
        discount = 10.0
        self.assertGreater(
            _ui_additional_discount_percent(discount, gross), MAX_PERCENT
        )
        payload = _invoice(discount_amount=discount)
        self.assert_refused(lambda: save_draft_invoice(json.dumps(payload)))

    def test_save_draft_rejects_additional_discount_when_editing_is_disabled(self):
        STORE.profiles[CAPPED]["posa_allow_user_to_edit_additional_discount"] = 0
        STORE.profiles[CAPPED]["posa_max_discount_allowed"] = 90
        payload = _invoice(discount_amount=1)
        self.assert_refused(lambda: save_draft_invoice(json.dumps(payload)))

    def test_save_draft_keeps_in_policy_rate_and_discount(self):
        discount = 9.0
        self.assertLessEqual(
            _ui_additional_discount_percent(discount, LIST_RATE), MAX_PERCENT
        )
        payload = _invoice(discount_amount=discount)
        saved = save_draft_invoice(json.dumps(payload))
        stored = STORE.invoices[saved.name]
        self.assertEqual(stored["items"][0]["rate"], LIST_RATE)
        self.assertEqual(stored["discount_amount"], discount)
        self.assertEqual(stored["grand_total"], LIST_RATE - discount)
        self.assertEqual(stored["docstatus"], 0)
        self.assertEqual(STORE.stock[(ITEM, WAREHOUSE)], 5.0)
        self.assertEqual(STORE.gl, [])

    def test_rate_edit_allowed_still_caps_additional_discount(self):
        STORE.profiles[CAPPED]["posa_allow_user_to_edit_rate"] = 1
        allowed = _invoice(
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": LIST_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
            discount_amount=0,
        )
        saved = save_draft_invoice(json.dumps(allowed))
        self.assertEqual(STORE.invoices[saved.name]["items"][0]["rate"], CHEAP_RATE)

        _seed()
        STORE.profiles[CAPPED]["posa_allow_user_to_edit_rate"] = 1
        blocked = _invoice(
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": LIST_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
            discount_amount=10,
        )
        self.assert_refused(lambda: save_draft_invoice(json.dumps(blocked)))

    def test_update_invoice_uses_the_stored_profile_not_the_payload_profile(self):
        name = _plant(_invoice())
        payload = _invoice(
            name=name,
            pos_profile=LOOSE,
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": CHEAP_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
            discount_amount=0,
        )
        self.assert_refused(lambda: update_invoice(json.dumps(payload)))
        self.assertEqual(STORE.invoices[name]["pos_profile"], CAPPED)
        self.assertEqual(STORE.invoices[name]["items"][0]["rate"], LIST_RATE)

    def test_update_invoice_rejects_additional_discount_above_stored_maximum(self):
        name = _plant(_invoice())
        payload = _invoice(name=name, discount_amount=10, pos_profile=LOOSE)
        self.assert_refused(lambda: update_invoice(json.dumps(payload)))
        self.assertEqual(STORE.invoices[name]["discount_amount"], 0)
        self.assertEqual(STORE.invoices[name]["grand_total"], LIST_RATE)

    def test_update_invoice_accepts_an_in_policy_change(self):
        name = _plant(_invoice())
        payload = _invoice(name=name, discount_amount=9)
        updated = update_invoice(json.dumps(payload))
        self.assertEqual(updated.name, name)
        self.assertEqual(STORE.invoices[name]["discount_amount"], 9)
        self.assertEqual(STORE.invoices[name]["grand_total"], LIST_RATE - 9)
        self.assertEqual(STORE.invoices[name]["docstatus"], 0)

    def test_submit_rejects_over_cap_draft_without_stock_or_ledger_change(self):
        drafted = _invoice(
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": CHEAP_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
            discount_amount=10,
        )
        name = _plant(drafted)
        self.assertEqual(STORE.invoices[name]["items"][0]["rate"], CHEAP_RATE)
        self.assertLess(STORE.invoices[name]["grand_total"], LIST_RATE)
        payload = {
            "name": name,
            "payments": [{"mode_of_payment": "Cash", "amount": CHEAP_RATE}],
            "loyalty_amount": 0,
            "due_date": "2021-03-07",
            "pos_profile": LOOSE,
        }
        self.assert_refused(lambda: submit_invoice(json.dumps(payload)))
        self.assertEqual(STORE.invoices[name]["docstatus"], 0)
        self.assertEqual(STORE.stock[(ITEM, WAREHOUSE)], 5.0)

    def test_submit_rejects_before_background_enqueue(self):
        STORE.profiles[CAPPED]["posa_allow_submissions_in_background_job"] = 1
        name = _plant(
            _invoice(
                items=[
                    {
                        "item_code": ITEM,
                        "qty": 2,
                        "rate": CHEAP_RATE,
                        "price_list_rate": LIST_RATE,
                        "discount_percentage": 0,
                        "uom": "Nos",
                    }
                ]
            )
        )
        payload = {
            "name": name,
            "payments": [{"mode_of_payment": "Cash", "amount": CHEAP_RATE * 2}],
            "loyalty_amount": 0,
            "due_date": "2021-03-07",
        }
        self.assert_refused(lambda: submit_invoice(json.dumps(payload)))
        self.assertEqual(STORE.enqueued, [])
        self.assertEqual(STORE.stock[(ITEM, WAREHOUSE)], 5.0)

    def test_submit_of_in_policy_invoice_posts_full_price_and_reduces_stock(self):
        saved = save_draft_invoice(json.dumps(_invoice(discount_amount=9)))
        result = submit_invoice(
            json.dumps(
                {
                    "name": saved.name,
                    "payments": [{"mode_of_payment": "Cash", "amount": LIST_RATE - 9}],
                    "loyalty_amount": 0,
                    "due_date": "2021-03-07",
                }
            )
        )
        self.assertEqual(result["status"], 1)
        stored = STORE.invoices[saved.name]
        self.assertEqual(stored["items"][0]["rate"], LIST_RATE)
        self.assertEqual(stored["grand_total"], LIST_RATE - 9)
        self.assertEqual(STORE.stock[(ITEM, WAREHOUSE)], 4.0)
        self.assertEqual(STORE.gl[0]["debit"], LIST_RATE - 9)
        self.assertEqual(STORE.gl[0]["voucher_no"], saved.name)

    def test_save_then_submit_does_not_post_an_under_list_rate(self):
        payload = _invoice(
            selling_price_list="Cheap Selling",
            items=[
                {
                    "item_code": ITEM,
                    "qty": 1,
                    "rate": CHEAP_RATE,
                    "price_list_rate": CHEAP_RATE,
                    "discount_percentage": 0,
                    "uom": "Nos",
                }
            ],
            discount_amount=0,
        )
        try:
            saved = save_draft_invoice(json.dumps(payload))
        except ValidationError:
            saved = None
        if saved is not None:
            self.assert_refused(
                lambda: submit_invoice(
                    json.dumps(
                        {
                            "name": saved.name,
                            "payments": [
                                {"mode_of_payment": "Cash", "amount": 1}
                            ],
                            "loyalty_amount": 0,
                            "due_date": "2021-03-07",
                        }
                    )
                )
            )
        self.assertEqual(STORE.stock[(ITEM, WAREHOUSE)], 5.0)
        self.assertEqual(STORE.gl, [])
        for invoice in STORE.invoices.values():
            self.assertEqual(invoice["docstatus"], 0)
            for item in invoice["items"]:
                self.assertGreaterEqual(item["rate"], LIST_RATE)
            self.assertLessEqual(
                _ui_additional_discount_percent(
                    invoice["discount_amount"], LIST_RATE
                )
                if invoice["discount_amount"]
                else 0,
                MAX_PERCENT,
            )


if __name__ == "__main__":
    unittest.main()
