# -*- coding: utf-8 -*-
"""Server-side enforcement of the POS Profile "Allow Return" switch.

These tests fail while a return can be saved or submitted against a profile
whose posa_allow_return is off. They pass once those operations reject the
return before the invoice is written, posted, or queued.

Run from the repository root:

    python posawesome/posawesome/api/test_return_switch.py
"""
from __future__ import unicode_literals

import json
import sys
import types
import unittest
from datetime import datetime


REPO_ROOT = __file__.rsplit("/posawesome/posawesome/api/", 1)[0]
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


class ValidationError(Exception):
    pass


class PermissionError(Exception):
    pass


class _dict(dict):
    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def __setattr__(self, name, value):
        self[name] = value


class Flags(object):
    def __init__(self):
        self.ignore_permissions = False
        self.ignore_account_permission = False


class World(object):
    def __init__(self):
        self.reset()

    def reset(self):
        self.session_user = "cashier@example.com"
        self.permission_granted = False
        self.profiles = {}
        self.profile_users = []
        self.payment_methods = []
        self.mode_accounts = {}
        self.items = {}
        self.documents = {}
        self.persisted_status = {}
        self.gl_entries = []
        self.stock = {}
        self.enqueued = []
        self.profile_reads = []


world = World()


def flt(value, precision=None):
    if value in (None, ""):
        number = 0.0
    else:
        number = float(value)
    if precision is None:
        return number
    return round(number, int(precision))


def cint(value):
    if value in (None, "", False):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 1 if value else 0


def throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
    raise exc(msg)


def _profile_row(name):
    profile = world.profiles.get(name)
    if profile is None:
        return None
    world.profile_reads.append(name)
    return profile


def get_pos_profile(company, pos_profile=None, user=None):
    """Same lookup as erpnext.stock.get_item_details.get_pos_profile at erpnext 48b0f0d."""
    if pos_profile:
        return _profile_row(pos_profile)
    if not user:
        user = world.session_user
    matches = []
    for profile in world.profiles.values():
        if cint(profile.get("disabled")):
            continue
        for link in world.profile_users:
            if link.get("parent") != profile.get("name"):
                continue
            if link.get("user") != user or not cint(link.get("default")):
                continue
            if company and profile.get("company") != company:
                continue
            matches.append(profile)
    if not matches and company:
        matches = [
            profile for profile in world.profiles.values()
            if not cint(profile.get("disabled")) and profile.get("company") == company
        ]
    return matches[0] if matches else None


class Child(object):
    def __init__(self, data):
        self.__dict__.update(data or {})

    def get(self, key, default=None):
        return getattr(self, key, default)

    def set(self, key, value):
        setattr(self, key, value)

    def precision(self, fieldname):
        return 2

    def as_dict(self):
        return dict(self.__dict__)


class Document(object):
    def __init__(self, data):
        self.flags = Flags()
        self.docstatus = 0
        self._action = None
        self.meta = self
        for key, value in (data or {}).items():
            if key == "flags":
                continue
            setattr(self, key, value)
        self.items = [Child(row) if isinstance(row, dict) else row for row in (getattr(self, "items", None) or [])]
        self.payments = [Child(row) if isinstance(row, dict) else row for row in (getattr(self, "payments", None) or [])]
        self.taxes = [Child(row) if isinstance(row, dict) else row for row in (getattr(self, "taxes", None) or [])]
        if not hasattr(self, "doctype"):
            self.doctype = None
        if not hasattr(self, "posa_pos_opening_shift"):
            self.posa_pos_opening_shift = None
        if not hasattr(self, "posa_is_printed"):
            self.posa_is_printed = 0

    def get_field(self, fieldname):
        return object()

    def get(self, key, default=None):
        if key == "items":
            return self.items
        if key == "payments":
            return self.payments
        if key == "taxes":
            return self.taxes
        return getattr(self, key, default)

    def set(self, key, value):
        if key in ("items", "payments", "taxes"):
            value = [Child(row) if isinstance(row, dict) else row for row in (value or [])]
        setattr(self, key, value)

    def append(self, key, value):
        rows = self.get(key) or []
        rows.append(Child(value) if isinstance(value, dict) else value)
        setattr(self, key, rows)
        return rows[-1]

    def update(self, data):
        for key, value in (data or {}).items():
            self.set(key, value)
        return self

    def precision(self, fieldname):
        return 2

    def round_floats_in(self, doc, fields):
        for fieldname in fields:
            doc.set(fieldname, flt(doc.get(fieldname), doc.precision(fieldname)))

    def has_permission(self, permtype="read", verbose=False):
        if self.flags.ignore_permissions:
            return True
        return bool(world.permission_granted)

    def check_permission(self, permtype="read", permlevel=None):
        if not self.has_permission(permtype):
            raise PermissionError(permtype)

    def set_missing_values(self, for_validate=False):
        # erpnext.accounts.doctype.sales_invoice.sales_invoice.SalesInvoice.set_pos_fields
        # and set_missing_values, erpnext 48b0f0da96d7ed70bbbd03299fa768c9b483ff0f.
        if cint(getattr(self, "is_pos", 0)) == 1 and not self.get("pos_profile"):
            pos = get_pos_profile(self.get("company"))
            if not pos:
                throw("No POS Profile found. Please create a New POS Profile first")
            self.pos_profile = pos.get("name")
        if not self.get("debit_to"):
            self.debit_to = "Debtors - TC"
        if not self.get("conversion_rate"):
            self.conversion_rate = 1.0
        if self.get("pos_profile") and not for_validate:
            pos = _profile_row(self.pos_profile)
            if pos is not None:
                self.update_stock = cint(pos.get("update_stock"))

    def _calculate_totals(self):
        # erpnext.controllers.taxes_and_totals.calculate_item_values / calculate_net_total
        # / calculate_totals for an invoice with no taxes.
        total = 0.0
        for item in self.items:
            if not getattr(item, "conversion_factor", None):
                throw("Conversion Factor is mandatory")
            item.stock_qty = flt(item.qty) * flt(item.conversion_factor)
            if not item.qty and self.get("is_return"):
                item.amount = flt(-1 * flt(item.rate), item.precision("amount"))
            else:
                item.amount = flt(flt(item.rate) * flt(item.qty), item.precision("amount"))
            item.net_amount = item.amount
            item.base_net_amount = flt(item.net_amount * flt(self.conversion_rate or 1))
            total += item.amount
        self.total = flt(total, self.precision("total"))
        self.net_total = self.total
        self.base_net_total = flt(self.net_total * flt(self.conversion_rate or 1))
        self.grand_total = flt(self.net_total)
        self.base_grand_total = self.base_net_total
        self.rounding_adjustment = 0
        self.rounded_total = None
        self._calculate_paid_amount()

    def _calculate_paid_amount(self):
        # taxes_and_totals.calculate_outstanding_amount / update_paid_amount_for_return
        # / calculate_paid_amount.
        total_amount_to_pay = flt(self.grand_total)
        if self.get("is_pos") and self.get("is_return"):
            default_mode = None
            for row in world.payment_methods:
                if row.get("parent") == self.pos_profile and cint(row.get("default")) == 1:
                    default_mode = row
                    break
            self.payments = []
            if default_mode:
                self.append("payments", {
                    "mode_of_payment": default_mode.get("mode_of_payment"),
                    "amount": total_amount_to_pay,
                    "default": 1,
                    "account": "",
                })
            else:
                self.is_pos = 0
                self.pos_profile = ""
        paid = 0.0
        if cint(getattr(self, "is_pos", 0)):
            for payment in self.payments:
                payment.amount = flt(payment.amount)
                payment.base_amount = flt(payment.amount) * flt(self.conversion_rate or 1)
                if not getattr(payment, "account", None):
                    payment.account = world.mode_accounts.get(
                        (payment.mode_of_payment, self.company)
                    )
                paid += payment.amount
        self.paid_amount = flt(paid, self.precision("paid_amount"))
        self.base_paid_amount = self.paid_amount
        self.write_off_amount = flt(getattr(self, "write_off_amount", 0) or 0)

    def _validate_return_against_source(self):
        # erpnext.controllers.sales_and_purchase_return.validate_return at erpnext 48b0f0d.
        if not self.get("is_return"):
            return
        if not self.get("return_against"):
            return
        if ("Sales Invoice", self.return_against) not in world.documents:
            throw("Invalid return_against: {0}".format(self.return_against))
        ref = world.documents[("Sales Invoice", self.return_against)]
        if not (ref.company == self.company and ref.customer == self.customer and cint(ref.docstatus) == 1):
            throw("Return Against must be a submitted invoice for the same customer and company")
        if flt(self.conversion_rate) != flt(ref.conversion_rate):
            throw("Exchange Rate must be the same as the original invoice")
        if cint(self.update_stock) and not cint(ref.update_stock):
            throw("Update Stock cannot be checked because the original invoice did not update stock")
        valid = {}
        for row in ref.items:
            bucket = valid.setdefault(row.item_code, {"stock_qty": 0.0, "rate": 0.0})
            bucket["stock_qty"] += flt(row.stock_qty if row.stock_qty is not None else row.qty)
            if flt(row.rate) > bucket["rate"]:
                bucket["rate"] = flt(row.rate)
        returned = False
        for row in self.items:
            if row.item_code and flt(row.qty) < 0:
                ref_row = valid.get(row.item_code)
                if not ref_row:
                    throw("Returned item {0} does not exist on {1}".format(row.item_code, self.return_against))
                if ref_row["rate"] and flt(row.rate) > ref_row["rate"]:
                    throw("Rate cannot be greater than the rate used on the original invoice")
                already = 0.0
                for stored in world.documents.values():
                    if stored.doctype != "Sales Invoice" or not cint(stored.docstatus):
                        continue
                    if not cint(getattr(stored, "is_return", 0)) or stored.return_against != self.return_against:
                        continue
                    if getattr(stored, "name", None) == getattr(self, "name", None):
                        continue
                    for previous in stored.items:
                        if previous.item_code == row.item_code:
                            already += abs(flt(previous.stock_qty if previous.stock_qty is not None else previous.qty))
                current_stock_qty = flt(row.stock_qty)
                max_returnable = flt(ref_row["stock_qty"]) - already
                if current_stock_qty > 0:
                    throw("stock qty must be negative in a return")
                if abs(current_stock_qty) > max_returnable:
                    throw("Cannot return more than {0} for {1}".format(max_returnable, row.item_code))
                if cint(self.update_stock) and cint(world.items.get(row.item_code, {}).get("is_stock_item")) and not row.warehouse:
                    throw("Warehouse is mandatory")
                returned = True
        if not returned:
            throw("At least one item should be entered with negative quantity")

    def _validate_pos(self):
        # SalesInvoice.validate_pos and verify_payment_amount_is_negative.
        if not cint(getattr(self, "is_pos", 0)):
            return
        if self.get("is_return"):
            invoice_total = self.rounded_total or self.grand_total
            epsilon = 1.0 / (10.0 ** (self.precision("grand_total") + 1.0))
            if flt(self.paid_amount) + flt(self.write_off_amount) - flt(invoice_total) > epsilon:
                throw("Paid amount + Write Off Amount can not be greater than Grand Total")
            for entry in self.payments:
                if flt(entry.amount) > 0:
                    throw("Payment amount must be negative")

    def _post_ledgers(self):
        # SalesInvoice.on_submit: update_stock_ledger then make_gl_entries.
        # Stock sign: selling_controller.get_sle_for_source_warehouse uses
        # actual_qty = -1 * stock qty, and a return with docstatus 1 posts that
        # entry. GL sign: make_customer_gl_entry books debit = grand_total, and
        # general_ledger.process_gl_map turns a negative debit into a credit.
        if cint(self.update_stock) == 1 and cint(self.docstatus) == 1:
            for row in self.items:
                if cint(world.items.get(row.item_code, {}).get("is_stock_item")) != 1:
                    continue
                if not flt(row.stock_qty):
                    continue
                if row.warehouse and cint(self.is_return):
                    actual_qty = -1 * flt(row.stock_qty)
                    key = (row.item_code, row.warehouse)
                    world.stock[key] = flt(world.stock.get(key, 0)) + actual_qty
        gl_map = []
        grand_total = self.rounded_total if (self.rounding_adjustment and self.rounded_total) else self.grand_total
        if grand_total:
            amount = flt(grand_total * flt(self.conversion_rate or 1), self.precision("grand_total"))
            gl_map.append(_dict({
                "account": self.debit_to,
                "party_type": "Customer",
                "party": self.customer,
                "debit": amount,
                "credit": 0.0,
                "against_voucher": self.return_against if cint(self.is_return) and self.return_against else self.name,
            }))
        for item in self.items:
            if flt(item.base_net_amount):
                gl_map.append(_dict({
                    "account": getattr(item, "income_account", None) or "Sales - TC",
                    "party_type": None,
                    "party": None,
                    "debit": 0.0,
                    "credit": flt(item.base_net_amount),
                }))
        if cint(self.is_pos):
            for payment in self.payments:
                if not flt(payment.amount):
                    continue
                gl_map.append(_dict({
                    "account": self.debit_to,
                    "party_type": "Customer",
                    "party": self.customer,
                    "debit": 0.0,
                    "credit": flt(payment.base_amount),
                    "against_voucher": self.return_against if cint(self.is_return) and self.return_against else self.name,
                }))
                gl_map.append(_dict({
                    "account": payment.account,
                    "party_type": None,
                    "party": None,
                    "debit": flt(payment.base_amount),
                    "credit": 0.0,
                }))
        for entry in gl_map:
            if flt(entry.debit) < 0:
                entry.credit = flt(entry.credit) - flt(entry.debit)
                entry.debit = 0.0
            if flt(entry.credit) < 0:
                entry.debit = flt(entry.debit) - flt(entry.credit)
                entry.credit = 0.0
            entry["voucher_no"] = self.name
            world.gl_entries.append(dict(entry))

    def save(self, *args, **kwargs):
        ignore_permissions = kwargs.get("ignore_permissions")
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        key = ("Sales Invoice", getattr(self, "name", None))
        previous_status = world.persisted_status.get(key)
        if previous_status is None:
            self.check_permission("create")
            if not getattr(self, "name", None):
                self.name = "ACC-SINV-RET-{0}".format(len(world.documents) + 1)
                key = ("Sales Invoice", self.name)
            self._action = "save"
        else:
            self.check_permission("write")
            if previous_status == 0 and cint(self.docstatus) == 1:
                self._action = "submit"
                self.check_permission("submit")
            else:
                self._action = "save"
        self.set_missing_values(for_validate=True)
        self._calculate_totals()
        self._validate_return_against_source()
        self._validate_pos()
        if self._action == "submit":
            self._post_ledgers()
        world.documents[("Sales Invoice", self.name)] = self
        world.persisted_status[("Sales Invoice", self.name)] = cint(self.docstatus)
        return self

    def submit(self):
        self.docstatus = 1
        return self.save()

    def as_dict(self):
        return {"name": getattr(self, "name", None), "docstatus": self.docstatus}


def get_doc(*args, **kwargs):
    if len(args) == 1 and isinstance(args[0], dict):
        return Document(args[0])
    if len(args) == 2:
        doctype, name = args
        key = (doctype, name)
        if key not in world.documents and doctype == "POS Profile":
            row = _profile_row(name)
            if row is None:
                raise ValidationError("POS Profile {0} not found".format(name))
            return Document(dict(row))
        stored = world.documents[key]
        clone = Document({})
        clone.__dict__.update({
            key: value for key, value in stored.__dict__.items() if key != "flags"
        })
        clone.flags = Flags()
        clone.items = [Child(row.as_dict()) for row in stored.items]
        clone.payments = [Child(row.as_dict()) for row in stored.payments]
        clone.taxes = [Child(row.as_dict()) for row in stored.taxes]
        return clone
    raise ValidationError("Unsupported get_doc arguments")


def get_value(doctype, name, fieldname=None, as_dict=0):
    if doctype == "POS Profile":
        row = _profile_row(name)
        if row is None:
            return None
        if isinstance(fieldname, (list, tuple)):
            values = tuple(row.get(field) for field in fieldname)
            return values[0] if len(values) == 1 else values
        return row.get(fieldname)
    if isinstance(name, dict):
        filters = name
        rows = []
        if doctype == "POS Payment Method":
            rows = world.payment_methods
        elif doctype == "Mode of Payment Account":
            for (mode, company), account in world.mode_accounts.items():
                rows.append({"parent": mode, "company": company, "default_account": account})
        for row in rows:
            if all(row.get(key) == value for key, value in filters.items()):
                if isinstance(fieldname, (list, tuple)):
                    found = {field: row.get(field) for field in fieldname}
                    return _dict(found) if as_dict else tuple(found.values())
                return row.get(fieldname)
        return None
    stored = world.documents.get((doctype, name))
    if stored is None:
        return None
    if isinstance(fieldname, (list, tuple)):
        return tuple(stored.get(field) for field in fieldname)
    return stored.get(fieldname)


def get_all(doctype, filters=None, fields=None, limit_page_length=None, order_by=None):
    filters = filters or {}
    rows = []
    for (stored_doctype, name), doc in world.documents.items():
        if stored_doctype != doctype:
            continue
        if all(getattr(doc, key, None) == value for key, value in filters.items()):
            rows.append(_dict(name=name))
    return rows


def enqueue(method, queue="default", timeout=None, event=None, is_async=True,
            job_name=None, now=False, enqueue_after_commit=False, **kwargs):
    world.enqueued.append({"method": method, "kwargs": kwargs, "user": world.session_user})
    return None


def install_stubs():
    frappe = types.ModuleType("frappe")
    frappe.ValidationError = ValidationError
    frappe.PermissionError = PermissionError
    frappe.whitelist = lambda allow_guest=False, xss_safe=False, methods=None: (lambda fn: fn)
    frappe.throw = throw
    frappe._ = lambda message: message
    frappe.get_doc = get_doc
    frappe.get_value = get_value
    frappe.get_cached_value = get_value
    frappe.get_all = get_all
    frappe._dict = _dict
    frappe.session = _dict(user=world.session_user)
    frappe.flags = Flags()
    frappe.db = types.SimpleNamespace(
        get_value=get_value,
        exists=lambda doctype, name: (doctype, name) in world.documents or (
            doctype == "POS Profile" and name in world.profiles
        ),
        sql=lambda *args, **kwargs: [],
    )

    utils = types.ModuleType("frappe.utils")
    utils.getdate = lambda value=None: value
    utils.now_datetime = lambda: datetime(2021, 3, 7, 12, 0, 0)
    utils.nowdate = lambda: "2021-03-07"
    utils.flt = flt
    utils.cint = cint
    utils.get_datetime_str = lambda value=None: str(value or "")
    background = types.ModuleType("frappe.utils.background_jobs")
    background.enqueue = enqueue
    utils.background_jobs = background

    model = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = Document
    model.document = document_mod

    frappe.utils = utils
    frappe.model = model

    sys.modules["frappe"] = frappe
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.utils.background_jobs"] = background
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document_mod

    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda party_type, party, company: "Debtors - TC"
    accounts = types.ModuleType("erpnext.accounts")
    accounts.party = party
    stock = types.ModuleType("erpnext.stock")
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *args, **kwargs: {}
    stock.get_item_details = item_details
    erpnext = types.ModuleType("erpnext")
    erpnext.accounts = accounts
    erpnext.stock = stock
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.accounts"] = accounts
    sys.modules["erpnext.accounts.party"] = party
    sys.modules["erpnext.stock"] = stock
    sys.modules["erpnext.stock.get_item_details"] = item_details


install_stubs()

from posawesome.posawesome.api.posapp import (  # noqa: E402
    save_draft_invoice,
    submit_invoice,
    submit_in_background_job,
    update_invoice,
)


SOURCE_INVOICE = "ACC-SINV-0001"
ITEM = "ITEM-1"
WAREHOUSE = "Stores - C"
CUSTOMER = "Walk-in Customer"
COMPANY = "Test Company"
CASH = "Cash - TC"
DENIED = "Denied Register"
ALLOWED = "Allowed Register"


def _seed():
    world.reset()
    sys.modules["frappe"].session = _dict(user=world.session_user)
    sys.modules["frappe"].flags = Flags()
    world.profiles[DENIED] = {
        "doctype": "POS Profile",
        "name": DENIED,
        "company": COMPANY,
        "disabled": 0,
        "posa_allow_return": 0,
        "update_stock": 1,
        "posa_allow_submissions_in_background_job": 0,
    }
    world.profiles[ALLOWED] = {
        "doctype": "POS Profile",
        "name": ALLOWED,
        "company": COMPANY,
        "disabled": 0,
        "posa_allow_return": 1,
        "update_stock": 1,
        "posa_allow_submissions_in_background_job": 0,
    }
    world.profile_users.append({
        "parent": DENIED,
        "user": world.session_user,
        "default": 1,
    })
    for profile_name in (DENIED, ALLOWED):
        world.payment_methods.append({
            "parent": profile_name,
            "default": 1,
            "mode_of_payment": "Cash",
        })
    world.mode_accounts[("Cash", COMPANY)] = CASH
    world.items[ITEM] = {"is_stock_item": 1}
    world.stock[(ITEM, WAREHOUSE)] = 0
    original_item = Child({
        "item_code": ITEM,
        "qty": 2,
        "stock_qty": 2,
        "rate": 10,
        "conversion_factor": 1,
        "warehouse": WAREHOUSE,
    })
    original = Document({
        "doctype": "Sales Invoice",
        "name": SOURCE_INVOICE,
        "docstatus": 1,
        "customer": CUSTOMER,
        "company": COMPANY,
        "conversion_rate": 1.0,
        "update_stock": 1,
        "is_return": 0,
        "is_pos": 1,
        "pos_profile": DENIED,
    })
    original.items = [original_item]
    original.docstatus = 1
    world.documents[("Sales Invoice", SOURCE_INVOICE)] = original
    world.persisted_status[("Sales Invoice", SOURCE_INVOICE)] = 1


def _return_payload(profile_name):
    return {
        "doctype": "Sales Invoice",
        "is_pos": 1,
        "company": COMPANY,
        "pos_profile": profile_name,
        "currency": "USD",
        "conversion_rate": 1.0,
        "customer": CUSTOMER,
        "is_return": 1,
        "return_against": SOURCE_INVOICE,
        "update_stock": 0,
        "posa_allow_return": 1,
        "items": [{
            "item_code": ITEM,
            "qty": -2,
            "rate": 10,
            "conversion_factor": 1,
            "warehouse": WAREHOUSE,
            "income_account": "Sales - TC",
        }],
        "payments": [{
            "mode_of_payment": "Cash",
            "amount": 0,
            "default": 1,
            "account": CASH,
        }],
        "loyalty_amount": 0,
        "total": -20,
    }


def _store_return_draft(profile_name):
    draft = Document(_return_payload(profile_name))
    draft.name = "ACC-SINV-DRAFT-1"
    draft.docstatus = 0
    draft.is_return = 1
    draft.pos_profile = profile_name
    world.documents[("Sales Invoice", draft.name)] = draft
    world.persisted_status[("Sales Invoice", draft.name)] = 0
    return draft


def _cash_credits():
    return [
        entry for entry in world.gl_entries
        if entry.get("account") == CASH and flt(entry.get("credit")) > 0
    ]


def _customer_credits():
    return [
        entry for entry in world.gl_entries
        if entry.get("party") == CUSTOMER and flt(entry.get("credit")) > 0
    ]


class ReturnSwitchTest(unittest.TestCase):
    def setUp(self):
        _seed()

    def test_draft_save_rejects_return_when_profile_disallows_it(self):
        before = list(world.documents)
        with self.assertRaises((ValidationError, PermissionError)):
            save_draft_invoice(json.dumps(_return_payload(DENIED)))
        self.assertEqual(list(world.documents), before)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)
        self.assertIn(DENIED, world.profile_reads)

    def test_submit_rejects_return_before_refund_or_restock(self):
        draft = _store_return_draft(DENIED)
        payload = _return_payload(DENIED)
        payload["name"] = draft.name
        before_status = world.documents[("Sales Invoice", draft.name)].docstatus
        with self.assertRaises((ValidationError, PermissionError)):
            submit_invoice(json.dumps(payload))
        stored = world.documents[("Sales Invoice", draft.name)]
        self.assertEqual(stored.docstatus, before_status)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)
        self.assertEqual(world.enqueued, [])
        self.assertIn(DENIED, world.profile_reads)

    def test_submit_checks_the_stored_invoice_profile_not_the_payload_profile(self):
        draft = _store_return_draft(DENIED)
        payload = _return_payload(ALLOWED)
        payload["name"] = draft.name
        payload["pos_profile"] = ALLOWED
        with self.assertRaises((ValidationError, PermissionError)):
            submit_invoice(json.dumps(payload))
        stored = world.documents[("Sales Invoice", draft.name)]
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(stored.pos_profile, DENIED)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)

    def test_update_rejects_existing_return_when_profile_disallows_it(self):
        draft = _store_return_draft(DENIED)
        payload = _return_payload(DENIED)
        payload["name"] = draft.name
        before_qty = world.documents[("Sales Invoice", draft.name)].items[0].qty
        with self.assertRaises((ValidationError, PermissionError)):
            update_invoice(json.dumps(payload))
        stored = world.documents[("Sales Invoice", draft.name)]
        self.assertEqual(stored.items[0].qty, before_qty)
        self.assertEqual(world.gl_entries, [])
        self.assertIn(DENIED, world.profile_reads)

    def test_background_submit_rejects_return_when_profile_disallows_it(self):
        world.permission_granted = True
        draft = _store_return_draft(DENIED)
        with self.assertRaises((ValidationError, PermissionError)):
            submit_in_background_job(draft.name)
        stored = world.documents[("Sales Invoice", draft.name)]
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)
        self.assertIn(DENIED, world.profile_reads)

    def test_background_queue_is_not_used_for_a_disallowed_return(self):
        world.profiles[DENIED]["posa_allow_submissions_in_background_job"] = 1
        draft = _store_return_draft(DENIED)
        payload = _return_payload(DENIED)
        payload["name"] = draft.name
        with self.assertRaises((ValidationError, PermissionError)):
            submit_invoice(json.dumps(payload))
        self.assertEqual(world.enqueued, [])
        self.assertEqual(world.documents[("Sales Invoice", draft.name)].docstatus, 0)
        self.assertEqual(world.gl_entries, [])

    def test_omitted_profile_uses_the_cashier_default_profile(self):
        payload = _return_payload(DENIED)
        payload["pos_profile"] = None
        before = list(world.documents)
        with self.assertRaises((ValidationError, PermissionError)):
            save_draft_invoice(json.dumps(payload))
        self.assertEqual(list(world.documents), before)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)
        self.assertIn(DENIED, world.profile_reads)

    def test_client_supplied_allow_flag_does_not_override_the_profile(self):
        payload = _return_payload(DENIED)
        payload["posa_allow_return"] = 1
        before = list(world.documents)
        with self.assertRaises((ValidationError, PermissionError)):
            save_draft_invoice(json.dumps(payload))
        self.assertEqual(list(world.documents), before)
        self.assertFalse(any(
            cint(getattr(doc, "is_return", 0)) and getattr(doc, "name", None) != SOURCE_INVOICE
            for doc in world.documents.values()
        ))

    def test_allowed_return_credits_customer_and_restocks(self):
        world.permission_granted = False
        saved = save_draft_invoice(json.dumps(_return_payload(ALLOWED)))
        self.assertTrue(cint(saved.is_return))
        self.assertEqual(saved.return_against, SOURCE_INVOICE)
        self.assertEqual(saved.pos_profile, ALLOWED)
        self.assertLess(flt(saved.grand_total), 0)
        submit_payload = _return_payload(ALLOWED)
        submit_payload["name"] = saved.name
        submit_payload["payments"] = [{
            "mode_of_payment": "Cash",
            "amount": saved.grand_total,
            "default": 1,
            "account": CASH,
        }]
        submit_invoice(json.dumps(submit_payload))
        stored = world.documents[("Sales Invoice", saved.name)]
        self.assertEqual(cint(stored.docstatus), 1)
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 2)
        customer_credits = _customer_credits()
        self.assertTrue(customer_credits)
        self.assertEqual(flt(customer_credits[0]["credit"]), abs(flt(saved.grand_total)))
        cash_credits = _cash_credits()
        self.assertTrue(cash_credits)
        self.assertEqual(flt(cash_credits[0]["credit"]), abs(flt(saved.grand_total)))

    def test_sale_still_saves_when_returns_are_off(self):
        payload = _return_payload(DENIED)
        payload["is_return"] = 0
        payload["return_against"] = None
        payload["items"] = [{
            "item_code": ITEM,
            "qty": 1,
            "rate": 10,
            "conversion_factor": 1,
            "warehouse": WAREHOUSE,
        }]
        payload["payments"] = [{
            "mode_of_payment": "Cash",
            "amount": 10,
            "default": 1,
            "account": CASH,
        }]
        saved = save_draft_invoice(json.dumps(payload))
        self.assertTrue(saved.name)
        self.assertFalse(cint(saved.is_return))
        self.assertEqual(cint(saved.docstatus), 0)
        self.assertEqual(world.gl_entries, [])
        self.assertEqual(world.stock[(ITEM, WAREHOUSE)], 0)

    def test_update_of_a_sale_still_saves_when_returns_are_off(self):
        sale = Document({
            "doctype": "Sales Invoice",
            "name": "ACC-SINV-SALE-1",
            "docstatus": 0,
            "is_return": 0,
            "is_pos": 1,
            "pos_profile": DENIED,
            "customer": CUSTOMER,
            "company": COMPANY,
            "conversion_rate": 1.0,
        })
        sale.items = [Child({
            "item_code": ITEM,
            "qty": 1,
            "rate": 10,
            "conversion_factor": 1,
            "warehouse": WAREHOUSE,
        })]
        world.documents[("Sales Invoice", sale.name)] = sale
        world.persisted_status[("Sales Invoice", sale.name)] = 0
        payload = {
            "name": sale.name,
            "customer": CUSTOMER,
            "discount_amount": 0,
            "items": [{
                "item_code": ITEM,
                "qty": 2,
                "rate": 10,
                "conversion_factor": 1,
                "warehouse": WAREHOUSE,
            }],
        }
        updated = update_invoice(json.dumps(payload))
        self.assertEqual(updated.items[0].qty, 2)
        self.assertEqual(world.gl_entries, [])


if __name__ == "__main__":
    unittest.main()
