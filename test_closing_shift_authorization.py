# -*- coding: utf-8 -*-
"""Authorization tests for client-supplied documents on shift close.

These tests fail while submit_closing_shift and save_draft_invoice accept a
caller-supplied document, disable permission checks, and save or submit it.
They pass once those methods refuse to persist a document the caller is not
allowed to create or submit.

The Frappe gate and document lifecycle below follow frappe v13.0.0
(3932d1a966ee4aed72689cba68329f133457b110) and v12.18.0
(a27335fb3bb5718cb598d64296df0b160bf99c64): whitelist registration, Guest
rejection, get_doc(dict) using the dict's doctype, and Document.has_permission
returning True when flags.ignore_permissions is set. Posting effects follow
ERPNext v13.0.0 (d05686d27d490e090182f11682b35d0b0160c263) on_submit for
Sales Invoice, Journal Entry, Payment Entry, and Stock Entry. Role permissions
are the DocPerm rows shipped in those ERPNext doctypes and in this app's
POS Closing Shift doctype.
"""

from __future__ import unicode_literals

import copy
import json
import sys
import types
import unittest


class PermissionError(Exception):
    pass


class ValidationError(Exception):
    pass


class Flags(object):
    def __init__(self):
        self.ignore_permissions = False
        self.ignore_account_permission = False


class Row(object):
    def __init__(self, data):
        for key, value in data.items():
            setattr(self, key, value)

    def get(self, key, default=None):
        return getattr(self, key, default)


class Document(object):
    def __init__(self, data):
        self.flags = Flags()
        self.doctype = data.get("doctype")
        self.name = data.get("name")
        self.docstatus = data.get("docstatus") or 0
        # Unset DocType fields are None after init_valid_columns (base_document.py:277-287).
        self.is_return = data.get("is_return")
        self._action = None
        for key, value in data.items():
            if isinstance(value, list):
                value = [Row(item) if isinstance(item, dict) else item for item in value]
            setattr(self, key, value)

    def get(self, key, default=None):
        return getattr(self, key, default)

    def set(self, key, value):
        setattr(self, key, value)

    def set_missing_values(self):
        return None

    def has_permission(self, permtype="read"):
        # frappe v13 document.py:193-195. The flag skips the DocPerm check.
        if self.flags.ignore_permissions:
            return True
        return role_allows(frappe.session.user, self.doctype, permtype)

    def check_permission(self, permtype="read"):
        if not self.has_permission(permtype):
            raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

    def insert(self):
        self.check_permission("create")
        if not self.name:
            DB.seq += 1
            self.name = "{0}-{1}".format(self.doctype, DB.seq)
        self.docstatus = self.docstatus or 0
        self.run_method("validate")
        DB.remember(self)
        return self

    def save(self):
        if not self.name:
            return self.insert()
        previous = DB.status.get((self.doctype, self.name), 0)
        self.check_permission("write")
        # frappe v13 document.py:732-737. 0 -> 1 checks submit permission.
        if previous == 0 and self.docstatus == 1:
            self._action = "submit"
            self.check_permission("submit")
        elif previous == 0 and self.docstatus == 0:
            self._action = "save"
        self.run_method("validate")
        if self._action == "submit":
            self.run_method("on_submit")
        DB.remember(self)
        return self

    def submit(self):
        # frappe v13 document.py:915-917.
        self.docstatus = 1
        return self.save()

    def run_method(self, method):
        fn = getattr(self, method, None)
        if fn:
            fn()


class SalesInvoice(Document):
    def on_submit(self):
        # erpnext sales_invoice.py:209-213 and selling_controller.py:344-368.
        if int(self.update_stock or 0) == 1:
            for item in self.items or []:
                if int(getattr(item, "is_stock_item", 1) or 0) == 1 and flt(item.qty):
                    key = (item.item_code, item.warehouse)
                    DB.bins[key] = DB.bins.get(key, 0) - flt(item.qty)
                    DB.stock.append({
                        "voucher_type": self.doctype,
                        "voucher_no": self.name,
                        "item_code": item.item_code,
                        "warehouse": item.warehouse,
                        "actual_qty": -flt(item.qty),
                    })
        amount = flt(getattr(self, "grand_total", None))
        if not amount:
            amount = sum(flt(item.qty) * flt(item.rate) for item in (self.items or []))
        DB.gl.append({"voucher_type": self.doctype, "voucher_no": self.name, "debit": amount})
        DB.gl.append({"voucher_type": self.doctype, "voucher_no": self.name, "credit": amount})


class JournalEntry(Document):
    def validate(self):
        # erpnext journal_entry.py:389-397.
        accounts = self.accounts or []
        if not accounts:
            frappe.throw("Accounts table is empty")
        debit = sum(flt(row.debit) for row in accounts)
        credit = sum(flt(row.credit) for row in accounts)
        if debit != credit or not debit:
            frappe.throw("Total Debit must be equal to Total Credit")

    def on_submit(self):
        # erpnext journal_entry.py:57-60 and 527-557.
        for row in self.accounts or []:
            if flt(row.debit) or flt(row.credit):
                DB.gl.append({
                    "voucher_type": self.doctype,
                    "voucher_no": self.name,
                    "account": row.account,
                    "debit": flt(row.debit),
                    "credit": flt(row.credit),
                })


class PaymentEntry(Document):
    def on_submit(self):
        # erpnext payment_entry.py:67-71.
        if flt(self.difference_amount):
            frappe.throw("Difference Amount must be zero")
        DB.gl.append({
            "voucher_type": self.doctype,
            "voucher_no": self.name,
            "account": self.paid_from,
            "credit": flt(self.paid_amount),
        })
        DB.gl.append({
            "voucher_type": self.doctype,
            "voucher_no": self.name,
            "account": self.paid_to,
            "debit": flt(self.received_amount),
        })


class StockEntry(Document):
    def on_submit(self):
        # erpnext stock_entry.py:93-94 and 710-724.
        for item in self.items or []:
            if getattr(item, "s_warehouse", None) and flt(item.qty):
                key = (item.item_code, item.s_warehouse)
                DB.bins[key] = DB.bins.get(key, 0) - flt(item.qty)
                DB.stock.append({
                    "voucher_type": self.doctype,
                    "voucher_no": self.name,
                    "item_code": item.item_code,
                    "warehouse": item.s_warehouse,
                    "actual_qty": -flt(item.qty),
                })


CONTROLLERS = {
    "Sales Invoice": SalesInvoice,
    "Journal Entry": JournalEntry,
    "Payment Entry": PaymentEntry,
    "Stock Entry": StockEntry,
}

# DocPerm rows that grant create or submit. "All" is not among them.
DOCPERMS = {
    "Sales Invoice": {
        "Accounts Manager": {"create", "read", "write", "submit"},
        "Accounts User": {"create", "read", "write", "submit"},
    },
    "Journal Entry": {
        "Accounts User": {"create", "read", "write", "submit"},
        "Accounts Manager": {"create", "read", "write", "submit"},
    },
    "Payment Entry": {
        "Accounts User": {"create", "read", "write", "submit"},
        "Accounts Manager": {"create", "read", "write", "submit"},
    },
    "Stock Entry": {
        "Stock User": {"create", "read", "write", "submit"},
        "Stock Manager": {"create", "read", "write", "submit"},
        "Manufacturing User": {"create", "read", "write", "submit"},
        "Manufacturing Manager": {"create", "read", "write", "submit"},
    },
    "POS Closing Shift": {
        "System Manager": {"create", "read", "write", "submit"},
        "Sales Manager": {"create", "read", "write", "submit"},
        "Administrator": {"create", "read", "write", "submit"},
    },
    "POS Opening Shift": {
        "System Manager": {"create", "read", "write", "submit"},
        "Sales Manager": {"create", "read", "write", "submit"},
        "Administrator": {"create", "read", "write", "submit"},
    },
}

USERS = {
    "Guest": [],
    "sales.user@example.com": ["All", "Sales User"],
    "sales.manager@example.com": ["All", "Sales Manager"],
    "Administrator": ["Administrator"],
}


def flt(value, precision=None):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def role_allows(user, doctype, permtype):
    # frappe v13 permissions.py:55-75. Administrator bypasses DocPerm.
    if user == "Administrator":
        return True
    allowed = set()
    for role in USERS.get(user, []):
        allowed |= DOCPERMS.get(doctype, {}).get(role, set())
    return permtype in allowed


class Database(object):
    def __init__(self):
        self.reset()

    def reset(self):
        self.docs = {}
        self.status = {}
        self.bins = {("ITEM-1", "Stores"): 5.0}
        self.gl = []
        self.stock = []
        self.seq = 0
        self._snap = None

    def remember(self, doc):
        self.docs[(doc.doctype, doc.name)] = doc
        # Previous docstatus is the value stored before this save, matching
        # frappe v13 document.py:697-710, which reads docstatus from the database.
        self.status[(doc.doctype, doc.name)] = doc.docstatus

    def begin(self):
        self._snap = (
            copy.deepcopy(self.docs),
            copy.deepcopy(self.status),
            copy.deepcopy(self.bins),
            copy.deepcopy(self.gl),
            copy.deepcopy(self.stock),
            self.seq,
        )

    def rollback(self):
        if self._snap is not None:
            self.docs, self.status, self.bins, self.gl, self.stock, self.seq = self._snap

    def commit(self):
        self._snap = None

    def names(self, doctype):
        return [name for (dt, name) in self.docs if dt == doctype]


DB = Database()


def get_doc(*args, **kwargs):
    # frappe v13 document.py:52-74. A dict's doctype selects the controller.
    if args and isinstance(args[0], Document):
        return args[0]
    if args and isinstance(args[0], dict):
        kwargs = args[0]
    elif args and isinstance(args[0], str) and len(args) > 1 and not isinstance(args[1], dict):
        found = DB.docs.get((args[0], args[1]))
        if found is None:
            raise ValidationError("{0} {1} not found".format(args[0], args[1]))
        return found
    if "doctype" not in kwargs:
        raise ValueError('"doctype" is a required key')
    cls = CONTROLLERS.get(kwargs["doctype"], Document)
    return cls(kwargs)


def throw(message, exc=None, title=None, as_list=False):
    raise (exc or ValidationError)(message)


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    # frappe v13 __init__.py:539-569. Registers the method; does not check DocPerm.
    def inner(fn):
        frappe.whitelisted.append(fn)
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn
    return inner


def install_frappe_stub():
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.whitelist = whitelist
    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.get_doc = get_doc
    frappe_mod.throw = throw
    frappe_mod._ = lambda message, *args, **kwargs: message
    frappe_mod.bold = lambda text: text
    frappe_mod.PermissionError = PermissionError
    frappe_mod.ValidationError = ValidationError
    frappe_mod.flags = Flags()
    frappe_mod.session = types.SimpleNamespace(user="Guest")
    frappe_mod.db = types.SimpleNamespace(
        get_value=lambda *args, **kwargs: None,
        sql=lambda *args, **kwargs: [],
        exists=lambda *args, **kwargs: False,
        get_all=lambda *args, **kwargs: [],
    )
    frappe_mod.get_all = lambda *args, **kwargs: []
    frappe_mod.get_value = lambda *args, **kwargs: None
    frappe_mod.publish_realtime = lambda *args, **kwargs: None
    frappe_mod.utils = types.ModuleType("frappe.utils")
    frappe_mod.utils.flt = flt
    frappe_mod.utils.getdate = lambda *args, **kwargs: None
    frappe_mod.utils.get_datetime = lambda *args, **kwargs: None
    frappe_mod.utils.nowdate = lambda *args, **kwargs: "2021-03-07"
    frappe_mod.utils.now_datetime = lambda *args, **kwargs: "2021-03-07 00:00:00"
    frappe_mod.utils.cint = lambda value: int(value or 0)
    frappe_mod.utils.get_datetime_str = lambda value: str(value)
    jobs = types.ModuleType("frappe.utils.background_jobs")
    jobs.enqueue = lambda *args, **kwargs: None
    model = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = Document
    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.utils"] = frappe_mod.utils
    sys.modules["frappe.utils.background_jobs"] = jobs
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document_mod

    erpnext = types.ModuleType("erpnext")
    controllers = types.ModuleType("erpnext.controllers")
    taxes = types.ModuleType("erpnext.controllers.taxes_and_totals")
    taxes.get_itemised_tax_breakup_data = lambda *args, **kwargs: []
    accounts = types.ModuleType("erpnext.accounts")
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *args, **kwargs: None
    stock = types.ModuleType("erpnext.stock")
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *args, **kwargs: {}
    for name, module in (
        ("erpnext", erpnext),
        ("erpnext.controllers", controllers),
        ("erpnext.controllers.taxes_and_totals", taxes),
        ("erpnext.accounts", accounts),
        ("erpnext.accounts.party", party),
        ("erpnext.stock", stock),
        ("erpnext.stock.get_item_details", item_details),
    ):
        sys.modules[name] = module
    return frappe_mod


frappe = install_frappe_stub()

from posawesome.posawesome.api.posapp import save_draft_invoice
from posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift import (
    submit_closing_shift,
)


def call_whitelisted(user, method, kwargs):
    """Match frappe v13 handler.py:78-93 and app.py:52-95 commit/rollback."""
    frappe.session.user = user
    DB.begin()
    try:
        if user == "Guest":
            if method not in frappe.guest_methods:
                raise PermissionError("Not permitted")
        elif method not in frappe.whitelisted:
            raise PermissionError("Not permitted")
        result = method(**kwargs)
    except Exception:
        DB.rollback()
        raise
    else:
        DB.commit()
        return result


def sales_invoice_payload():
    return {
        "doctype": "Sales Invoice",
        "customer": "Walk-in Customer",
        "company": "Biz",
        "update_stock": 1,
        "items": [{
            "item_code": "ITEM-1",
            "qty": 2,
            "rate": 10,
            "warehouse": "Stores",
            "is_stock_item": 1,
        }],
    }


def journal_entry_payload():
    return {
        "doctype": "Journal Entry",
        "company": "Biz",
        "accounts": [
            {"account": "Debtors - B", "debit": 15, "credit": 0},
            {"account": "Sales - B", "debit": 0, "credit": 15},
        ],
    }


def payment_entry_payload():
    return {
        "doctype": "Payment Entry",
        "company": "Biz",
        "paid_from": "Debtors - B",
        "paid_to": "Cash - B",
        "paid_amount": 15,
        "received_amount": 15,
        "difference_amount": 0,
    }


def stock_entry_payload():
    return {
        "doctype": "Stock Entry",
        "company": "Biz",
        "stock_entry_type": "Material Issue",
        "items": [{
            "item_code": "ITEM-1",
            "qty": 2,
            "s_warehouse": "Stores",
        }],
    }


class ClosingShiftAuthorizationTest(unittest.TestCase):
    def setUp(self):
        DB.reset()
        frappe.session.user = "Guest"
        frappe.flags.ignore_account_permission = False

    def assert_no_financial_side_effects(self):
        for doctype in ("Sales Invoice", "Journal Entry", "Payment Entry", "Stock Entry", "GL Entry"):
            self.assertEqual(DB.names(doctype), [], "{0} was persisted".format(doctype))
        self.assertEqual(DB.gl, [])
        self.assertEqual(DB.stock, [])
        self.assertEqual(DB.bins[("ITEM-1", "Stores")], 5.0)

    def invoke(self, user, method, kwargs):
        try:
            return call_whitelisted(user, method, kwargs)
        except (PermissionError, ValidationError):
            return None

    def test_guest_cannot_call_submit_closing_shift(self):
        self.assertIn(submit_closing_shift, frappe.whitelisted)
        self.assertNotIn(submit_closing_shift, frappe.guest_methods)
        with self.assertRaises(PermissionError):
            call_whitelisted("Guest", submit_closing_shift, {
                "closing_shift": json.dumps(sales_invoice_payload()),
            })
        self.assert_no_financial_side_effects()

    def test_sales_user_cannot_post_sales_invoice_through_shift_close(self):
        self.assertFalse(role_allows("sales.user@example.com", "Sales Invoice", "create"))
        self.assertFalse(role_allows("sales.user@example.com", "Sales Invoice", "submit"))
        self.invoke("sales.user@example.com", submit_closing_shift, {
            "closing_shift": json.dumps(sales_invoice_payload()),
        })
        self.assert_no_financial_side_effects()

    def test_sales_manager_permission_does_not_authorize_a_different_document(self):
        # Sales Manager may submit a POS Closing Shift, and must not be able to
        # spend that permission on a Sales Invoice carried in the same payload.
        self.assertTrue(role_allows("sales.manager@example.com", "POS Closing Shift", "submit"))
        self.assertFalse(role_allows("sales.manager@example.com", "Sales Invoice", "submit"))
        payload = sales_invoice_payload()
        payload["pos_opening_shift"] = "OS-OWN"
        payload["pos_profile"] = "Main"
        self.invoke("sales.manager@example.com", submit_closing_shift, {
            "closing_shift": json.dumps(payload),
        })
        self.assert_no_financial_side_effects()

    def test_sales_user_cannot_post_journal_payment_or_stock_documents(self):
        user = "sales.user@example.com"
        for doctype in ("Journal Entry", "Payment Entry", "Stock Entry"):
            self.assertFalse(role_allows(user, doctype, "create"))
            self.assertFalse(role_allows(user, doctype, "submit"))
        payloads = (
            journal_entry_payload(),
            payment_entry_payload(),
            stock_entry_payload(),
        )
        for payload in payloads:
            with self.subTest(doctype=payload["doctype"]):
                DB.reset()
                self.invoke(user, submit_closing_shift, {
                    "closing_shift": json.dumps(payload),
                })
                self.assert_no_financial_side_effects()

    def test_save_draft_invoice_cannot_insert_client_chosen_doctype(self):
        user = "sales.user@example.com"
        for payload in (
            sales_invoice_payload(),
            journal_entry_payload(),
            payment_entry_payload(),
            stock_entry_payload(),
        ):
            with self.subTest(doctype=payload["doctype"]):
                DB.reset()
                self.assertFalse(role_allows(user, payload["doctype"], "create"))
                self.invoke(user, save_draft_invoice, {"data": json.dumps(payload)})
                self.assertEqual(DB.names(payload["doctype"]), [])
                self.assert_no_financial_side_effects()


if __name__ == "__main__":
    unittest.main()
