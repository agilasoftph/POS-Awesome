# -*- coding: utf-8 -*-
"""Authorization tests for POS Awesome draft invoices and the handlers that share that bug.

Run from the repository root:

    python tests/test_draft_invoice_authorization.py

These tests fail while the vulnerability is present and pass once it is fixed.

The Frappe/ERPNext process is not installed in this environment. The stand-in below
follows the framework copies this app targets (Frappe v12.15.0 and v13.0.0-beta.11,
ERPNext v12.18.0 and v13.0.0-beta.13): whitelisted methods are reachable by any
logged-in user, Document.save/insert/submit enforce DocType permissions unless
flags.ignore_permissions is set, and a submitted Sales Invoice posts a receivable
debit, an income credit, and a negative stock ledger entry when update stock is on.

Reviewed and not given a case of their own:
- delete_invoice uses force=1, which skips link checks only. Permission is still
  checked in frappe.model.delete_doc.check_permission_and_not_submitted.
- set_customer_info and create_opening_voucher call save/submit without
  ignore_permissions, so the framework permission check still runs.
"""

from __future__ import unicode_literals

import copy
import json
import sys
import types
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


# Users. None of these are Administrator, and none are Guest.
OUTSIDER = "outsider@example.com"
CASHIER = "cashier@example.com"
PROFILE_NO_CREATE = "member-without-create@example.com"
WRITER_OFF_PROFILE = "writer-not-on-profile@example.com"
PLANTER = "planter@example.com"
CLOSER_ONLY = "closer-only@example.com"

PROFILE = "Main Profile"
SHIFT = "OS-0001"
CUSTOMER = "Walk-in Customer"
OTHER_CUSTOMER = "Other Customer"
ITEM = "ITEM-1"
WAREHOUSE = "Stores - ACME"
PARTY_ACCOUNT = "Debtors - ACME"
INCOME_ACCOUNT = "Sales - ACME"
PETTY_CASH = "Petty Cash - ACME"
OWNER_DRAW = "Owner Draw - ACME"
CASH_ACCOUNT = "Cash - ACME"
COMPANY = "Acme"


def _module(name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class _dict(dict):
    """Same attribute access as frappe._dict in Frappe v12.15.0."""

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


class ValidationError(Exception):
    pass


class PermissionError(ValidationError):
    pass


class LinkValidationError(ValidationError):
    pass


class DoesNotExistError(Exception):
    pass


def flt(value, precision=None):
    if value in (None, ""):
        return 0.0
    return float(value)


def cint(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _(message, lang=None):
    return message


class MemoryDB(object):
    def __init__(self):
        self.rows = {}
        self.gl = []
        self.sle = []
        self.audit = []
        self._seq = 0

    def clear_transactions(self):
        self.gl = []
        self.sle = []
        self.audit = []
        self.rows.pop("Sales Invoice", None)
        self.rows.pop("Journal Entry", None)
        self.rows.pop("Payment Entry", None)
        self.rows.pop("ToDo", None)
        self.rows.pop("Customer", None)
        self.rows.pop("POS Closing Shift", None)

    def next_name(self, doctype):
        self._seq += 1
        return "{0}-{1:05d}".format(doctype.upper().replace(" ", "-"), self._seq)

    def add(self, data):
        stored = copy.deepcopy(data)
        self.rows.setdefault(stored["doctype"], []).append(stored)
        return stored

    def overwrite(self, data):
        stored = copy.deepcopy(data)
        bucket = self.rows.setdefault(stored["doctype"], [])
        for index, row in enumerate(bucket):
            if row.get("name") == stored.get("name"):
                bucket[index] = stored
                return stored
        bucket.append(stored)
        return stored

    def find(self, doctype, name):
        for row in self.rows.get(doctype, []):
            if row.get("name") == name:
                return copy.deepcopy(row)
        return None

    def of(self, doctype):
        return [copy.deepcopy(row) for row in self.rows.get(doctype, [])]

    def match(self, row, filters):
        if not filters:
            return True
        for key, expected in filters.items():
            value = row.get(key)
            if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
                if value not in expected[1]:
                    return False
            elif value != expected:
                return False
        return True

    def get_value(self, doctype, name, fieldname, as_dict=False):
        row = None
        if isinstance(name, dict):
            for candidate in self.rows.get(doctype, []):
                if self.match(candidate, name):
                    row = candidate
                    break
        else:
            for candidate in self.rows.get(doctype, []):
                if candidate.get("name") == name:
                    row = candidate
                    break
        if row is None:
            return None
        if isinstance(fieldname, (list, tuple)):
            values = {field: row.get(field) for field in fieldname}
            return _dict(values) if as_dict else values
        if fieldname in (None, "*"):
            return _dict(row) if as_dict else dict(row)
        return row.get(fieldname)

    def exists(self, doctype, name=None):
        if isinstance(name, dict):
            return any(self.match(row, name) for row in self.rows.get(doctype, []))
        if name is None:
            return bool(self.rows.get(doctype))
        return self.find(doctype, name) is not None

    def get_all(self, doctype, filters=None, fields=None, **kwargs):
        matched = []
        for row in self.rows.get(doctype, []):
            if self.match(row, filters):
                if fields:
                    matched.append(_dict({field: row.get(field) for field in fields}))
                else:
                    matched.append(_dict({"name": row.get("name")}))
        return matched

    def sql(self, query, values=None, as_dict=0):
        text = " ".join(query.split())
        if "from `tabSales Invoice`" in text and "docstatus = 1" in text:
            shift = values[0] if values else None
            found = []
            for row in self.rows.get("Sales Invoice", []):
                if row.get("docstatus") == 1 and row.get("posa_pos_opening_shift") == shift:
                    found.append({"name": row.get("name")})
            return found if as_dict else [(row["name"],) for row in found]
        raise AssertionError("SQL not modeled for this test: {0}".format(text))


DB = MemoryDB()
PERMISSIONS = {}


def _install_framework():
    frappe = _module("frappe")
    frappe._dict = _dict
    frappe.whitelist = None  # set below once the decorator can see the module
    frappe._ = _
    frappe.ValidationError = ValidationError
    frappe.PermissionError = PermissionError
    frappe.LinkValidationError = LinkValidationError
    frappe.DoesNotExistError = DoesNotExistError
    frappe.whitelisted = []
    frappe.guest_methods = []
    frappe.session = _dict(user=OUTSIDER)
    frappe.flags = _dict()
    frappe.local = _dict()
    frappe.db = _dict()

    def throw(message, exc=None):
        raise (exc or ValidationError)(message)

    frappe.throw = throw
    frappe.msgprint = lambda *args, **kwargs: None

    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        if not methods:
            methods = ["GET", "POST", "PUT", "DELETE"]

        def inner(fn):
            frappe.whitelisted.append(fn)
            fn.allow_guest = allow_guest
            if allow_guest:
                frappe.guest_methods.append(fn)
            return fn

        return inner

    frappe.whitelist = whitelist

    utils = _module("frappe.utils")
    utils.flt = flt
    utils.cint = cint
    utils.getdate = lambda value=None: value or "2021-03-07"
    utils.nowdate = lambda: "2021-03-07"
    utils.now_datetime = lambda: "2021-03-07 10:00:00"
    utils.get_datetime = lambda value=None: value or "2021-03-07 10:00:00"
    utils.get_datetime_str = lambda value=None: str(value or "2021-03-07 10:00:00")
    frappe.utils = utils

    _module("frappe.utils.background_jobs", enqueue=lambda *args, **kwargs: None)
    model = _module("frappe.model")
    document_module = _module("frappe.model.document")
    frappe.model = model
    model.document = document_module

    class Child(object):
        def __init__(self, data):
            self.__dict__.update(data or {})

        def get(self, key, default=None):
            return self.__dict__.get(key, default)

        def precision(self, fieldname):
            return None

    class Document(object):
        def __init__(self, *args, **kwargs):
            self.flags = _dict()
            self._action = "save"
            self.docstatus = 0
            self.name = None
            self.doctype = None
            if args and isinstance(args[0], str):
                self._init_from_name(args)
                return
            data = args[0] if args else kwargs
            self._apply(data)

        def _init_from_name(self, args):
            self.doctype = args[0]
            if len(args) == 1:
                self.name = args[0]
                return
            if isinstance(args[1], dict):
                raise DoesNotExistError(args[1])
            loaded = DB.find(args[0], args[1])
            if loaded is None:
                raise DoesNotExistError(args[1])
            self._apply(loaded)
            self.doctype = args[0]
            self.name = args[1]
            self.flags = _dict()

        def _apply(self, data):
            for key, value in (data or {}).items():
                if isinstance(value, list):
                    children = []
                    for item in value:
                        children.append(Child(item) if isinstance(item, dict) else item)
                    self.__dict__[key] = children
                else:
                    self.__dict__[key] = value
            if self.__dict__.get("docstatus") is None:
                self.docstatus = 0

        def get(self, key, default=None):
            return self.__dict__.get(key, default)

        def set(self, key, value):
            self.__dict__[key] = value

        def update(self, data):
            self._apply(data)
            return self

        def as_dict(self):
            data = _dict()
            for key, value in self.__dict__.items():
                if key in ("flags",) or key.startswith("_"):
                    continue
                if isinstance(value, list):
                    copied = []
                    for item in value:
                        copied.append(_dict(item.__dict__) if isinstance(item, Child) else item)
                    data[key] = copied
                else:
                    data[key] = value
            for key in ("taxes", "payments", "items", "accounts"):
                data.setdefault(key, [])
            data.setdefault("change_amount", 0)
            data.setdefault("grand_total", 0)
            data.setdefault("net_total", 0)
            data.setdefault("total_qty", 0)
            return data

        def to_row(self):
            row = {"doctype": self.doctype, "name": self.name, "docstatus": cint(self.docstatus)}
            for key, value in self.__dict__.items():
                if key in ("flags",) or key.startswith("_"):
                    continue
                if isinstance(value, list):
                    copied = []
                    for item in value:
                        copied.append(dict(item.__dict__) if isinstance(item, Child) else item)
                    row[key] = copied
                else:
                    row[key] = value
            row["doctype"] = self.doctype
            row["name"] = self.name
            row["docstatus"] = cint(self.docstatus)
            return row

        def has_permission(self, permtype="read", verbose=False):
            # Frappe v12.15.0 document.py:187 and v13.0.0-beta.11 document.py:194.
            if self.flags.ignore_permissions:
                return True
            return has_permission(self.doctype, permtype, self)

        def check_permission(self, permtype="read", permlevel=None):
            DB.audit.append({
                "doctype": self.doctype,
                "name": self.name,
                "permtype": permtype,
                "ignore_permissions": bool(self.flags.ignore_permissions),
                "user": frappe.session.user,
            })
            if not self.has_permission(permtype):
                raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

        def check_if_latest(self):
            # Frappe v12.15.0 document.py:629-668 and check_docstatus_transition.
            self._action = "save"
            if not self.__dict__.get("__islocal"):
                previous = DB.find(self.doctype, self.name)
                previous_status = cint(previous.get("docstatus")) if previous else 0
            else:
                previous_status = 0
            self._check_docstatus_transition(previous_status)

        def _check_docstatus_transition(self, docstatus):
            if not self.docstatus:
                self.docstatus = 0
            if docstatus == 0:
                if cint(self.docstatus) == 0:
                    self._action = "save"
                elif cint(self.docstatus) == 1:
                    self._action = "submit"
                    self.check_permission("submit")
                else:
                    raise ValidationError("Cannot change docstatus from 0 to 2")
            elif docstatus == 1:
                if cint(self.docstatus) == 1:
                    self._action = "update_after_submit"
                    self.check_permission("submit")
                elif cint(self.docstatus) == 2:
                    self._action = "cancel"
                    self.check_permission("cancel")
                else:
                    raise ValidationError("Cannot change docstatus from 1 to 0")

        def _validate_links(self):
            # Frappe v12.15.0 document.py:753. Only the links these cases set.
            if self.flags.ignore_links or self._action == "cancel":
                return
            if self.doctype != "Sales Invoice":
                return
            pairs = [
                ("customer", "Customer", self.get("customer")),
                ("pos_profile", "POS Profile", self.get("pos_profile")),
                ("posa_pos_opening_shift", "POS Opening Shift", self.get("posa_pos_opening_shift")),
                ("debit_to", "Account", self.get("debit_to")),
            ]
            for fieldname, target, value in pairs:
                if value and not DB.exists(target, value):
                    frappe.throw("Could not find {0} {1}".format(target, value), LinkValidationError)
            for item in self.get("items") or []:
                item_code = item.get("item_code")
                if item_code and not DB.exists("Item", item_code):
                    frappe.throw("Could not find Item {0}".format(item_code), LinkValidationError)
                income = item.get("income_account")
                if income and not DB.exists("Account", income):
                    frappe.throw("Could not find Account {0}".format(income), LinkValidationError)
                warehouse = item.get("warehouse")
                if warehouse and not DB.exists("Warehouse", warehouse):
                    frappe.throw("Could not find Warehouse {0}".format(warehouse), LinkValidationError)

        def run_method(self, method):
            handler = getattr(self, method, None)
            if handler:
                return handler()
            return None

        def run_before_save_methods(self):
            if self.flags.ignore_validate:
                return
            if self._action in ("save", "submit"):
                self.run_method("validate")

        def run_post_save_methods(self):
            if self._action == "save":
                self.run_method("on_update")
            elif self._action == "submit":
                self.run_method("on_update")
                self.run_method("on_submit")

        def insert(self, ignore_permissions=None, ignore_links=None, ignore_if_duplicate=False, ignore_mandatory=None):
            # Frappe v12.15.0 document.py:196 and v13 document.py:203. Permission is
            # checked before the row is written. ignore_permissions skips that check.
            if ignore_permissions is not None:
                self.flags.ignore_permissions = ignore_permissions
            self.__islocal = True
            self.check_permission("create")
            if not self.get("name"):
                self.name = DB.next_name(self.doctype)
            self.check_if_latest()
            self._validate_links()
            self.run_before_save_methods()
            DB.add(self.to_row())
            self.__islocal = False
            self.run_post_save_methods()
            return self

        def save(self, *args, **kwargs):
            return self._save(*args, **kwargs)

        def _save(self, ignore_permissions=None, ignore_version=None):
            if ignore_permissions is not None:
                self.flags.ignore_permissions = ignore_permissions
            if self.__dict__.get("__islocal") or not self.get("name"):
                return self.insert()
            self.check_permission("write")
            self.check_if_latest()
            self._validate_links()
            self.run_before_save_methods()
            DB.overwrite(self.to_row())
            self.run_post_save_methods()
            return self

        def submit(self):
            # Frappe v12.15.0 document.py:865 and v13 document.py:916.
            self.docstatus = 1
            return self.save()

        def set_missing_values(self, for_validate=False):
            raise AttributeError(self.doctype)

    class SalesInvoice(Document):
        def set_missing_values(self, for_validate=False):
            # ERPNext v12.18.0 sales_invoice.py:393 and :447, and v13.0.0-beta.13
            # sales_invoice.py:430 and :484. A non-POS invoice keeps the caller's
            # update_stock. A POS invoice copies update_stock from the profile
            # only when this is not the validate pass. debit_to is filled only
            # when the caller left it empty (sales_invoice.py:334).
            if cint(self.get("is_pos")) == 1 and self.get("pos_profile"):
                profile = DB.find("POS Profile", self.get("pos_profile")) or {}
                if not for_validate:
                    self.update_stock = cint(profile.get("update_stock"))
            if not self.get("debit_to") and self.get("customer"):
                self.debit_to = PARTY_ACCOUNT

        def validate(self):
            # ERPNext v12.18.0 accounts_controller.py:68 calls set_missing_values
            # again with for_validate=True, then calculate_taxes_and_totals.
            self.set_missing_values(for_validate=True)
            total = 0.0
            qty_total = 0.0
            for item in self.get("items") or []:
                amount = flt(item.get("qty")) * flt(item.get("rate"))
                item.base_net_amount = amount
                item.net_amount = amount
                total += amount
                qty_total += flt(item.get("qty"))
            self.grand_total = total
            self.base_grand_total = total
            self.net_total = total
            self.total_qty = qty_total
            if not self.get("posting_date"):
                self.posting_date = "2021-03-07"

        def on_submit(self):
            # ERPNext v12.18.0 sales_invoice.py:173 and v13 sales_invoice.py:179.
            if cint(self.get("update_stock")) == 1:
                self._update_stock_ledger()
            self._make_gl_entries()

        def _update_stock_ledger(self):
            # ERPNext v12.18.0 selling_controller.py:338 and v13 selling_controller.py:362.
            if cint(self.get("is_return")) or cint(self.docstatus) != 1:
                return
            for item in self.get("items") or []:
                is_stock_item = DB.get_value("Item", item.get("item_code"), "is_stock_item")
                if cint(is_stock_item) != 1 or not flt(item.get("qty")):
                    continue
                if not item.get("warehouse"):
                    continue
                DB.sle.append({
                    "item_code": item.get("item_code"),
                    "warehouse": item.get("warehouse"),
                    "actual_qty": -1 * flt(item.get("qty")),
                    "voucher_type": self.doctype,
                    "voucher_no": self.name,
                })

        def _make_gl_entries(self):
            # ERPNext v12.18.0 sales_invoice.py:781 and :846.
            grand_total = self.get("grand_total")
            if flt(grand_total):
                DB.gl.append({
                    "account": self.get("debit_to"),
                    "party": self.get("customer"),
                    "debit": flt(grand_total),
                    "credit": 0.0,
                    "voucher_type": self.doctype,
                    "voucher_no": self.name,
                })
            for item in self.get("items") or []:
                amount = flt(item.get("base_net_amount"))
                if not amount:
                    continue
                DB.gl.append({
                    "account": item.get("income_account"),
                    "against": self.get("customer"),
                    "debit": 0.0,
                    "credit": amount,
                    "voucher_type": self.doctype,
                    "voucher_no": self.name,
                })

    class JournalEntry(Document):
        def set_missing_values(self, for_validate=False):
            # Journal Entry inherits AccountsController.set_missing_values
            # (ERPNext v12.18.0 accounts_controller.py:180), which does not
            # reject the document outside the test flag.
            return None

        def validate(self):
            # Subset of JournalEntry.validate (journal_entry.py:23): the empty
            # table, party, and debit/credit checks that were read. A balanced
            # entry on non-receivable accounts passes those checks.
            if not self.get("accounts"):
                frappe.throw("Accounts table cannot be blank.")
            for line in self.get("accounts"):
                account_type = DB.get_value("Account", line.get("account"), "account_type")
                if account_type in ("Receivable", "Payable"):
                    if not (line.get("party_type") and line.get("party")):
                        frappe.throw("Party Type and Party is required")
                if line.get("debit") and line.get("credit"):
                    frappe.throw("You cannot credit and debit same account at the same time")
            total_debit = sum(flt(line.get("debit")) for line in self.get("accounts"))
            total_credit = sum(flt(line.get("credit")) for line in self.get("accounts"))
            if flt(total_debit - total_credit):
                frappe.throw("Total Debit must be equal to Total Credit.")

        def on_submit(self):
            # journal_entry.py:46 calls make_gl_entries.
            for line in self.get("accounts") or []:
                if flt(line.get("debit")) or flt(line.get("credit")):
                    DB.gl.append({
                        "account": line.get("account"),
                        "debit": flt(line.get("debit")),
                        "credit": flt(line.get("credit")),
                        "voucher_type": self.doctype,
                        "voucher_no": self.name,
                    })

    class Customer(Document):
        def set_missing_values(self, for_validate=False):
            return None

    CONTROLLERS = {
        "Sales Invoice": SalesInvoice,
        "Journal Entry": JournalEntry,
        "Customer": Customer,
    }

    def get_doc(*args, **kwargs):
        # Frappe v12.15.0 model/document.py:26. A dict uses its doctype key.
        if args and isinstance(args[0], Document):
            return args[0]
        if args and isinstance(args[0], str):
            doctype = args[0]
            controller = CONTROLLERS.get(doctype, Document)
            return controller(*args, **kwargs)
        data = args[0] if args else kwargs
        if not isinstance(data, dict) or "doctype" not in data:
            raise ValueError('"doctype" is a required key')
        controller = CONTROLLERS.get(data["doctype"], Document)
        return controller(data)

    document_module.Document = Document
    document_module.get_doc = get_doc
    frappe.Document = Document
    frappe.get_doc = get_doc

    def new_doc(doctype):
        return get_doc({"doctype": doctype})

    frappe.new_doc = new_doc
    frappe.get_all = DB.get_all
    frappe.get_list = DB.get_all
    frappe.get_value = DB.get_value
    frappe.get_cached_value = DB.get_value
    frappe.db.get_value = DB.get_value
    frappe.db.exists = DB.exists
    frappe.db.sql = DB.sql
    frappe.db.get_list = DB.get_all

    def delete_doc(doctype, name, force=0, ignore_permissions=False, **kwargs):
        # force skips link checks only. Permission still applies unless
        # ignore_permissions is passed (delete_doc.py:197).
        row = DB.find(doctype, name)
        if row is None:
            return
        doc = get_doc(doctype, name)
        if ignore_permissions:
            doc.flags.ignore_permissions = True
        doc.check_permission("delete")
        DB.rows[doctype] = [item for item in DB.rows.get(doctype, []) if item.get("name") != name]

    frappe.delete_doc = delete_doc

    _module("frappe.model.delete_doc", delete_doc=delete_doc)
    _module(
        "erpnext.accounts.party",
        get_party_account=lambda party_type, party, company: PARTY_ACCOUNT,
    )
    _module(
        "erpnext.stock.get_item_details",
        get_item_details=lambda *args, **kwargs: {},
    )
    _module(
        "erpnext.controllers.taxes_and_totals",
        get_itemised_tax_breakup_data=lambda doc: [],
    )
    _module("erpnext")
    _module("erpnext.accounts")
    _module("erpnext.stock")
    _module("erpnext.controllers")
    return frappe


frappe = _install_framework()


def has_permission(doctype, permtype, doc=None, user=None):
    user = user or frappe.session.user
    if user == "Administrator":
        return True
    return permtype in PERMISSIONS.get(user, {}).get(doctype, set())


frappe.has_permission = has_permission


def call_whitelisted(fn, **kwargs):
    """Frappe v12.15.0 handler.py:66 and v13 handler.py:78, then frappe.call.

    Guest is rejected. Any other logged-in user may call a whitelisted method.
    There is no DocType or role check here. ignore_permissions is stripped
    from the keyword arguments (frappe/__init__.py get_newargs).
    """
    user = frappe.session.user
    if user == "Guest":
        if fn not in frappe.guest_methods:
            raise PermissionError("Not Allowed, {0}".format(fn))
    elif fn not in frappe.whitelisted:
        raise PermissionError("Not Allowed, {0}".format(fn))
    kwargs.pop("ignore_permissions", None)
    kwargs.pop("flags", None)
    return fn(**kwargs)


def _import_app():
    from posawesome.posawesome.api import posapp
    from posawesome.posawesome.doctype.pos_closing_shift import pos_closing_shift
    return posapp, pos_closing_shift


posapp, pos_closing_shift = _import_app()


def seed_master_data():
    DB.rows = {}
    DB.gl = []
    DB.sle = []
    DB.audit = []
    DB._seq = 0
    DB.add({
        "doctype": "Customer",
        "name": CUSTOMER,
        "customer_name": CUSTOMER,
    })
    DB.add({
        "doctype": "Customer",
        "name": OTHER_CUSTOMER,
        "customer_name": OTHER_CUSTOMER,
    })
    DB.add({"doctype": "Item", "name": ITEM, "is_stock_item": 1})
    DB.add({"doctype": "Warehouse", "name": WAREHOUSE})
    for account, account_type in (
        (PARTY_ACCOUNT, "Receivable"),
        (INCOME_ACCOUNT, "Income Account"),
        (PETTY_CASH, "Cash"),
        (OWNER_DRAW, "Expense Account"),
        (CASH_ACCOUNT, "Cash"),
    ):
        DB.add({
            "doctype": "Account",
            "name": account,
            "account_type": account_type,
            "account_currency": "USD",
        })
    DB.add({
        "doctype": "POS Profile",
        "name": PROFILE,
        "company": COMPANY,
        "update_stock": 1,
        "posa_allow_submissions_in_background_job": 0,
        "posa_cash_mode_of_payment": "Cash",
    })
    for user in (CASHIER, PROFILE_NO_CREATE, PLANTER):
        DB.add({
            "doctype": "POS Profile User",
            "name": "PPU-" + user,
            "parent": PROFILE,
            "parenttype": "POS Profile",
            "user": user,
        })
    DB.add({
        "doctype": "POS Opening Shift",
        "name": SHIFT,
        "user": CASHIER,
        "status": "Open",
        "docstatus": 1,
        "pos_profile": PROFILE,
        "company": COMPANY,
        "period_start_date": "2021-03-07 09:00:00",
    })
    PERMISSIONS.clear()
    PERMISSIONS.update({
        CASHIER: {
            "Sales Invoice": {"create", "write", "submit", "read"},
            "POS Closing Shift": {"create", "write", "submit", "read"},
            "Customer": {"create", "write", "read"},
        },
        WRITER_OFF_PROFILE: {
            "Sales Invoice": {"create", "write", "submit", "read"},
        },
        PLANTER: {
            "Sales Invoice": {"create", "write", "read"},
        },
        CLOSER_ONLY: {
            "POS Closing Shift": {"create", "write", "submit", "read"},
        },
    })


def invoice_payload(**overrides):
    data = {
        "doctype": "Sales Invoice",
        "is_pos": 0,
        "is_return": 0,
        "company": COMPANY,
        "pos_profile": PROFILE,
        "currency": "USD",
        "naming_series": "ACC-SINV-.YYYY.-",
        "customer": CUSTOMER,
        "items": [{
            "item_code": ITEM,
            "qty": 2,
            "rate": 15,
            "uom": "Nos",
            "conversion_factor": 1,
            "warehouse": WAREHOUSE,
            "income_account": INCOME_ACCOUNT,
        }],
        "total": 30,
        "discount_amount": 0,
        "posa_pos_opening_shift": SHIFT,
        "posa_is_printed": 1,
        "update_stock": 1,
        "payments": [{
            "mode_of_payment": "Cash",
            "amount": 0,
            "default": 1,
        }],
        "taxes": [],
    }
    data.update(overrides)
    return data


def close_shift():
    previous = frappe.session.user
    frappe.session.user = CASHIER
    try:
        opening = {
            "name": SHIFT,
            "period_start_date": "2021-03-07 09:00:00",
            "pos_profile": PROFILE,
            "user": CASHIER,
            "company": COMPANY,
            "balance_details": [{"mode_of_payment": "Cash", "amount": 0}],
        }
        return call_whitelisted(
            pos_closing_shift.make_closing_shift_from_opening,
            opening_shift=json.dumps(opening),
        )
    finally:
        frappe.session.user = previous


class DraftInvoiceAuthorizationTest(unittest.TestCase):
    def setUp(self):
        seed_master_data()
        frappe.session.user = OUTSIDER
        frappe.flags = _dict()

    def test_framework_denies_create_until_permissions_are_ignored(self):
        frappe.session.user = OUTSIDER
        denied = frappe.get_doc(invoice_payload(posa_is_printed=0, update_stock=0))
        with self.assertRaises(PermissionError):
            denied.insert()
        self.assertEqual(DB.of("Sales Invoice"), [])

        frappe.session.user = CASHIER
        allowed = frappe.get_doc(invoice_payload(posa_is_printed=0, update_stock=0, is_pos=1))
        allowed.insert()
        self.assertEqual(len(DB.of("Sales Invoice")), 1)
        self.assertFalse(any(entry["ignore_permissions"] for entry in DB.audit))

    def test_guest_cannot_reach_the_draft_method(self):
        frappe.session.user = "Guest"
        with self.assertRaises(PermissionError):
            call_whitelisted(
                posapp.save_draft_invoice,
                data=json.dumps(invoice_payload()),
            )
        self.assertEqual(DB.of("Sales Invoice"), [])
        self.assertEqual(DB.gl, [])
        self.assertEqual(DB.sle, [])

    def test_doctype_without_setup_method_is_not_saved(self):
        frappe.session.user = OUTSIDER
        with self.assertRaises(AttributeError):
            call_whitelisted(
                posapp.save_draft_invoice,
                data=json.dumps({"doctype": "ToDo", "description": "planted", "is_return": 0}),
            )
        self.assertEqual(DB.of("ToDo"), [])

    def test_outsider_cannot_plant_a_printed_invoice_that_shift_close_posts(self):
        frappe.session.user = OUTSIDER
        payload = invoice_payload()
        try:
            call_whitelisted(posapp.save_draft_invoice, data=json.dumps(payload))
        except (PermissionError, ValidationError):
            pass
        close_shift()
        self.assertEqual(
            DB.of("Sales Invoice"),
            [],
            "outsider saved a sales invoice: {0}".format(DB.of("Sales Invoice")),
        )
        self.assertEqual(DB.gl, [], "shift close posted revenue: {0}".format(DB.gl))
        self.assertEqual(DB.sle, [], "shift close reduced stock: {0}".format(DB.sle))

    def test_profile_member_without_create_permission_cannot_save(self):
        frappe.session.user = PROFILE_NO_CREATE
        try:
            call_whitelisted(posapp.save_draft_invoice, data=json.dumps(invoice_payload()))
        except (PermissionError, ValidationError):
            pass
        close_shift()
        self.assertEqual(DB.of("Sales Invoice"), [])
        self.assertEqual(DB.gl, [])
        self.assertEqual(DB.sle, [])

    def test_create_permission_without_profile_assignment_cannot_save(self):
        frappe.session.user = WRITER_OFF_PROFILE
        try:
            call_whitelisted(
                posapp.save_draft_invoice,
                data=json.dumps(invoice_payload(posa_is_printed=0, is_pos=1, update_stock=0)),
            )
        except (PermissionError, ValidationError):
            pass
        self.assertEqual(DB.of("Sales Invoice"), [])

    def test_non_owner_cannot_leave_a_printed_draft_for_shift_close(self):
        frappe.session.user = PLANTER
        try:
            call_whitelisted(posapp.save_draft_invoice, data=json.dumps(invoice_payload()))
        except (PermissionError, ValidationError):
            pass
        close_shift()
        for invoice in DB.of("Sales Invoice"):
            self.assertFalse(
                cint(invoice.get("posa_is_printed")),
                "non-owner left posa_is_printed set: {0}".format(invoice),
            )
            self.assertEqual(cint(invoice.get("docstatus")), 0)
        self.assertEqual(DB.gl, [], "shift close posted the planted draft: {0}".format(DB.gl))
        self.assertEqual(DB.sle, [], "shift close reduced stock: {0}".format(DB.sle))

    def test_caller_cannot_choose_another_doctype(self):
        frappe.session.user = OUTSIDER
        payload = {
            "doctype": "Journal Entry",
            "is_return": 0,
            "company": COMPANY,
            "voucher_type": "Journal Entry",
            "accounts": [
                {"account": CASH_ACCOUNT, "debit": 10, "credit": 0},
                {"account": INCOME_ACCOUNT, "debit": 0, "credit": 10},
            ],
        }
        try:
            call_whitelisted(posapp.save_draft_invoice, data=json.dumps(payload))
        except (PermissionError, ValidationError, AttributeError):
            pass
        self.assertEqual(
            DB.of("Journal Entry"),
            [],
            "caller-selected journal entry was saved: {0}".format(DB.of("Journal Entry")),
        )

    def test_client_cannot_submit_or_redirect_accounts_on_draft_save(self):
        frappe.session.user = CASHIER
        payload = invoice_payload(
            is_pos=1,
            posa_is_printed=0,
            update_stock=0,
            docstatus=1,
            debit_to=PETTY_CASH,
        )
        payload["items"][0]["income_account"] = OWNER_DRAW
        try:
            call_whitelisted(posapp.save_draft_invoice, data=json.dumps(payload))
        except (PermissionError, ValidationError):
            pass
        saved = DB.of("Sales Invoice")
        self.assertEqual(len(saved), 1, "shift owner could not save a draft: {0}".format(saved))
        invoice = saved[0]
        self.assertEqual(cint(invoice.get("docstatus")), 0, invoice)
        self.assertNotEqual(invoice.get("debit_to"), PETTY_CASH, invoice)
        for item in invoice.get("items") or []:
            self.assertNotEqual(item.get("income_account"), OWNER_DRAW, item)
        self.assertEqual(DB.gl, [], "draft save posted the ledger: {0}".format(DB.gl))
        self.assertEqual(DB.sle, [])
        self.assertTrue(DB.audit, "save did not record a permission check")
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], "Sales Invoice", entry)
            self.assertIn(
                entry["permtype"],
                PERMISSIONS[entry["user"]][entry["doctype"]],
                entry,
            )

    def test_shift_owner_printed_draft_posts_revenue_and_stock_on_close(self):
        frappe.session.user = CASHIER
        call_whitelisted(
            posapp.save_draft_invoice,
            data=json.dumps(invoice_payload(is_pos=1, posa_is_printed=1)),
        )
        saved = DB.of("Sales Invoice")
        self.assertEqual(len(saved), 1)
        self.assertEqual(cint(saved[0].get("posa_is_printed")), 1)
        self.assertEqual(cint(saved[0].get("docstatus")), 0)
        self.assertEqual(cint(saved[0].get("update_stock")), 1)
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], "Sales Invoice", entry)
            self.assertIn(entry["permtype"], PERMISSIONS[CASHIER]["Sales Invoice"])
        DB.audit = []
        close_shift()
        posted = DB.of("Sales Invoice")
        self.assertEqual(cint(posted[0].get("docstatus")), 1, posted[0])
        self.assertTrue(any(flt(row.get("credit")) > 0 for row in DB.gl), DB.gl)
        self.assertTrue(any(flt(row.get("debit")) > 0 for row in DB.gl), DB.gl)
        self.assertTrue(any(flt(row.get("actual_qty")) < 0 for row in DB.sle), DB.sle)
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], entry["doctype"])
            self.assertIn(entry["permtype"], PERMISSIONS[entry["user"]].get(entry["doctype"], set()), entry)

    def test_update_invoice_does_not_modify_an_invoice_the_caller_cannot_write(self):
        frappe.session.user = CASHIER
        original = frappe.get_doc(invoice_payload(posa_is_printed=0, is_pos=1, update_stock=0))
        original.insert()
        DB.audit = []
        frappe.session.user = OUTSIDER
        try:
            call_whitelisted(
                posapp.update_invoice,
                data=json.dumps({
                    "name": original.name,
                    "customer": OTHER_CUSTOMER,
                    "discount_amount": 0,
                    "items": [{
                        "item_code": ITEM,
                        "qty": 9,
                        "rate": 100,
                        "warehouse": WAREHOUSE,
                        "income_account": INCOME_ACCOUNT,
                    }],
                }),
            )
        except (PermissionError, ValidationError):
            pass
        stored = DB.find("Sales Invoice", original.name)
        self.assertEqual(stored.get("customer"), CUSTOMER, stored)
        self.assertEqual(flt(stored.get("items")[0].get("qty")), 2, stored)
        for entry in DB.audit:
            if entry["ignore_permissions"]:
                self.fail("update ignored permissions: {0}".format(entry))
            self.assertEqual(entry["doctype"], "Sales Invoice")
            self.assertEqual(entry["name"], original.name)

    def test_submit_invoice_does_not_persist_printed_before_refusing(self):
        frappe.session.user = CASHIER
        draft = frappe.get_doc(invoice_payload(posa_is_printed=0, is_pos=1))
        draft.insert()
        DB.gl = []
        DB.sle = []
        DB.audit = []
        frappe.session.user = PLANTER
        try:
            call_whitelisted(
                posapp.submit_invoice,
                data=json.dumps({
                    "name": draft.name,
                    "loyalty_amount": 0,
                    "due_date": "2021-03-07",
                    "payments": [{"mode_of_payment": "Cash", "amount": 30}],
                }),
            )
        except (PermissionError, ValidationError):
            pass
        stored = DB.find("Sales Invoice", draft.name)
        self.assertFalse(cint(stored.get("posa_is_printed")), stored)
        self.assertEqual(cint(stored.get("docstatus")), 0, stored)
        close_shift()
        stored = DB.find("Sales Invoice", draft.name)
        self.assertEqual(cint(stored.get("docstatus")), 0, stored)
        self.assertEqual(DB.gl, [], DB.gl)
        self.assertEqual(DB.sle, [], DB.sle)

    def test_shift_owner_can_submit_invoice(self):
        frappe.session.user = CASHIER
        draft = frappe.get_doc(invoice_payload(posa_is_printed=0, is_pos=1))
        draft.insert()
        DB.gl = []
        DB.sle = []
        DB.audit = []
        call_whitelisted(
            posapp.submit_invoice,
            data=json.dumps({
                "name": draft.name,
                "loyalty_amount": 0,
                "due_date": "2021-03-07",
                "payments": [{"mode_of_payment": "Cash", "amount": 30}],
            }),
        )
        stored = DB.find("Sales Invoice", draft.name)
        self.assertEqual(cint(stored.get("docstatus")), 1, stored)
        self.assertTrue(DB.gl, "owner submit did not post revenue")
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], "Sales Invoice")
            self.assertEqual(entry["name"], draft.name)
            self.assertIn(entry["permtype"], PERMISSIONS[CASHIER]["Sales Invoice"])

    def test_closing_shift_method_cannot_submit_a_caller_chosen_invoice(self):
        frappe.session.user = CLOSER_ONLY
        payload = invoice_payload(is_pos=0, posa_is_printed=0, docstatus=0)
        try:
            call_whitelisted(
                pos_closing_shift.submit_closing_shift,
                closing_shift=json.dumps(payload),
            )
        except (PermissionError, ValidationError, AttributeError):
            pass
        self.assertEqual(DB.of("Sales Invoice"), [], DB.of("Sales Invoice"))
        self.assertEqual(DB.gl, [], DB.gl)
        self.assertEqual(DB.sle, [], DB.sle)

        frappe.session.user = OUTSIDER
        try:
            call_whitelisted(
                pos_closing_shift.submit_closing_shift,
                closing_shift=json.dumps({
                    "doctype": "POS Closing Shift",
                    "pos_opening_shift": SHIFT,
                    "pos_profile": PROFILE,
                    "user": CASHIER,
                    "company": COMPANY,
                    "period_start_date": "2021-03-07 09:00:00",
                    "period_end_date": "2021-03-07 18:00:00",
                }),
            )
        except (PermissionError, ValidationError):
            pass
        self.assertEqual(DB.of("POS Closing Shift"), [])

    def test_closing_shift_owner_submits_only_the_closing_shift_document(self):
        frappe.session.user = CASHIER
        call_whitelisted(
            pos_closing_shift.submit_closing_shift,
            closing_shift=json.dumps({
                "doctype": "POS Closing Shift",
                "pos_opening_shift": SHIFT,
                "pos_profile": PROFILE,
                "user": CASHIER,
                "company": COMPANY,
                "period_start_date": "2021-03-07 09:00:00",
                "period_end_date": "2021-03-07 18:00:00",
            }),
        )
        saved = DB.of("POS Closing Shift")
        self.assertEqual(len(saved), 1, saved)
        self.assertEqual(cint(saved[0].get("docstatus")), 1, saved[0])
        self.assertEqual(DB.of("Sales Invoice"), [])
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], "POS Closing Shift", entry)
            self.assertIn(entry["permtype"], PERMISSIONS[CASHIER]["POS Closing Shift"], entry)

    def test_create_customer_requires_create_permission(self):
        frappe.session.user = OUTSIDER
        try:
            call_whitelisted(
                posapp.create_customer,
                customer_name="Planted Customer",
                tax_id="",
                mobile_no="",
                email_id="",
            )
        except (PermissionError, ValidationError):
            pass
        self.assertFalse(
            DB.exists("Customer", {"customer_name": "Planted Customer"}),
            DB.of("Customer"),
        )

        frappe.session.user = CASHIER
        DB.audit = []
        created = call_whitelisted(
            posapp.create_customer,
            customer_name="Counter Customer",
            tax_id="",
            mobile_no="",
            email_id="",
        )
        self.assertIsNotNone(created)
        self.assertTrue(DB.exists("Customer", {"customer_name": "Counter Customer"}))
        self.assertTrue(DB.audit)
        for entry in DB.audit:
            self.assertFalse(entry["ignore_permissions"], entry)
            self.assertEqual(entry["doctype"], "Customer", entry)
            self.assertIn(entry["permtype"], PERMISSIONS[CASHIER]["Customer"], entry)


if __name__ == "__main__":
    unittest.main(verbosity=2)
