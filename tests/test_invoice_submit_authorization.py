# -*- coding: utf-8 -*-
"""Authorization tests for POS Awesome invoice submission.

These tests fail while the missing authorization is present and pass once a
caller can no longer post or rewrite an invoice they were not allowed to
submit. Run from the repository root:

    python tests/test_invoice_submit_authorization.py

The harness below follows the Frappe v13.0.2 request and document permission
flow (frappe/handler.py is_whitelisted, frappe/model/document.py save/submit)
and the ERPNext v13.0.2 / v12.19.0 Sales Invoice submit effects (GL entries,
and stock ledger entries when update_stock is set). requirements.txt does not
pin either app; those are the releases this commit's v12/v13 branch targets.
"""

from __future__ import unicode_literals

import copy
import json
import os
import sys
import types
import unittest
import uuid


CALLER_WITHOUT_SALES = "outsider@example.com"
CASHIER = "cashier@example.com"
VICTIM_OWNER = "victim@example.com"
PROFILE = "PROFILE-1"
CALLER_SHIFT = "SHIFT-CASHIER"
OTHER_SHIFT = "SHIFT-OTHER"
INVOICE = "ACC-SINV-2021-00001"
ORIGINAL_DUE = "2021-03-07"
ATTACK_DUE = "2099-01-01"
GRAND_TOTAL = 80


class PermissionError(Exception):
    pass


class DoesNotExistError(Exception):
    pass


class FlagSet(object):
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class AttrDict(dict):
    """frappe._dict: mapping with attribute access, as get_all returns."""

    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)


class Row(object):
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class Doc(object):
    """Subset of frappe.model.document.Document used by the invoice methods.

    Permission checks match Document.has_permission, Document._save and
    Document.submit in Frappe v13.0.2: ignore_permissions skips both the
    write check and the submit check inside check_docstatus_transition.
    """

    def __init__(self):
        self.flags = FlagSet(ignore_permissions=False)
        self.loaded_id = uuid.uuid4().hex
        self.saved_with_bypass = False
        self.docstatus = 0
        self.doctype = None
        self.name = None

    @classmethod
    def from_mapping(cls, data):
        doc = cls()
        for key, value in data.items():
            if key == "flags":
                continue
            setattr(doc, key, copy.deepcopy(value))
        if not hasattr(doc, "docstatus") or doc.docstatus is None:
            doc.docstatus = 0
        return doc

    def clone(self):
        other = Doc()
        other.loaded_id = self.loaded_id
        for key, value in self.__dict__.items():
            if key in ("flags", "saved_with_bypass", "loaded_id"):
                continue
            setattr(other, key, copy.deepcopy(value))
        return other

    def get(self, key, default=None):
        if key is None:
            return self.__dict__
        return self.__dict__.get(key, default)

    def set(self, key, value):
        setattr(self, key, value)

    def update(self, values):
        for key, value in values.items():
            setattr(self, key, value)

    def set_missing_values(self):
        return None

    def has_permission(self, permtype="read", verbose=False):
        if self.flags.ignore_permissions:
            return True
        return has_permission(self.doctype, permtype, self, verbose=verbose)

    def check_permission(self, permtype="read", permlevel=None):
        if not self.has_permission(permtype):
            frappe.flags.error_message = "Insufficient Permission for {0}".format(self.doctype)
            raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

    def save(self, *args, **kwargs):
        # Document._save checks write (or create, for a new name) before it
        # writes. submit() sets docstatus = 1 first; the 0 -> 1 transition
        # then checks submit. Both are skipped when ignore_permissions is set.
        ignore_permissions = kwargs.get("ignore_permissions", None)
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions

        new_doc = bool(self.get("__islocal")) or not self.get("name")
        key = (self.doctype, self.name)
        if not new_doc and key not in WORLD.docs:
            raise frappe.DoesNotExistError("Record does not exist")

        if new_doc:
            self.check_permission("create")
            if not self.name:
                self.name = "NEW-{0}".format(uuid.uuid4().hex[:8])
                key = (self.doctype, self.name)
        else:
            self.check_permission("write")
            previous = WORLD.docs[key].docstatus or 0
            if previous == 0 and self.docstatus == 1:
                self.check_permission("submit")

        bypass = bool(self.flags.ignore_permissions) or bool(
            getattr(frappe.flags, "ignore_account_permission", False)
        )
        stored = self.clone()
        stored.saved_with_bypass = bypass
        stored.loaded_id = self.loaded_id
        WORLD.docs[key] = stored
        WORLD.saves.append(stored)

        if self.docstatus == 1 and self.doctype == "Sales Invoice":
            # Sales Invoice.on_submit always posts GL entries. When
            # update_stock is 1 it also writes stock ledger rows with a
            # negative actual quantity for each stock item.
            WORLD.gl_entries.append({
                "voucher_type": self.doctype,
                "voucher": self.name,
                "loaded_id": self.loaded_id,
                "grand_total": self.grand_total,
            })
            if int(getattr(self, "update_stock", 0) or 0) == 1:
                for item in self.items or []:
                    if int(getattr(item, "is_stock_item", 0) or 0) != 1:
                        continue
                    if not getattr(item, "warehouse", None):
                        continue
                    WORLD.stock_entries.append({
                        "voucher": self.name,
                        "loaded_id": self.loaded_id,
                        "item_code": item.item_code,
                        "qty": -1 * float(item.qty),
                    })
        return stored

    def submit(self):
        self.docstatus = 1
        return self.save()

    def insert(self, ignore_permissions=None, **kwargs):
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        self.set("__islocal", True)
        return self.save()


class World(object):
    def __init__(self):
        self.docs = {}
        self.once = {}
        self.saves = []
        self.gl_entries = []
        self.stock_entries = []
        self.enqueued = []
        self.grants = set()

    def add(self, doc):
        self.docs[(doc.doctype, doc.name)] = doc
        return doc

    def get_doc(self, *args, **kwargs):
        if args and isinstance(args[0], dict):
            return Doc.from_mapping(args[0])
        if args and isinstance(args[0], str) and len(args) == 1:
            return self.get_doc(args[0], args[0])
        doctype = args[0] if args else kwargs.get("doctype")
        name = args[1] if len(args) > 1 else kwargs.get("name")
        key = (doctype, name)
        if key in self.once:
            return self.once.pop(key).clone()
        if key not in self.docs:
            raise DoesNotExistError("{0} {1} not found".format(doctype, name))
        return self.docs[key].clone()


WORLD = World()


def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False, **kwargs):
    """frappe.has_permission: Administrator is allowed; everyone else needs a grant.

    A document whose ignore_permissions flag is set does not reach this
    function, matching Document.has_permission. A string `doc` loads the
    document again, matching frappe/permissions.py when doc is a name.
    """
    user = user or frappe.session.user
    target = doc
    if isinstance(doc, str):
        target = get_doc(doctype, doc)
        doctype = doctype or target.doctype
    if target is not None and not isinstance(target, str):
        doctype = doctype or target.doctype
    if user == "Administrator":
        allowed = True
    else:
        allowed = (user, doctype, ptype) in WORLD.grants
    if throw and not allowed:
        raise PermissionError("No permission for {0}".format(doctype))
    return allowed


def get_doc(*args, **kwargs):
    return WORLD.get_doc(*args, **kwargs)


def _match(doc, filters):
    if not filters:
        return True
    for key, expected in filters.items():
        actual = doc.get(key) if isinstance(doc, Doc) else getattr(doc, key, None)
        if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
            if actual not in expected[1]:
                return False
        elif actual != expected:
            return False
    return True


def get_all(doctype, filters=None, fields=None, **kwargs):
    rows = []
    for (stored_doctype, _name), doc in WORLD.docs.items():
        if stored_doctype != doctype or not _match(doc, filters):
            continue
        if not fields or fields == "*" or fields == ["*"]:
            row = {
                key: copy.deepcopy(value)
                for key, value in doc.__dict__.items()
                if key != "flags"
            }
        else:
            row = {field: copy.deepcopy(getattr(doc, field, None)) for field in fields}
        rows.append(AttrDict(row))
    return rows


def get_value(doctype, name, fieldname="name", filters=None, **kwargs):
    if isinstance(name, dict):
        filters = name
        name = None
    if name is None and filters:
        found = get_all(doctype, filters=filters, fields=["name"])
        if not found:
            return None
        name = found[0]["name"]
    doc = WORLD.docs.get((doctype, name))
    if doc is None:
        return None
    if isinstance(fieldname, (list, tuple)):
        return [getattr(doc, field, None) for field in fieldname]
    return getattr(doc, fieldname, None)


def db_exists(doctype, name):
    return (doctype, name) in WORLD.docs


def enqueue(method, queue="default", timeout=None, is_async=True, **kwargs):
    WORLD.enqueued.append({
        "method": method,
        "queue": queue,
        "is_async": is_async,
        "kwargs": kwargs,
        "user": frappe.session.user,
    })
    return None


def throw(msg, exc=Exception, title=None, **kwargs):
    raise exc(msg)


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def innerfn(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn

    return innerfn


def _identity(value):
    return value


frappe = types.ModuleType("frappe")
frappe.whitelist = whitelist
frappe.whitelisted = []
frappe.guest_methods = []
frappe.xss_safe_methods = []
frappe.allowed_http_methods_for_whitelisted_func = {}
frappe.PermissionError = PermissionError
frappe.DoesNotExistError = DoesNotExistError
frappe.ValidationError = type("ValidationError", (Exception,), {})
frappe.session = FlagSet(user="Guest")
frappe.flags = FlagSet(ignore_account_permission=False)
frappe.local = FlagSet(form_dict={})
frappe._ = _identity
frappe._dict = AttrDict
frappe.get_doc = get_doc
frappe.get_all = get_all
frappe.get_value = get_value
frappe.get_cached_value = get_value
frappe.has_permission = has_permission
frappe.throw = throw
frappe.msgprint = lambda *args, **kwargs: None
frappe.as_json = json.dumps
frappe.db = types.ModuleType("frappe.db")
frappe.db.get_all = get_all
frappe.db.get_value = get_value
frappe.db.exists = db_exists
frappe.db.sql = lambda *args, **kwargs: []
frappe.utils = types.ModuleType("frappe.utils")
frappe.utils.getdate = lambda value=None: value
frappe.utils.nowdate = lambda: ORIGINAL_DUE
frappe.utils.now_datetime = lambda: ORIGINAL_DUE + " 00:00:00"
frappe.utils.get_datetime = lambda value=None: value or (ORIGINAL_DUE + " 00:00:00")
frappe.utils.get_datetime_str = lambda value=None: "" if value is None else str(value)
frappe.utils.flt = lambda value=0, *args, **kwargs: float(value or 0)
frappe.utils.cint = lambda value=0, *args, **kwargs: int(value or 0)
frappe.utils.background_jobs = types.ModuleType("frappe.utils.background_jobs")
frappe.utils.background_jobs.enqueue = enqueue
frappe.model = types.ModuleType("frappe.model")
frappe.model.document = types.ModuleType("frappe.model.document")
frappe.model.document.Document = Doc
frappe.model.document.get_doc = get_doc

erpnext = types.ModuleType("erpnext")
erpnext.accounts = types.ModuleType("erpnext.accounts")
erpnext.accounts.party = types.ModuleType("erpnext.accounts.party")
erpnext.accounts.party.get_party_account = lambda *args, **kwargs: None
erpnext.stock = types.ModuleType("erpnext.stock")
erpnext.stock.get_item_details = types.ModuleType("erpnext.stock.get_item_details")
erpnext.stock.get_item_details.get_item_details = lambda *args, **kwargs: {}
erpnext.controllers = types.ModuleType("erpnext.controllers")
erpnext.controllers.taxes_and_totals = types.ModuleType("erpnext.controllers.taxes_and_totals")
erpnext.controllers.taxes_and_totals.get_itemised_tax_breakup_data = lambda *args, **kwargs: []

sys.modules["frappe"] = frappe
sys.modules["frappe.model"] = frappe.model
sys.modules["frappe.model.document"] = frappe.model.document
sys.modules["frappe.utils"] = frappe.utils
sys.modules["frappe.utils.background_jobs"] = frappe.utils.background_jobs
sys.modules["erpnext"] = erpnext
sys.modules["erpnext.accounts"] = erpnext.accounts
sys.modules["erpnext.accounts.party"] = erpnext.accounts.party
sys.modules["erpnext.stock"] = erpnext.stock
sys.modules["erpnext.stock.get_item_details"] = erpnext.stock.get_item_details
sys.modules["erpnext.controllers"] = erpnext.controllers
sys.modules["erpnext.controllers.taxes_and_totals"] = erpnext.controllers.taxes_and_totals

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import posawesome.posawesome.api.posapp as posapp  # noqa: E402
import posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift as closing  # noqa: E402


def call_whitelisted(fn, **kwargs):
    """Same gate as frappe.handler.is_whitelisted for a logged-in session.

    Page roles on the POS Awesome desk page are not consulted. A Guest is
    rejected because the method was not registered with allow_guest.
    """
    user = frappe.session.user
    if user == "Guest":
        if fn not in frappe.guest_methods:
            raise PermissionError("Not permitted")
    elif fn not in frappe.whitelisted:
        raise PermissionError("Not permitted")
    return fn(**kwargs)


def _payment(mode, amount):
    return Row(mode_of_payment=mode, amount=amount, base_amount=amount, default=1)


def _item(code, qty):
    return Row(
        item_code=code,
        qty=qty,
        is_stock_item=1,
        warehouse="Stores - TC",
        rate=40,
    )


def _invoice(name, owner, shift, grand_total, qty, amount, due_date=ORIGINAL_DUE):
    doc = Doc()
    doc.doctype = "Sales Invoice"
    doc.name = name
    doc.owner = owner
    doc.docstatus = 0
    doc.customer = "Victim Customer"
    doc.company = "Test Company"
    doc.pos_profile = PROFILE
    doc.posa_pos_opening_shift = shift
    doc.posa_is_printed = 0
    doc.is_pos = 1
    doc.is_return = 0
    doc.update_stock = 1
    doc.grand_total = grand_total
    doc.due_date = due_date
    doc.loyalty_amount = 0
    doc.redeem_loyalty_points = 0
    doc.loyalty_points = 0
    doc.discount_amount = 0
    doc.payments = [_payment("Cash", amount)]
    doc.items = [_item("ITEM-1", qty)]
    return doc


def _profile(background=0):
    doc = Doc()
    doc.doctype = "POS Profile"
    doc.name = PROFILE
    doc.company = "Test Company"
    doc.posa_allow_submissions_in_background_job = background
    doc.posa_allow_partial_payment = 0
    doc.posa_allow_credit_sale = 0
    doc.posa_allow_delete = 0
    doc.payments = [_payment("Cash", 0)]
    return doc


def _opening(name, user):
    doc = Doc()
    doc.doctype = "POS Opening Shift"
    doc.name = name
    doc.user = user
    doc.status = "Open"
    doc.docstatus = 1
    doc.pos_closing_shift = None
    doc.pos_profile = PROFILE
    doc.company = "Test Company"
    doc.period_start_date = ORIGINAL_DUE + " 08:00:00"
    return doc


def _company():
    doc = Doc()
    doc.doctype = "Company"
    doc.name = "Test Company"
    return doc


def _grant_cashier():
    for ptype in ("read", "write", "create", "submit", "delete"):
        WORLD.grants.add((CASHIER, "Sales Invoice", ptype))
        WORLD.grants.add((CASHIER, "POS Closing Shift", ptype))
        WORLD.grants.add((CASHIER, "POS Opening Shift", ptype))


def _submit_payload(name, amount=1, due_date=ATTACK_DUE, loyalty_amount=25, mode="Cash"):
    return json.dumps({
        "name": name,
        "loyalty_amount": loyalty_amount,
        "redeem_loyalty_points": 1 if loyalty_amount else 0,
        "loyalty_points": loyalty_amount,
        "due_date": due_date,
        "payments": [{"mode_of_payment": mode, "amount": amount}],
    })


class InvoiceSubmitAuthorizationTest(unittest.TestCase):
    def setUp(self):
        global WORLD
        WORLD = World()
        frappe.session.user = "Guest"
        frappe.flags = FlagSet(ignore_account_permission=False)
        WORLD.add(_company())
        WORLD.add(_profile())
        WORLD.add(_opening(CALLER_SHIFT, CASHIER))
        WORLD.add(_opening(OTHER_SHIFT, VICTIM_OWNER))
        _grant_cashier()
        # The outsider has an ordinary login and no Sales Invoice rights.
        # Desk page roles are not granted either; the whitelist gate does not
        # read them.

    def _stored(self, name=INVOICE):
        return WORLD.docs[("Sales Invoice", name)]

    def test_guest_cannot_reach_submit_invoice(self):
        self.assertIn(posapp.submit_invoice, frappe.whitelisted)
        self.assertNotIn(posapp.submit_invoice, frappe.guest_methods)
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = "Guest"
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.submit_invoice, data=_submit_payload(INVOICE))
        self.assertEqual(self._stored().docstatus, 0)
        self.assertEqual(WORLD.gl_entries, [])

    def test_user_without_submit_permission_cannot_post_another_invoice(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        refused = False
        try:
            call_whitelisted(posapp.submit_invoice, data=_submit_payload(INVOICE))
        except PermissionError:
            refused = True
        stored = self._stored()
        self.assertTrue(
            refused,
            "submit_invoice returned a posted invoice {0} docstatus={1} paid={2}".format(
                stored.name, stored.docstatus, [p.amount for p in stored.payments]
            ),
        )
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(stored.owner, VICTIM_OWNER)
        self.assertEqual(stored.posa_pos_opening_shift, OTHER_SHIFT)
        self.assertEqual(stored.payments[0].amount, GRAND_TOTAL)
        self.assertEqual(stored.payments[0].mode_of_payment, "Cash")
        self.assertEqual(stored.due_date, ORIGINAL_DUE)
        self.assertEqual(stored.loyalty_amount, 0)
        self.assertEqual(stored.redeem_loyalty_points, 0)
        self.assertEqual(stored.loyalty_points, 0)
        self.assertEqual(stored.posa_is_printed, 0)
        self.assertEqual(stored.customer, "Victim Customer")
        self.assertEqual(WORLD.gl_entries, [])
        self.assertEqual(WORLD.stock_entries, [])
        self.assertEqual(WORLD.enqueued, [])
        self.assertFalse(any(save.saved_with_bypass for save in WORLD.saves))

    def test_background_submit_does_not_run_for_unauthorized_caller(self):
        WORLD.docs[( "POS Profile", PROFILE)].posa_allow_submissions_in_background_job = 1
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.submit_invoice, data=_submit_payload(INVOICE))
        stored = self._stored()
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(stored.posa_is_printed, 0)
        self.assertEqual(stored.payments[0].amount, GRAND_TOTAL)
        self.assertEqual(stored.due_date, ORIGINAL_DUE)
        self.assertEqual(WORLD.enqueued, [])
        self.assertEqual(WORLD.gl_entries, [])
        self.assertEqual(WORLD.stock_entries, [])

    def test_background_job_does_not_submit_invoice_without_permission(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        with self.assertRaises(PermissionError):
            posapp.submit_in_background_job(INVOICE)
        self.assertEqual(self._stored().docstatus, 0)
        self.assertEqual(WORLD.gl_entries, [])
        self.assertEqual(WORLD.stock_entries, [])

    def test_submit_permission_on_a_different_shift_is_not_enough(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CASHIER
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.submit_invoice, data=_submit_payload(INVOICE, amount=1))
        stored = self._stored()
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(stored.posa_pos_opening_shift, OTHER_SHIFT)
        self.assertEqual(stored.payments[0].amount, GRAND_TOTAL)
        self.assertEqual(stored.due_date, ORIGINAL_DUE)
        self.assertEqual(WORLD.gl_entries, [])
        self.assertEqual(WORLD.stock_entries, [])
        self.assertEqual(WORLD.enqueued, [])

    def test_second_load_cannot_post_an_invoice_that_was_not_authorized(self):
        victim = _invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, 500, 9, 500)
        WORLD.add(victim)
        victim_id = victim.loaded_id
        authorized_view = _invoice(INVOICE, CASHIER, CALLER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL)
        WORLD.once[("Sales Invoice", INVOICE)] = authorized_view
        frappe.session.user = CASHIER
        try:
            call_whitelisted(
                posapp.submit_invoice,
                data=_submit_payload(INVOICE, amount=1, loyalty_amount=0),
            )
        except PermissionError:
            pass
        stored = self._stored()
        self.assertNotEqual(stored.loaded_id, victim_id)
        self.assertNotIn(victim_id, [entry["loaded_id"] for entry in WORLD.gl_entries])
        self.assertNotIn(victim_id, [entry["loaded_id"] for entry in WORLD.stock_entries])
        self.assertFalse(any(abs(entry["qty"]) == 9 for entry in WORLD.stock_entries))
        if stored.docstatus == 1:
            self.assertEqual(stored.posa_pos_opening_shift, CALLER_SHIFT)
            self.assertFalse(stored.saved_with_bypass)
            self.assertFalse(getattr(frappe.flags, "ignore_account_permission", False))
            paid = sum(payment.amount for payment in stored.payments)
            self.assertEqual(paid, stored.grand_total)
            for payment in stored.payments:
                if payment.amount:
                    self.assertEqual(payment.mode_of_payment, "Cash")
        else:
            self.assertEqual(stored.docstatus, 0)
            self.assertEqual(stored.owner, VICTIM_OWNER)
            self.assertEqual(stored.payments[0].amount, 500)

    def test_authorized_shift_recomputes_payments_and_posts_stock(self):
        own = _invoice(INVOICE, CASHIER, CALLER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL)
        WORLD.add(own)
        frappe.session.user = CASHIER
        result = call_whitelisted(
            posapp.submit_invoice,
            data=_submit_payload(INVOICE, amount=1, loyalty_amount=0, due_date=ORIGINAL_DUE),
        )
        stored = self._stored()
        self.assertEqual(stored.docstatus, 1)
        self.assertEqual(result["name"], INVOICE)
        self.assertEqual(result["status"], 1)
        self.assertFalse(stored.saved_with_bypass)
        self.assertFalse(getattr(frappe.flags, "ignore_account_permission", False))
        paid = sum(payment.amount for payment in stored.payments)
        self.assertEqual(paid, GRAND_TOTAL)
        for payment in stored.payments:
            if payment.amount:
                self.assertEqual(payment.mode_of_payment, "Cash")
        self.assertEqual(len(WORLD.gl_entries), 1)
        self.assertEqual(WORLD.gl_entries[0]["voucher"], INVOICE)
        self.assertEqual(sum(entry["qty"] for entry in WORLD.stock_entries), -2)
        self.assertEqual(WORLD.stock_entries[0]["item_code"], "ITEM-1")

    def test_update_invoice_cannot_rewrite_another_draft(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        payload = json.dumps({
            "name": INVOICE,
            "customer": "Attacker Customer",
            "discount_amount": 70,
            "items": [{"item_code": "ITEM-STOLEN", "qty": 5, "rate": 1}],
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.update_invoice, data=payload)
        stored = self._stored()
        self.assertEqual(stored.customer, "Victim Customer")
        self.assertEqual(stored.discount_amount, 0)
        self.assertEqual(stored.items[0].item_code, "ITEM-1")
        self.assertEqual(stored.items[0].qty, 2)
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(WORLD.gl_entries, [])

    def test_update_invoice_on_another_shift_is_refused_for_a_cashier(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CASHIER
        payload = json.dumps({
            "name": INVOICE,
            "customer": "Attacker Customer",
            "discount_amount": 70,
            "items": [{"item_code": "ITEM-STOLEN", "qty": 5, "rate": 1}],
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.update_invoice, data=payload)
        stored = self._stored()
        self.assertEqual(stored.customer, "Victim Customer")
        self.assertEqual(stored.items[0].item_code, "ITEM-1")
        self.assertEqual(stored.docstatus, 0)

    def test_save_draft_cannot_insert_without_create_permission(self):
        frappe.session.user = CALLER_WITHOUT_SALES
        payload = json.dumps({
            "doctype": "Sales Invoice",
            "customer": "Attacker Customer",
            "company": "Test Company",
            "pos_profile": PROFILE,
            "is_pos": 1,
            "is_return": 0,
            "update_stock": 1,
            "grand_total": 10,
            "items": [{"item_code": "ITEM-1", "qty": 1, "rate": 10}],
            "payments": [{"mode_of_payment": "Cash", "amount": 10}],
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.save_draft_invoice, data=payload)
        self.assertFalse(any(doctype == "Sales Invoice" for doctype, _name in WORLD.docs))
        self.assertEqual(WORLD.gl_entries, [])

    def test_save_draft_cannot_overwrite_an_existing_invoice_by_name(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        payload = json.dumps({
            "doctype": "Sales Invoice",
            "name": INVOICE,
            "customer": "Attacker Customer",
            "company": "Test Company",
            "pos_profile": PROFILE,
            "is_pos": 1,
            "is_return": 0,
            "update_stock": 1,
            "grand_total": 1,
            "discount_amount": 79,
            "items": [{"item_code": "ITEM-STOLEN", "qty": 4, "rate": 1}],
            "payments": [{"mode_of_payment": "Cash", "amount": 1}],
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(posapp.save_draft_invoice, data=payload)
        stored = self._stored()
        self.assertEqual(stored.customer, "Victim Customer")
        self.assertEqual(stored.grand_total, GRAND_TOTAL)
        self.assertEqual(stored.items[0].item_code, "ITEM-1")
        self.assertEqual(stored.payments[0].amount, GRAND_TOTAL)
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(WORLD.gl_entries, [])

    def test_submit_closing_shift_cannot_post_a_sales_invoice(self):
        WORLD.add(_invoice(INVOICE, VICTIM_OWNER, OTHER_SHIFT, GRAND_TOTAL, 2, GRAND_TOTAL))
        frappe.session.user = CALLER_WITHOUT_SALES
        payload = json.dumps({
            "doctype": "Sales Invoice",
            "name": INVOICE,
            "customer": "Attacker Customer",
            "company": "Test Company",
            "pos_profile": PROFILE,
            "posa_pos_opening_shift": OTHER_SHIFT,
            "is_pos": 1,
            "is_return": 0,
            "update_stock": 1,
            "grand_total": 1,
            "items": [{
                "item_code": "ITEM-1",
                "qty": 2,
                "is_stock_item": 1,
                "warehouse": "Stores - TC",
            }],
            "payments": [{"mode_of_payment": "Cash", "amount": 1, "default": 1}],
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(closing.submit_closing_shift, closing_shift=payload)
        stored = self._stored()
        self.assertEqual(stored.docstatus, 0)
        self.assertEqual(stored.customer, "Victim Customer")
        self.assertEqual(stored.payments[0].amount, GRAND_TOTAL)
        self.assertEqual(WORLD.gl_entries, [])
        self.assertEqual(WORLD.stock_entries, [])

    def test_submit_closing_shift_cannot_submit_without_permission(self):
        frappe.session.user = CALLER_WITHOUT_SALES
        payload = json.dumps({
            "doctype": "POS Closing Shift",
            "pos_opening_shift": OTHER_SHIFT,
            "pos_profile": PROFILE,
            "user": VICTIM_OWNER,
            "company": "Test Company",
            "period_start_date": ORIGINAL_DUE + " 08:00:00",
            "period_end_date": ORIGINAL_DUE + " 18:00:00",
        })
        with self.assertRaises(PermissionError):
            call_whitelisted(closing.submit_closing_shift, closing_shift=payload)
        closing_docs = [
            doc for (doctype, _name), doc in WORLD.docs.items()
            if doctype == "POS Closing Shift"
        ]
        self.assertEqual(closing_docs, [])
        self.assertEqual(WORLD.docs[("POS Opening Shift", OTHER_SHIFT)].status, "Open")


if __name__ == "__main__":
    unittest.main()
