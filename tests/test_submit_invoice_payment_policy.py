# -*- coding: utf-8 -*-
# These tests are the spec for the invoice payment policy. They fail while
# submit_invoice records a tender the POS profile forbids, and they pass once
# that tender is rejected before the invoice is saved or submitted.

from __future__ import unicode_literals

import json
import sys
import types
import unittest


def _install_import_stubs():
    """Install the frappe/erpnext surface posapp.py imports.

    Payment, stock, and permission behavior below follows the versions POS
    Awesome 1.0.3 declares support for, read at the 2021-03-07 pins:
    erpnext 48b0f0da (version-13) and 3aede7da (version-12), frappe
    ae360132 (version-13) and 57e3c889 (version-12).
    """
    if "frappe" in sys.modules and not getattr(sys.modules["frappe"], "_posawesome_test_stub", False):
        raise RuntimeError("refusing to replace an already imported frappe")

    def ensure(name):
        if name in sys.modules and getattr(sys.modules[name], "_posawesome_test_stub", False):
            return sys.modules[name]
        module = types.ModuleType(name)
        module._posawesome_test_stub = True
        sys.modules[name] = module
        if "." in name:
            parent_name, child = name.rsplit(".", 1)
            parent = ensure(parent_name)
            setattr(parent, child, module)
        return module

    frappe = ensure("frappe")
    frappe._posawesome_test_stub = True
    ensure("frappe.model")
    ensure("frappe.model.document")
    ensure("frappe.utils")
    ensure("frappe.utils.background_jobs")
    ensure("frappe.utils.response")
    ensure("erpnext")
    ensure("erpnext.accounts")
    ensure("erpnext.accounts.party")
    ensure("erpnext.stock")
    ensure("erpnext.stock.get_item_details")

    class ValidationError(Exception):
        pass

    class PermissionError(Exception):
        pass

    class Session(dict):
        @property
        def user(self):
            return self.get("user")

        @user.setter
        def user(self, value):
            self["user"] = value

    class Flags(object):
        def __init__(self):
            self.ignore_permissions = False
            self.ignore_account_permission = False

    frappe.ValidationError = ValidationError
    frappe.PermissionError = PermissionError
    frappe.whitelisted = []
    frappe.guest_methods = []
    frappe.xss_safe_methods = []
    frappe.allowed_http_methods_for_whitelisted_func = {}
    frappe.session = Session(user="cashier@example.com")
    frappe.flags = Flags()
    frappe._ = lambda message: message
    frappe.model.document.Document = object

    # frappe/__init__.py whitelist at ae360132 lines 533-565.
    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        if not methods:
            methods = ["GET", "POST", "PUT", "DELETE"]

        def innerfn(fn):
            frappe.whitelisted.append(fn)
            frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
            if allow_guest:
                frappe.guest_methods.append(fn)
                if xss_safe:
                    frappe.xss_safe_methods.append(fn)
            return fn

        return innerfn

    # frappe/handler.py is_whitelisted at ae360132 lines 78-93.
    # version-12 (57e3c889 handler.py lines 66-83) raises for the same cases.
    def is_whitelisted(method):
        if frappe.session["user"] == "Guest":
            if method not in frappe.guest_methods:
                raise frappe.PermissionError("Not permitted")
        else:
            if method not in frappe.whitelisted:
                raise frappe.PermissionError("Not permitted")

    def throw(msg, exc=None, title=None, is_minimizable=None, wide=None, as_list=False):
        if exc is None:
            exc = ValidationError
        raise exc(msg)

    def publish_realtime(*args, **kwargs):
        return None

    def get_party_account(*args, **kwargs):
        return None

    def get_item_details(*args, **kwargs):
        return {}

    frappe.whitelist = whitelist
    frappe.is_whitelisted = is_whitelisted
    frappe.throw = throw
    frappe.publish_realtime = publish_realtime
    erpnext = sys.modules["erpnext"]
    erpnext.accounts.party.get_party_account = get_party_account
    erpnext.stock.get_item_details.get_item_details = get_item_details

    utils = sys.modules["frappe.utils"]

    def flt(value, precision=None):
        if value in (None, ""):
            number = 0.0
        else:
            number = float(value)
        if precision is None:
            return number
        return round(number, precision)

    def cint(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    utils.flt = flt
    utils.cint = cint
    utils.getdate = lambda value=None: value
    utils.now_datetime = lambda: None
    utils.nowdate = lambda: "2021-03-07"
    utils.get_datetime_str = lambda value=None: ""
    frappe.utils = utils

    world = World()
    frappe._payment_world = world

    def get_doc(doctype, name=None):
        if name is None and isinstance(doctype, dict):
            name = doctype.get("name")
            doctype = doctype.get("doctype")
        if doctype == "Sales Invoice":
            invoice = world.invoices.get(name)
            if invoice is None:
                raise frappe.DoesNotExistError(name)
            return invoice
        if doctype == "POS Profile":
            profile = world.profiles.get(name)
            if profile is None:
                raise frappe.DoesNotExistError(name)
            return Profile(profile)
        raise frappe.DoesNotExistError(doctype)

    def get_value(doctype, name, fieldname):
        if doctype != "POS Profile":
            return None
        profile = world.profiles.get(name)
        if profile is None:
            return None
        if isinstance(fieldname, (list, tuple)):
            return tuple(profile.get(field) for field in fieldname)
        return profile.get(fieldname)

    class _Row(dict):
        # frappe.get_all returns _dict rows, which expose fields as attributes.
        def __getattr__(self, key):
            try:
                return self[key]
            except KeyError:
                raise AttributeError(key)

    def get_all(doctype, filters=None, fields=None, **kwargs):
        if doctype != "Sales Invoice":
            return []
        filters = filters or {}
        rows = []
        for invoice in world.invoices.values():
            if filters.get("docstatus") not in (None, invoice.docstatus):
                continue
            if filters.get("posa_is_printed") not in (None, invoice.posa_is_printed):
                continue
            if filters.get("posa_pos_opening_shift") not in (None, invoice.posa_pos_opening_shift):
                continue
            rows.append(_Row(name=invoice.name))
        return rows

    def enqueue(method, queue="default", timeout=None, event=None, is_async=True, job_name=None, now=False, enqueue_after_commit=False, **kwargs):
        # frappe/utils/background_jobs.py enqueue at ae360132 lines 26-57
        # stores the session user and calls method(**kwargs) in the worker.
        world.enqueued.append({
            "method": method,
            "user": frappe.session["user"],
            "kwargs": kwargs,
        })

    class DoesNotExistError(Exception):
        pass

    frappe.DoesNotExistError = DoesNotExistError
    frappe.get_doc = get_doc
    frappe.get_value = get_value
    frappe.get_all = get_all
    frappe.db = types.SimpleNamespace(get_value=get_value)
    frappe.get_cached_value = get_value
    sys.modules["frappe.utils.background_jobs"].enqueue = enqueue
    return world


class Profile(object):
    def __init__(self, values):
        self.__dict__.update(values)

    def get(self, fieldname):
        return getattr(self, fieldname)


class Payment(object):
    def __init__(self, mode_of_payment, amount, idx=1):
        self.mode_of_payment = mode_of_payment
        self.amount = amount
        self.base_amount = 0
        self.default = 1 if idx == 1 else 0
        self.type = "Cash" if mode_of_payment == "Cash" else "Bank"
        self.idx = idx


class Item(object):
    def __init__(self, item_code, qty, warehouse, is_stock_item=1):
        self.item_code = item_code
        self.qty = qty
        self.warehouse = warehouse
        self.is_stock_item = is_stock_item


class Invoice(object):
    """Sales Invoice double for the steps submit_invoice actually reaches.

    Outstanding amount follows erpnext/controllers/taxes_and_totals.py
    calculate_paid_amount and calculate_outstanding_amount (version-13
    48b0f0da lines 541-616; version-12 3aede7da lines 521-588 and 741-756).
    validate_pos (sales_invoice.py version-13 lines 643-648, version-12
    lines 583-588) does not reject a short tender. Stock issue follows
    on_submit (version-13 lines 208-209) and SellingController.update_stock_ledger
    / get_sle_for_source_warehouse (version-13 lines 344-375).
    Permission follows frappe/model/document.py has_permission (ae360132
    lines 188-195) and check_docstatus_transition (lines 732-737).
    """

    def __init__(self, name, pos_profile, grand_total, payments, items, update_stock, is_return=0):
        self.doctype = "Sales Invoice"
        self.name = name
        self.pos_profile = pos_profile
        self.grand_total = grand_total
        self.payments = payments
        self.items = items
        self.update_stock = update_stock
        self.is_return = is_return
        self.is_pos = 1
        self.docstatus = 0
        self.conversion_rate = 1
        self.write_off_amount = 0
        self.loyalty_amount = 0
        self.redeem_loyalty_points = 0
        self.loyalty_points = 0
        self.due_date = "2021-03-07"
        self.posa_is_printed = 0
        self.posa_pos_opening_shift = "SHIFT-1"
        self.paid_amount = 0
        self.outstanding_amount = grand_total
        self.change_amount = 0
        self.flags = types.SimpleNamespace(ignore_permissions=False)
        self.world = None

    def calculate_paid_amount(self):
        paid_amount = 0.0
        if self.is_pos:
            for payment in self.payments:
                payment.amount = float(payment.amount or 0)
                payment.base_amount = payment.amount * float(self.conversion_rate or 1)
                paid_amount += payment.amount
        if self.redeem_loyalty_points and self.loyalty_amount:
            paid_amount += float(self.loyalty_amount) / float(self.conversion_rate or 1)
        self.paid_amount = round(paid_amount, 2)
        return self.paid_amount

    def calculate_outstanding_amount(self):
        self.calculate_paid_amount()
        grand_total = round(float(self.grand_total), 2)
        change_amount = 0.0
        if (
            not self.is_return
            and self.paid_amount > grand_total
            and any(getattr(payment, "type", None) == "Cash" for payment in self.payments)
        ):
            change_amount = round(self.paid_amount - grand_total + float(self.write_off_amount or 0), 2)
        self.change_amount = change_amount
        total_amount_to_pay = round(grand_total - float(self.write_off_amount or 0), 2)
        self.outstanding_amount = round(total_amount_to_pay - self.paid_amount + change_amount, 2)
        return self.outstanding_amount

    def _check_permission(self, permtype):
        # ignore_permissions short-circuits has_permission to True.
        if self.flags.ignore_permissions:
            return
        allowed = self.world.caller_can_submit if permtype == "submit" else self.world.caller_can_write
        if not allowed:
            raise sys.modules["frappe"].PermissionError(
                "Insufficient Permission for Sales Invoice ({0})".format(permtype)
            )

    def save(self):
        previous_status = self.world.db_status.get(self.name, 0)
        if self.docstatus == 1 and previous_status == 0:
            self._check_permission("submit")
        elif self.docstatus == 0:
            self._check_permission("write")
        self.calculate_outstanding_amount()
        self.world.db_status[self.name] = self.docstatus
        self.world.persisted.append({
            "name": self.name,
            "docstatus": self.docstatus,
            "paid_amount": self.paid_amount,
            "outstanding_amount": self.outstanding_amount,
            "posa_is_printed": self.posa_is_printed,
            "payments": [(payment.mode_of_payment, payment.amount) for payment in self.payments],
            "update_stock": self.update_stock,
        })
        return self

    def submit(self):
        # Document._submit sets docstatus then save(); on_submit issues stock.
        self.docstatus = 1
        self.save()
        if int(self.update_stock or 0) == 1 and not int(self.is_return or 0):
            for item in self.items:
                if int(item.is_stock_item or 0) == 1 and float(item.qty or 0) and item.warehouse:
                    self.world.stock_ledger.append({
                        "item_code": item.item_code,
                        "warehouse": item.warehouse,
                        "actual_qty": -1 * float(item.qty),
                        "voucher_no": self.name,
                    })
        return self


class World(object):
    def __init__(self):
        self.reset()

    def reset(self):
        self.invoices = {}
        self.profiles = {}
        self.persisted = []
        self.stock_ledger = []
        self.enqueued = []
        self.db_status = {}
        # Sales User can open the POS page but has no Sales Invoice write/submit
        # in erpnext sales_invoice.json at 48b0f0da and 3aede7da.
        self.caller_can_write = False
        self.caller_can_submit = False


WORLD = _install_import_stubs()

from posawesome.posawesome.api.posapp import (  # noqa: E402
    submit_invoice,
    submit_in_background_job,
)
import frappe  # noqa: E402


def _money(value):
    return round(float(value or 0), 2)


class SubmitInvoicePaymentPolicyTest(unittest.TestCase):
    def setUp(self):
        WORLD.reset()
        frappe.session["user"] = "cashier@example.com"
        frappe.flags.ignore_account_permission = False
        self.invoice = None

    def _profile(self, name, credit, partial, background=0):
        WORLD.profiles[name] = {
            "name": name,
            "posa_allow_credit_sale": credit,
            "posa_allow_partial_payment": partial,
            "posa_allow_submissions_in_background_job": background,
        }

    def _prepare(
        self,
        grand_total=100,
        stored_amount=100,
        credit=0,
        partial=0,
        background=0,
        update_stock=1,
        is_return=0,
        qty=2,
        can_write=False,
        can_submit=False,
        extra_payment=None,
    ):
        self._profile("Shop Floor", credit, partial, background)
        self._profile("Permissive Register", credit=1, partial=1, background=0)
        payments = [Payment("Cash", stored_amount, idx=1)]
        if extra_payment is not None:
            payments.append(Payment("Bank", extra_payment, idx=2))
        invoice = Invoice(
            name="ACC-SINV-2021-00001",
            pos_profile="Shop Floor",
            grand_total=grand_total,
            payments=payments,
            items=[Item("ITEM-1", qty if not is_return else -abs(qty), "Stores - SC", is_stock_item=1)],
            update_stock=update_stock,
            is_return=is_return,
        )
        invoice.world = WORLD
        WORLD.invoices[invoice.name] = invoice
        WORLD.db_status[invoice.name] = 0
        WORLD.caller_can_write = can_write
        WORLD.caller_can_submit = can_submit
        self.invoice = invoice
        return invoice

    def _payload(self, amount, loyalty_amount=0, redeem_loyalty_points=0, loyalty_points=0, lie=None):
        # The browser posts the whole invoice document. An attacker can replace
        # grand_total and pos_profile in that JSON; the server must use the
        # stored invoice for both.
        lie = lie or {}
        data = {
            "name": self.invoice.name,
            "grand_total": lie.get("grand_total", self.invoice.grand_total),
            "pos_profile": lie.get("pos_profile", self.invoice.pos_profile),
            "due_date": "2021-03-08",
            "loyalty_amount": loyalty_amount,
            "redeem_loyalty_points": redeem_loyalty_points,
            "loyalty_points": loyalty_points,
            "payments": lie.get("payments", [
                {"mode_of_payment": "Cash", "amount": amount},
            ]),
        }
        return json.dumps(data)

    def _assert_refused(self, amount, **payload_kwargs):
        try:
            result = submit_invoice(self._payload(amount, **payload_kwargs))
        except frappe.ValidationError:
            self.assertEqual(WORLD.persisted, [])
            self.assertEqual(WORLD.stock_ledger, [])
            self.assertEqual(WORLD.enqueued, [])
            self.assertEqual(self.invoice.docstatus, 0)
            return
        self.fail(
            "submit_invoice accepted a forbidden tender. "
            "result={result} paid={paid} outstanding={outstanding} "
            "docstatus={docstatus} printed={printed} stock={stock} "
            "persisted={persisted}".format(
                result=result,
                paid=self.invoice.paid_amount,
                outstanding=self.invoice.outstanding_amount,
                docstatus=self.invoice.docstatus,
                printed=self.invoice.posa_is_printed,
                stock=WORLD.stock_ledger,
                persisted=WORLD.persisted,
            )
        )

    def _assert_accepted(self, amount, outstanding, stock_qty, **payload_kwargs):
        result = submit_invoice(self._payload(amount, **payload_kwargs))
        self.assertEqual(result["name"], self.invoice.name)
        self.assertEqual(result["status"], 1)
        self.assertEqual(self.invoice.docstatus, 1)
        self.assertEqual(_money(self.invoice.outstanding_amount), _money(outstanding))
        self.assertTrue(self.invoice.flags.ignore_permissions)
        if stock_qty:
            self.assertEqual(len(WORLD.stock_ledger), 1)
            self.assertEqual(WORLD.stock_ledger[0]["actual_qty"], stock_qty)
            self.assertEqual(WORLD.stock_ledger[0]["item_code"], "ITEM-1")
            self.assertEqual(WORLD.stock_ledger[0]["voucher_no"], self.invoice.name)
        else:
            self.assertEqual(WORLD.stock_ledger, [])

    def test_signed_in_user_can_call_submit_invoice_guest_cannot(self):
        # Reachability of the whitelisted method, independent of the payment policy.
        frappe.session["user"] = "Guest"
        with self.assertRaises(frappe.PermissionError):
            frappe.is_whitelisted(submit_invoice)
        frappe.session["user"] = "cashier@example.com"
        frappe.is_whitelisted(submit_invoice)
        self.assertIn(submit_invoice, frappe.whitelisted)
        self.assertNotIn(submit_invoice, frappe.guest_methods)
        self.assertFalse(hasattr(submit_in_background_job, "allow_guest"))
        self.assertNotIn(submit_in_background_job, frappe.whitelisted)

    def test_zero_tender_is_refused_when_credit_sales_and_partial_payments_are_off(self):
        # Stored row is already a full tender. The request replaces it with 0.
        # Checking the stored row and then writing the request must not pass.
        self._prepare(grand_total=100, stored_amount=100, credit=0, partial=0, update_stock=1)
        self._assert_refused(0, lie={
            "grand_total": 0,
            "pos_profile": "Permissive Register",
        })

    def test_token_tender_is_refused_when_partial_payment_is_off(self):
        self._prepare(
            grand_total=80,
            stored_amount=80,
            credit=0,
            partial=0,
            update_stock=1,
            qty=1,
            extra_payment=0,
        )
        self._assert_refused(0.01, lie={
            "payments": [
                {"mode_of_payment": "Cash", "amount": 0},
                {"mode_of_payment": "Bank", "amount": 0.01},
            ],
        })

    def test_partial_tender_is_refused_when_partial_payment_is_off_even_if_credit_is_on(self):
        self._prepare(grand_total=100, stored_amount=100, credit=1, partial=0, update_stock=1)
        self._assert_refused(40)

    def test_zero_tender_is_refused_when_partial_is_on_and_credit_is_off(self):
        self._prepare(grand_total=100, stored_amount=0, credit=0, partial=1, update_stock=0)
        self._assert_refused(0)

    def test_zero_tender_is_refused_for_a_user_who_already_may_submit_sales_invoices(self):
        self._prepare(
            grand_total=100,
            stored_amount=100,
            credit=0,
            partial=0,
            update_stock=1,
            can_write=True,
            can_submit=True,
        )
        self._assert_refused(0)

    def test_background_submission_does_not_save_a_forbidden_tender(self):
        self._prepare(
            grand_total=100,
            stored_amount=100,
            credit=0,
            partial=0,
            background=1,
            update_stock=1,
        )
        self._assert_refused(0)

    def test_short_loyalty_redemption_is_refused_when_partial_payment_is_off(self):
        self._prepare(grand_total=100, stored_amount=100, credit=0, partial=0, update_stock=1)
        self._assert_refused(0, loyalty_amount=25, redeem_loyalty_points=1, loyalty_points=25)

    def test_full_tender_is_accepted_when_credit_and_partial_are_off(self):
        self._prepare(grand_total=100, stored_amount=0, credit=0, partial=0, update_stock=1, qty=2)
        self._assert_accepted(100, outstanding=0, stock_qty=-2)

    def test_overtender_is_accepted_and_does_not_leave_a_receivable(self):
        self._prepare(grand_total=100, stored_amount=0, credit=0, partial=0, update_stock=0)
        self._assert_accepted(150, outstanding=0, stock_qty=None)

    def test_zero_tender_is_accepted_only_when_credit_sales_are_enabled(self):
        self._prepare(grand_total=100, stored_amount=100, credit=1, partial=1, update_stock=1, qty=3)
        self._assert_accepted(0, outstanding=100, stock_qty=-3)
        self.assertEqual(self.invoice.paid_amount, 0)

    def test_partial_tender_is_accepted_when_partial_is_on_and_credit_is_off(self):
        self._prepare(grand_total=100, stored_amount=100, credit=0, partial=1, update_stock=1, qty=1)
        self._assert_accepted(40, outstanding=60, stock_qty=-1)

    def test_loyalty_covering_the_total_is_accepted_when_credit_sales_are_off(self):
        self._prepare(grand_total=100, stored_amount=0, credit=0, partial=0, update_stock=1, qty=1)
        self._assert_accepted(
            0,
            outstanding=0,
            stock_qty=-1,
            loyalty_amount=100,
            redeem_loyalty_points=1,
            loyalty_points=100,
        )

    def test_full_return_tender_is_accepted_when_credit_sales_are_off(self):
        self._prepare(
            grand_total=-50,
            stored_amount=-50,
            credit=0,
            partial=0,
            update_stock=1,
            is_return=1,
            qty=1,
        )
        result = submit_invoice(self._payload(-50))
        self.assertEqual(result["status"], 1)
        self.assertEqual(WORLD.stock_ledger, [])

    def test_forbidden_tender_is_not_left_for_the_background_job_to_submit(self):
        # submit_in_background_job is not whitelisted. It submits whatever
        # submit_invoice already saved. Refusal has to happen before that save,
        # otherwise this job issues the stock for the unpaid invoice.
        self._prepare(grand_total=100, stored_amount=100, credit=0, partial=0, background=1, update_stock=1, qty=4)
        self._assert_refused(0)
        self.assertEqual(WORLD.stock_ledger, [])


if __name__ == "__main__":
    unittest.main()
