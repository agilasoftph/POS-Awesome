# -*- coding: utf-8 -*-
"""Failing authorization tests for POS Awesome invoice removal.

These tests exercise the whitelisted delete path the product ships:
posawesome.posawesome.api.posapp.delete_invoice, and the shift-close path
that removes drafts the same way (POSClosingShift.delete_draft_invoices).

They are expected to fail while the vulnerability is present and to pass
once deletion is limited to an unprinted draft on the caller's open shift,
the register profile allows deletion, the caller has delete permission on
that same invoice, and the delete is performed without forcing past link
checks. A refusal must leave the invoice, its child rows, and any __Auth
marker untouched.

Run from the repository root:

    python tests/test_delete_invoice_authorization.py
"""

from __future__ import unicode_literals

import importlib
import inspect
import os
import sys
import types
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# Sales Invoice DocPerm rows shipped with ERPNext v12.15.0 and v13.0.0
# (erpnext/accounts/doctype/sales_invoice/sales_invoice.json). Only Accounts
# Manager has delete at permlevel 0. Accounts User does not. Sales User has
# no Sales Invoice permission row. Share does not grant delete.
SALES_INVOICE_PERMS = {
    "Accounts Manager": {
        "read": 1,
        "write": 1,
        "create": 1,
        "delete": 1,
        "submit": 1,
        "cancel": 1,
        "amend": 1,
    },
    "Accounts User": {
        "read": 1,
        "write": 1,
        "create": 1,
        "submit": 1,
        "amend": 1,
    },
}


class PermissionError(Exception):
    pass


class ValidationError(Exception):
    pass


class LinkExistsError(ValidationError):
    pass


class DoesNotExistError(ValidationError):
    pass


class _dict(dict):
    def __getattr__(self, key):
        return self.get(key)


class Flags(object):
    def __init__(self):
        self._values = {}

    def __getattr__(self, key):
        return self._values.get(key)

    def __setattr__(self, key, value):
        if key == "_values":
            object.__setattr__(self, key, value)
        else:
            self._values[key] = value

    def update(self, other):
        if not other:
            return
        self._values.update(other)

    def get(self, key, default=None):
        return self._values.get(key, default)


class Meta(object):
    def __init__(self, doctype):
        self.autoname = None
        self.name = doctype

    def get_table_fields(self):
        if self.name == "Sales Invoice":
            return [_dict(options="Sales Invoice Item")]
        return []


class Doc(object):
    def __init__(self, data):
        self.__dict__.update(data)
        self.flags = Flags()
        self.meta = Meta(data.get("doctype"))

    def get(self, key, default=None):
        return self.__dict__.get(key, default)

    def has_permission(self, permtype="read", verbose=False):
        # frappe/model/document.py Document.has_permission (v12.15.0).
        if self.flags.ignore_permissions:
            return True
        return has_permission(self.doctype, permtype, self)

    def run_method(self, method, *args, **kwargs):
        return None

    def notify_update(self):
        return None

    def as_json(self):
        return "{}"

    def db_insert(self):
        return None


class Session(object):
    def __init__(self, user):
        self.user = user

    def __getitem__(self, key):
        if key == "user":
            return self.user
        raise KeyError(key)


class World(object):
    def __init__(self):
        self.docs = {}
        self.auth = set()
        self.links = []
        self.users = {}
        self.reads = {}
        self.swap_invoice = None
        self.delete_calls = []
        self.session = Session("Guest")

    def add(self, doctype, name, **fields):
        fields["doctype"] = doctype
        fields["name"] = name
        self.docs.setdefault(doctype, {})[name] = fields
        return fields

    def note_read(self, doctype, name):
        if doctype != "Sales Invoice" or name != self.swap_invoice:
            return
        key = (doctype, name)
        self.reads[key] = self.reads.get(key, 0) + 1
        if self.reads[key] == 1:
            # The authorizing snapshot was just returned. Later reads of this
            # name see a different shift, so a check that is not repeated
            # against the document about to be deleted will remove the wrong
            # record.
            self.docs[doctype][name]["posa_pos_opening_shift"] = "SHIFT-SWAPPED"
            self.add(
                "POS Opening Shift",
                "SHIFT-SWAPPED",
                user="someone-else@example.com",
                pos_profile="PROFILE-DENIED",
                status="Open",
                docstatus=1,
            )
            self.add("POS Profile", "PROFILE-DENIED", posa_allow_delete=0)


WORLD = World()


def has_permission(doctype, ptype="read", doc=None, user=None, verbose=False, throw=False):
    """Role permission check matching frappe/permissions.py for these DocPerms.

    Administrator is allowed. Otherwise a permlevel-0 row for one of the
    user's roles must set the permission type. There is no delete-via-share
    grant (frappe/permissions.py false_if_not_shared omits delete).
    """
    user = user or WORLD.session.user
    if doc is not None and not isinstance(doc, str):
        doctype = doc.doctype
    if user == "Administrator":
        return True
    if doctype != "Sales Invoice":
        return False
    for role in WORLD.users.get(user, []):
        if SALES_INVOICE_PERMS.get(role, {}).get(ptype):
            return True
    return False


def _note_and_copy(doctype, name):
    row = WORLD.docs.get(doctype, {}).get(name)
    if row is None:
        return None
    copied = dict(row)
    WORLD.note_read(doctype, name)
    return copied


def get_doc(doctype, name=None):
    if isinstance(doctype, dict):
        return Doc(dict(doctype))
    copied = _note_and_copy(doctype, name)
    if copied is None:
        raise DoesNotExistError(doctype + " " + str(name))
    return Doc(copied)


def get_value(doctype, name, field):
    copied = _note_and_copy(doctype, name)
    if copied is None:
        return None
    return copied.get(field)


def db_exists(doctype, name):
    return name in WORLD.docs.get(doctype, {})


def db_get_value(doctype, name, field):
    return get_value(doctype, name, field)


def db_get_all(doctype, filters=None, fields=None, **kwargs):
    filters = filters or {}
    rows = []
    for name, row in WORLD.docs.get(doctype, {}).items():
        if _filters_match(row, filters):
            rows.append(_dict(row))
    return rows


def _filters_match(row, filters):
    for key, expected in filters.items():
        value = row.get(key)
        if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
            if value not in expected[1]:
                return False
        elif value != expected:
            return False
    return True


def linked(name):
    for link in WORLD.links:
        if link.get("value") == name and int(link.get("docstatus") or 0) < 2:
            if link.get("parenttype") not in (
                "Communication",
                "ToDo",
                "DocShare",
                "Email Unsubscribe",
                "Activity Log",
                "File",
                "Version",
                "Document Follow",
                "Comment",
                "View Log",
                "Tag Link",
                "Notification Log",
                "Email Queue",
            ):
                return True
    return False


def delete_doc(doctype, name, force=0, ignore_permissions=False, ignore_missing=True, **kwargs):
    """delete_doc order from frappe/model/delete_doc.py v12.15.0 and v13.0.0.

    Password rows are removed before the permission check. Permission and
    submitted-document checks run before link checks. force skips only the
    link checks. Submitted documents (docstatus == 1) are refused either way.
    """
    WORLD.delete_calls.append(
        {"doctype": doctype, "name": name, "force": force, "ignore_permissions": ignore_permissions}
    )
    if not db_exists(doctype, name):
        if not ignore_missing:
            raise DoesNotExistError(name)
        return False

    WORLD.auth.discard((doctype, name))
    doc = get_doc(doctype, name)

    if (
        not ignore_permissions
        and WORLD.session.user != "Administrator"
        and not doc.has_permission("delete")
    ):
        raise PermissionError("User not allowed to delete {0}: {1}".format(doctype, name))

    if int(doc.docstatus or 0) == 1:
        raise ValidationError("Submitted Record cannot be deleted")

    doc.run_method("on_trash")

    if not force and linked(name):
        raise LinkExistsError("Cannot delete because {0} {1} is linked".format(doctype, name))

    WORLD.docs[doctype].pop(name, None)
    for child_doctype, rows in list(WORLD.docs.items()):
        for child_name, child in list(rows.items()):
            if child.get("parent") == name and child.get("parenttype") == doctype:
                rows.pop(child_name, None)
    return True


def db_sql(query, values=None, as_dict=0, **kwargs):
    compact = " ".join(query.split()).lower()
    if "from `tabsales invoice`" in compact and "posa_pos_opening_shift" in compact:
        shift = values[0] if isinstance(values, (list, tuple)) else values
        found = []
        for name, row in WORLD.docs.get("Sales Invoice", {}).items():
            if (
                int(row.get("docstatus") or 0) == 0
                and not row.get("posa_is_printed")
                and row.get("posa_pos_opening_shift") == shift
            ):
                found.append(_dict(name=name))
        return found
    if compact.startswith("delete from `__auth`"):
        params = values or {}
        WORLD.auth.discard((params.get("doctype"), params.get("name")))
        return ()
    return []


def throw(msg, exc=ValidationError, title=None, is_minimizable=None):
    raise exc(msg)


def msgprint(msg, title=None, raise_exception=0, **kwargs):
    if raise_exception:
        if isinstance(raise_exception, type) and issubclass(raise_exception, Exception):
            raise raise_exception(msg)
        raise ValidationError(msg)


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def inner(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn

    return inner


def _(text, *args, **kwargs):
    return text


frappe = types.ModuleType("frappe")
frappe.whitelist = whitelist
frappe.whitelisted = []
frappe.guest_methods = []
frappe.xss_safe_methods = []
frappe.allowed_http_methods_for_whitelisted_func = {}
frappe._ = _
frappe.throw = throw
frappe.msgprint = msgprint
frappe.get_doc = get_doc
frappe.get_value = get_value
frappe.delete_doc = delete_doc
frappe.has_permission = has_permission
frappe.PermissionError = PermissionError
frappe.ValidationError = ValidationError
frappe.LinkExistsError = LinkExistsError
frappe.DoesNotExistError = DoesNotExistError
frappe.session = WORLD.session
frappe.flags = Flags()
frappe.form_dict = {}
frappe.local = types.SimpleNamespace(request=types.SimpleNamespace(method="POST"), role_permissions={})
frappe.get_roles = lambda user=None: list(WORLD.users.get(user or WORLD.session.user, []))
frappe.get_hooks = lambda hook=None: {}
frappe.publish_realtime = lambda *args, **kwargs: None
frappe.db = types.SimpleNamespace(
    exists=db_exists,
    get_value=db_get_value,
    get_all=db_get_all,
    sql=db_sql,
    get_list=db_get_all,
)


def install_stubs():
    sys.path.insert(0, REPO_ROOT)
    utils = types.ModuleType("frappe.utils")
    utils.cint = lambda value: int(value or 0) if str(value or "").lstrip("-").replace(".", "", 1).isdigit() else 0
    utils.getdate = lambda *a, **k: None
    utils.nowdate = lambda *a, **k: None
    utils.now_datetime = lambda *a, **k: None
    utils.flt = lambda value=0, *a, **k: float(value or 0)
    utils.get_datetime_str = lambda *a, **k: ""
    utils.get_datetime = lambda *a, **k: None
    utils.sanitize_html = lambda value: value
    background = types.ModuleType("frappe.utils.background_jobs")
    background.enqueue = lambda *a, **k: None
    model = types.ModuleType("frappe.model")
    document = types.ModuleType("frappe.model.document")

    class Document(object):
        def __init__(self, *args, **kwargs):
            self.flags = Flags()

    document.Document = Document
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *a, **k: None
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *a, **k: None
    taxes = types.ModuleType("erpnext.controllers.taxes_and_totals")
    taxes.get_itemised_tax_breakup_data = lambda *a, **k: None
    posawesome_pkg = types.ModuleType("posawesome")
    posawesome_pkg.console = lambda *a, **k: None
    posawesome_pkg.__path__ = [os.path.join(REPO_ROOT, "posawesome")]
    posawesome_pkg.__version__ = "1.0.3"

    modules = {
        "frappe": frappe,
        "frappe.utils": utils,
        "frappe.utils.background_jobs": background,
        "frappe.model": model,
        "frappe.model.document": document,
        "erpnext": types.ModuleType("erpnext"),
        "erpnext.accounts": types.ModuleType("erpnext.accounts"),
        "erpnext.accounts.party": party,
        "erpnext.stock": types.ModuleType("erpnext.stock"),
        "erpnext.stock.get_item_details": item_details,
        "erpnext.controllers": types.ModuleType("erpnext.controllers"),
        "erpnext.controllers.taxes_and_totals": taxes,
        "posawesome": posawesome_pkg,
    }
    for name, module in modules.items():
        sys.modules[name] = module


install_stubs()
posapp = importlib.import_module("posawesome.posawesome.api.posapp")
closing_shift = importlib.import_module(
    "posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift"
)


def invoke(method, user, form, http_method="POST"):
    """Entry sequence from frappe/handler.py is_whitelisted and frappe.call.

    Guest calls are rejected unless the method was whitelisted with
    allow_guest. Logged-in users may call a whitelisted method. Arguments
    named ignore_permissions or flags are dropped before the function runs
    (frappe/__init__.py get_newargs, v12.15.0).
    """
    WORLD.session.user = user
    frappe.session = WORLD.session
    frappe.local.request.method = http_method
    if user == "Guest":
        if method not in frappe.guest_methods:
            raise PermissionError("Not permitted")
    elif method not in frappe.whitelisted:
        raise PermissionError("Not permitted")
    if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
        raise PermissionError("Not permitted")

    spec = inspect.getfullargspec(method)
    kwargs = {}
    for key, value in form.items():
        if key in spec.args or spec.varkw:
            kwargs[key] = value
    kwargs.pop("ignore_permissions", None)
    kwargs.pop("flags", None)
    return method(**kwargs)


def child_names(invoice_name):
    found = []
    for rows in WORLD.docs.values():
        for name, row in rows.items():
            if row.get("parent") == invoice_name and row.get("parenttype") == "Sales Invoice":
                found.append(name)
    return found


class DeleteInvoiceAuthorizationTests(unittest.TestCase):
    def setUp(self):
        WORLD.docs = {}
        WORLD.auth = set()
        WORLD.links = []
        WORLD.users = {}
        WORLD.reads = {}
        WORLD.swap_invoice = None
        WORLD.delete_calls = []
        WORLD.session.user = "Guest"
        frappe.session = WORLD.session
        self.manager = "accounts.manager@example.com"
        self.sales_user = "sales.user@example.com"
        self.accounts_user = "accounts.user@example.com"
        WORLD.users[self.manager] = ["Accounts Manager"]
        WORLD.users[self.sales_user] = ["Sales User"]
        WORLD.users[self.accounts_user] = ["Accounts User"]

    def seed_invoice(
        self,
        name,
        shift,
        profile,
        allow_delete,
        owner,
        shift_user=None,
        shift_status="Open",
        shift_docstatus=1,
        printed=0,
        docstatus=0,
        linked=False,
        with_auth=False,
    ):
        self.seed_shift(shift, profile, allow_delete, shift_user or owner, shift_status, shift_docstatus)
        WORLD.add(
            "Sales Invoice",
            name,
            posa_pos_opening_shift=shift,
            posa_is_printed=printed,
            docstatus=docstatus,
            owner=owner,
        )
        WORLD.add(
            "Sales Invoice Item",
            name + "-item",
            parent=name,
            parenttype="Sales Invoice",
            item_code="ITEM-1",
        )
        if linked:
            WORLD.links.append(
                {
                    "link_doctype": "Payment Entry Reference",
                    "fieldname": "reference_name",
                    "value": name,
                    "name": "PER-" + name,
                    "parent": "PE-" + name,
                    "parenttype": "Payment Entry",
                    "docstatus": 0,
                }
            )
        if with_auth:
            WORLD.auth.add(("Sales Invoice", name))

    def seed_shift(self, shift, profile, allow_delete, user, status="Open", docstatus=1):
        WORLD.add(
            "POS Opening Shift",
            shift,
            user=user,
            pos_profile=profile,
            status=status,
            docstatus=docstatus,
        )
        WORLD.add("POS Profile", profile, posa_allow_delete=allow_delete)

    def assert_invoice_kept(self, name):
        self.assertIn(name, WORLD.docs.get("Sales Invoice", {}))
        self.assertIn(name + "-item", WORLD.docs.get("Sales Invoice Item", {}))

    def assert_intact(self, name):
        self.assert_invoice_kept(name)
        # Refusal must happen before delete_doc. That framework call removes
        # __Auth rows before it checks permission, docstatus, or links.
        self.assertIn(("Sales Invoice", name), WORLD.auth)

    def call_delete(self, user, invoice, **extra):
        form = {"invoice": invoice, "ignore_permissions": True, "flags": {"ignore_permissions": True}}
        form.update(extra)
        return invoke(posapp.delete_invoice, user, form, http_method="POST")

    def test_guest_cannot_invoke_delete_invoice(self):
        self.seed_invoice(
            "INV-GUEST",
            shift="SHIFT-GUEST",
            profile="PROFILE-GUEST",
            allow_delete=1,
            owner=self.manager,
            with_auth=True,
        )
        with self.assertRaises(PermissionError):
            self.call_delete("Guest", "INV-GUEST")
        self.assert_intact("INV-GUEST")
        self.assertEqual(WORLD.delete_calls, [])

    def test_sales_user_cannot_delete_own_unprinted_draft(self):
        self.seed_invoice(
            "INV-SALES",
            shift="SHIFT-SALES",
            profile="PROFILE-SALES",
            allow_delete=1,
            owner=self.sales_user,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.sales_user, "INV-SALES")
        self.assert_intact("INV-SALES")

    def test_accounts_user_without_delete_bit_cannot_delete(self):
        self.seed_invoice(
            "INV-ACCOUNTS",
            shift="SHIFT-ACCOUNTS",
            profile="PROFILE-ACCOUNTS",
            allow_delete=1,
            owner=self.accounts_user,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.accounts_user, "INV-ACCOUNTS")
        self.assert_intact("INV-ACCOUNTS")

    def test_profile_disallow_blocks_delete_of_own_draft(self):
        self.seed_invoice(
            "INV-NODELETE",
            shift="SHIFT-NODELETE",
            profile="PROFILE-NODELETE",
            allow_delete=0,
            owner=self.manager,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-NODELETE")
        self.assert_intact("INV-NODELETE")

    def test_draft_on_another_users_shift_is_not_deleted(self):
        self.seed_invoice(
            "INV-OTHER",
            shift="SHIFT-OTHER",
            profile="PROFILE-OTHER",
            allow_delete=1,
            owner="cashier@example.com",
            shift_user="cashier@example.com",
            with_auth=True,
        )
        self.seed_shift("SHIFT-MANAGER", "PROFILE-OTHER", 1, self.manager)
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-OTHER")
        self.assert_intact("INV-OTHER")

    def test_draft_on_closed_shift_is_not_deleted(self):
        self.seed_invoice(
            "INV-CLOSED",
            shift="SHIFT-CLOSED",
            profile="PROFILE-CLOSED",
            allow_delete=1,
            owner=self.manager,
            shift_status="Closed",
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-CLOSED")
        self.assert_intact("INV-CLOSED")

    def test_printed_invoice_is_not_deleted(self):
        self.seed_invoice(
            "INV-PRINTED",
            shift="SHIFT-PRINTED",
            profile="PROFILE-PRINTED",
            allow_delete=1,
            owner=self.manager,
            printed=1,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-PRINTED")
        self.assert_intact("INV-PRINTED")

    def test_submitted_invoice_is_not_deleted(self):
        self.seed_invoice(
            "INV-SUBMITTED",
            shift="SHIFT-SUBMITTED",
            profile="PROFILE-SUBMITTED",
            allow_delete=1,
            owner=self.manager,
            docstatus=1,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-SUBMITTED")
        self.assert_intact("INV-SUBMITTED")

    def test_cancelled_invoice_is_not_deleted(self):
        self.seed_invoice(
            "INV-CANCELLED",
            shift="SHIFT-CANCELLED",
            profile="PROFILE-CANCELLED",
            allow_delete=1,
            owner=self.manager,
            docstatus=2,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-CANCELLED")
        self.assert_intact("INV-CANCELLED")

    def test_linked_draft_is_not_deleted(self):
        self.seed_invoice(
            "INV-LINKED",
            shift="SHIFT-LINKED",
            profile="PROFILE-LINKED",
            allow_delete=1,
            owner=self.manager,
            linked=True,
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-LINKED")
        self.assert_invoice_kept("INV-LINKED")
        self.assertTrue(linked("INV-LINKED"))
        for call in WORLD.delete_calls:
            self.assertFalse(call["force"])
            self.assertEqual(call["name"], "INV-LINKED")
            self.assertFalse(call["ignore_permissions"])

    def test_request_does_not_delete_a_different_invoice(self):
        self.seed_invoice(
            "INV-MINE",
            shift="SHIFT-MINE",
            profile="PROFILE-MINE",
            allow_delete=1,
            owner=self.manager,
            with_auth=True,
        )
        self.seed_invoice(
            "INV-THEIRS",
            shift="SHIFT-THEIRS",
            profile="PROFILE-THEIRS",
            allow_delete=0,
            owner="cashier@example.com",
            shift_user="cashier@example.com",
            with_auth=True,
        )
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-THEIRS")
        self.assert_intact("INV-MINE")
        self.assert_intact("INV-THEIRS")

    def test_recheck_same_invoice_before_delete(self):
        self.seed_invoice(
            "INV-SWAP",
            shift="SHIFT-SWAP",
            profile="PROFILE-SWAP",
            allow_delete=1,
            owner=self.manager,
            with_auth=True,
        )
        WORLD.swap_invoice = "INV-SWAP"
        with self.assertRaises(Exception):
            self.call_delete(self.manager, "INV-SWAP")
        self.assertIn("INV-SWAP", WORLD.docs.get("Sales Invoice", {}))
        self.assertIn("INV-SWAP-item", WORLD.docs.get("Sales Invoice Item", {}))
        self.assertEqual(
            WORLD.docs["Sales Invoice"]["INV-SWAP"]["posa_pos_opening_shift"],
            "SHIFT-SWAPPED",
        )

    def test_allowed_unlinked_draft_on_open_shift_is_deleted(self):
        self.seed_invoice(
            "INV-OK",
            shift="SHIFT-OK",
            profile="PROFILE-OK",
            allow_delete=1,
            owner=self.manager,
            with_auth=True,
        )
        self.call_delete(self.manager, "INV-OK")
        self.assertNotIn("INV-OK", WORLD.docs.get("Sales Invoice", {}))
        self.assertEqual(child_names("INV-OK"), [])
        self.assertEqual(len(WORLD.delete_calls), 1)
        self.assertFalse(WORLD.delete_calls[0]["force"])
        self.assertEqual(WORLD.delete_calls[0]["name"], "INV-OK")
        self.assertFalse(WORLD.delete_calls[0]["ignore_permissions"])

    def test_closing_shift_respects_profile_and_does_not_force_linked_drafts(self):
        WORLD.session.user = self.manager
        frappe.session = WORLD.session
        self.seed_invoice(
            "INV-CLOSE-KEEP",
            shift="SHIFT-CLOSE",
            profile="PROFILE-CLOSE",
            allow_delete=0,
            owner=self.manager,
            with_auth=True,
        )
        self.seed_invoice(
            "INV-CLOSE-OTHER",
            shift="SHIFT-ELSE",
            profile="PROFILE-ELSE",
            allow_delete=1,
            owner=self.manager,
            with_auth=True,
        )
        closing = types.SimpleNamespace(pos_profile="PROFILE-CLOSE", pos_opening_shift="SHIFT-CLOSE")
        closing_shift.POSClosingShift.delete_draft_invoices(closing)
        self.assert_intact("INV-CLOSE-KEEP")
        self.assert_intact("INV-CLOSE-OTHER")
        self.assertEqual(WORLD.delete_calls, [])

        WORLD.docs["POS Profile"]["PROFILE-CLOSE"]["posa_allow_delete"] = 1
        closing_shift.POSClosingShift.delete_draft_invoices(closing)
        self.assertNotIn("INV-CLOSE-KEEP", WORLD.docs.get("Sales Invoice", {}))
        self.assertEqual(child_names("INV-CLOSE-KEEP"), [])
        self.assert_intact("INV-CLOSE-OTHER")
        self.assertEqual([call["name"] for call in WORLD.delete_calls], ["INV-CLOSE-KEEP"])
        self.assertFalse(WORLD.delete_calls[0]["force"])

        WORLD.delete_calls = []
        self.seed_invoice(
            "INV-CLOSE-LINKED",
            shift="SHIFT-CLOSE",
            profile="PROFILE-CLOSE",
            allow_delete=1,
            owner=self.manager,
            linked=True,
            with_auth=True,
        )
        try:
            closing_shift.POSClosingShift.delete_draft_invoices(closing)
        except LinkExistsError:
            pass
        self.assert_invoice_kept("INV-CLOSE-LINKED")
        self.assert_intact("INV-CLOSE-OTHER")
        for call in WORLD.delete_calls:
            self.assertFalse(call["force"])
            self.assertEqual(call["name"], "INV-CLOSE-LINKED")


if __name__ == "__main__":
    unittest.main()
