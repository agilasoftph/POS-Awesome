# -*- coding: utf-8 -*-
# Copyright (c) 2020, Youssef Restom and Contributors
# See license.txt
"""Authorization spec for the opening-shift lookup.

These tests fail while check_opening_shift trusts the caller-supplied cashier
and returns the shift, POS Profile, company, and stock setting without a read
check. They pass once that lookup uses the signed-in user and withholds each
document the signed-in user cannot read.

The Frappe stand-in below follows frappe v12.15.0 and v13.0.0 for the steps
this call actually runs: whitelist gating, argument binding, get_all skipping
permissions, get_doc loading without a read check, and JSON serialization of
documents. It is not the Frappe product.
"""

from __future__ import unicode_literals

import inspect
import json
import os
import sys
import types
import unittest


VICTIM_USER = "victim-cashier@example.com"
ATTACKER_USER = "attacker@example.com"
SALES_USER = "sales-user@example.com"
SALES_MANAGER = "sales-manager@example.com"
PRIVILEGED_USER = "privileged@example.com"

VICTIM_MARKERS = (
    "POSA-OS-VICTIM-0001",
    "VICTIM-CASH-DRAWER",
    "4825.55",
    "VICTIM-WAREHOUSE",
    "VICTIM-PRICE-LIST",
    "VICTIM-CO-TAX",
)
SALES_USER_SECRET_MARKERS = (
    "POSA-OS-SALESUSER-0001",
    "SALESUSER-CASH-DRAWER",
    "SALESUSER-WAREHOUSE",
    "SALESUSER-PRICE-LIST",
    "allow_negative_stock",
)
MANAGER_OWN_MARKERS = (
    "POSA-OS-MANAGER-0001",
    "MANAGER-CASH-DRAWER",
)
PRIVILEGED_MARKERS = (
    "POSA-OS-PRIV-0001",
    "PRIV-CASH-DRAWER",
    "77.25",
    "PRIV-WAREHOUSE",
    "PRIV-PRICE-LIST",
    "PRIV-CO-TAX",
    "allow_negative_stock",
)


def _opening_shift_permissions():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    path = os.path.join(
        root,
        "posawesome",
        "posawesome",
        "doctype",
        "pos_opening_shift",
        "pos_opening_shift.json",
    )
    with open(path) as handle:
        return json.load(handle)["permissions"]


# Read roles taken from the DocType JSON shipped by erpnext v12.15.0.
# POS Profile: erpnext/accounts/doctype/pos_profile/pos_profile.json
# Company: erpnext/setup/doctype/company/company.json
# Stock Settings: erpnext/stock/doctype/stock_settings/stock_settings.json
_PROFILE_READ_ROLES = ("Accounts Manager", "Accounts User")
_COMPANY_READ_ROLES = (
    "System Manager",
    "Accounts User",
    "Employee",
    "Sales User",
    "Purchase User",
    "Stock User",
    "Projects User",
    "Accounts Manager",
)
_STOCK_SETTINGS_READ_ROLES = ("Stock Manager",)


def _perm(role, read=1):
    return {"role": role, "read": read, "permlevel": 0}


def _install_frappe_stub():
    """Stand-in for the Frappe calls on this path.

    whitelist / is_whitelisted: frappe/__init__.py whitelist and
    frappe/handler.py is_whitelisted (v12.15.0 lines 496-527 and 66-83;
    v13.0.0 handler.py lines 78-93). A signed-in user who is not Guest may
    call any whitelisted method. Guest may not, unless allow_guest=True.

    call / get_newargs: frappe/__init__.py (v12.15.0 lines 1064-1092;
    v13.0.0 lines 1138-1165). Form keys that are not parameters are dropped,
    so the cashier argument arrives as `user`.

    db.get_all: frappe/database/database.py get_all delegates to
    frappe.get_all (v12.15.0 line 527; v13.0.0 line 532). frappe.get_all sets
    ignore_permissions = True (v12.15.0 lines 1309-1334; v13.0.0 lines
    1384-1409). DatabaseQuery.execute raises PermissionError only when
    ignore_permissions is false (v12.15.0 db_query.py lines 41-43).

    get_doc / load_from_db: frappe/model/document.py (v12.15.0 lines 90-166;
    v13.0.0 lines 138-169). Loading a document reads the row and child tables
    and does not call check_permission. db.get_value has no permission check
    (v12.15.0 database.py get_value, no has_permission in that module).

    has_permission: frappe/__init__.py has_permission delegates to
    frappe/permissions.py (v12.15.0 lines 39-100 and 145-197). Role match is
    permlevel 0. The user argument defaults to the session user. Administrator
    is allowed. Child tables are allowed. These DocTypes do not set if_owner.

    json response: frappe/utils/response.py json_handler turns a Document into
    as_dict, which includes child tables (v12.15.0 base_document.py lines
    272-277; response.py lines 137-139).
    """
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.rows = {
        "POS Opening Shift": [],
        "POS Opening Shift Detail": [],
        "POS Profile": [],
        "Company": [],
    }
    frappe_mod.singles = {"Stock Settings": {"allow_negative_stock": 1}}
    frappe_mod.user_roles = {}
    frappe_mod.read_log = []

    class PermissionError(Exception):
        pass

    class Session(dict):
        def __getattr__(self, key):
            try:
                return self[key]
            except KeyError:
                raise AttributeError(key)

        def __setattr__(self, key, value):
            self[key] = value

    frappe_mod.PermissionError = PermissionError
    frappe_mod.session = Session(user="Guest")
    frappe_mod.DoesNotExistError = type("DoesNotExistError", (Exception,), {})

    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        def inner(fn):
            frappe_mod.whitelisted.append(fn)
            if allow_guest:
                frappe_mod.guest_methods.append(fn)
            return fn

        return inner

    frappe_mod.whitelist = whitelist

    def _(message):
        return message

    def throw(msg, exc=Exception, title=None, is_minimizable=False, wide=False, as_list=False):
        # frappe/__init__.py throw raises exc(msg). Fixes call this to refuse.
        raise exc(msg)

    frappe_mod._ = _
    frappe_mod.throw = throw

    permissions = {
        "POS Opening Shift": _opening_shift_permissions(),
        "POS Profile": [_perm(role) for role in _PROFILE_READ_ROLES],
        "Company": [_perm(role) for role in _COMPANY_READ_ROLES],
        "Stock Settings": [_perm(role) for role in _STOCK_SETTINGS_READ_ROLES],
    }
    child_tables = {"POS Opening Shift Detail"}
    table_fields = {"POS Opening Shift": (("balance_details", "POS Opening Shift Detail"),)}

    def get_roles(user=None):
        user = user or frappe_mod.session.user
        if user == "Guest":
            return ["Guest"]
        if user == "Administrator":
            return ["Administrator", "System Manager", "All", "Guest"]
        # frappe/permissions.py get_roles adds All and Guest for every user.
        return list(frappe_mod.user_roles.get(user, [])) + ["All", "Guest"]

    def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
        if not user:
            user = frappe_mod.session.user
        if user == "Administrator":
            return True
        if doctype in child_tables:
            return True
        roles = get_roles(user)
        for perm in permissions.get(doctype, []):
            if perm.get("role") in roles and int(perm.get("permlevel") or 0) == 0 and int(perm.get(ptype) or 0):
                return True
        return False

    frappe_mod.has_permission = has_permission

    def _match(row, filters):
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

    def get_list(doctype, *args, **kwargs):
        ignore_permissions = kwargs.get("ignore_permissions", False)
        if not ignore_permissions and not has_permission(doctype, "read", user=kwargs.get("user")):
            raise PermissionError(doctype)
        rows = [dict(row) for row in frappe_mod.rows.get(doctype, []) if _match(row, kwargs.get("filters"))]
        order_by = kwargs.get("order_by")
        if order_by:
            parts = order_by.split()
            field = parts[0]
            reverse = len(parts) > 1 and parts[1].lower() == "desc"
            rows.sort(key=lambda row: row.get(field) or "", reverse=reverse)
        fields = kwargs.get("fields")
        if fields and fields != ["*"] and fields != "*":
            rows = [{field: row.get(field) for field in fields} for row in rows]
        frappe_mod.read_log.append(("get_list", doctype, ignore_permissions, kwargs.get("filters")))
        return rows

    def get_all(doctype, *args, **kwargs):
        # frappe.get_all always sets ignore_permissions.
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return get_list(doctype, *args, **kwargs)

    frappe_mod.get_all = get_all
    frappe_mod.get_list = get_list

    class Document(object):
        def __init__(self, data):
            self.doctype = data.get("doctype")
            self.flags = types.SimpleNamespace(ignore_permissions=False)
            for key, value in data.items():
                setattr(self, key, value)

        def as_dict(self, no_nulls=False, no_default_fields=False, convert_dates_to_str=False):
            payload = {"doctype": self.doctype}
            for key, value in self.__dict__.items():
                if key in ("flags",):
                    continue
                if isinstance(value, list):
                    payload[key] = [
                        item.as_dict(no_nulls=no_nulls) if isinstance(item, Document) else item
                        for item in value
                    ]
                else:
                    payload[key] = value
            if no_nulls:
                payload = {key: value for key, value in payload.items() if value is not None}
            return payload

        def get(self, key, default=None):
            return getattr(self, key, default)

        def check_permission(self, permtype="read", permlevel=None):
            if not has_permission(self.doctype, permtype, self):
                raise PermissionError(self.doctype)

    def get_value(doctype, filters=None, fieldname="name", ignore=None, as_dict=False, debug=False, order_by=None, cache=False):
        frappe_mod.read_log.append(("get_value", doctype, filters, fieldname))
        if filters is None or (filters == doctype and doctype != "DocType"):
            single = dict(frappe_mod.singles.get(doctype, {}))
            if fieldname == "*":
                return single
            return single.get(fieldname)
        name = filters if isinstance(filters, str) else filters.get("name")
        row = None
        for candidate in frappe_mod.rows.get(doctype, []):
            if candidate.get("name") == name:
                row = candidate
                break
        if row is None:
            return None
        if fieldname == "*":
            return dict(row)
        if isinstance(fieldname, (list, tuple)):
            if as_dict:
                return {field: row.get(field) for field in fieldname}
            return [row.get(field) for field in fieldname]
        return row.get(fieldname)

    def get_values(doctype, filters=None, fieldname="name", ignore=None, as_dict=False, debug=False, order_by=None, update=None, cache=False):
        matched = [dict(row) for row in frappe_mod.rows.get(doctype, []) if _match(row, filters)]
        if order_by:
            parts = order_by.split()
            field = parts[0]
            reverse = len(parts) > 1 and parts[1].lower() == "desc"
            matched.sort(key=lambda row: row.get(field) or "", reverse=reverse)
        if as_dict or fieldname == "*":
            return matched
        return matched

    def get_doc(*args, **kwargs):
        if args and isinstance(args[0], str) and len(args) > 1:
            doctype = args[0]
            name = args[1]
            row = get_value(doctype, name, "*")
            if not row:
                raise frappe_mod.DoesNotExistError(doctype, name)
            data = dict(row)
            data["doctype"] = doctype
            for fieldname, child_doctype in table_fields.get(doctype, ()):
                children = get_values(
                    child_doctype,
                    {"parent": name, "parenttype": doctype, "parentfield": fieldname},
                    "*",
                    as_dict=True,
                    order_by="idx asc",
                )
                data[fieldname] = [Document(child) for child in children]
            # load_from_db does not check permission.
            return Document(data)
        raise ValueError("get_doc arguments not used by this lookup")

    frappe_mod.get_doc = get_doc
    frappe_mod.get_value = get_value

    database = types.ModuleType("frappe.database")
    database_py = types.ModuleType("frappe.database.database")

    class Database(object):
        @staticmethod
        def get_all(*args, **kwargs):
            return get_all(*args, **kwargs)

        @staticmethod
        def get_list(*args, **kwargs):
            return get_list(*args, **kwargs)

        def get_value(self, *args, **kwargs):
            return get_value(*args, **kwargs)

        def get_values(self, *args, **kwargs):
            return get_values(*args, **kwargs)

    frappe_mod.db = Database()
    database_py.Database = Database

    model = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = Document
    document_mod.get_doc = get_doc

    utils_mod = types.ModuleType("frappe.utils")
    utils_mod.getdate = lambda *a, **k: None
    utils_mod.now_datetime = lambda *a, **k: None
    utils_mod.nowdate = lambda *a, **k: None
    utils_mod.flt = lambda value, *a, **k: value
    utils_mod.cint = lambda value, *a, **k: int(value or 0)
    utils_mod.get_datetime_str = lambda value, *a, **k: value
    utils_mod.sanitize_html = lambda value: value

    jobs_mod = types.ModuleType("frappe.utils.background_jobs")
    jobs_mod.enqueue = lambda *a, **k: None

    def call(fn, *args, **kwargs):
        if isinstance(fn, str):
            fn = get_attr(fn)
        newargs = get_newargs(fn, kwargs)
        return fn(*args, **newargs)

    def get_newargs(fn, kwargs):
        spec = inspect.getfullargspec(fn)
        newargs = {}
        for key in kwargs:
            if key in spec.args or spec.varkw:
                newargs[key] = kwargs.get(key)
        newargs.pop("ignore_permissions", None)
        newargs.pop("flags", None)
        return newargs

    def get_attr(method_path):
        module_name, func_name = method_path.rsplit(".", 1)
        module = __import__(module_name, fromlist=[func_name])
        return getattr(module, func_name)

    def is_whitelisted(method):
        if frappe_mod.session.user == "Guest":
            if method not in frappe_mod.guest_methods:
                raise PermissionError("Not Allowed, {0}".format(method))
        else:
            if method not in frappe_mod.whitelisted:
                raise PermissionError("Not Allowed, {0}".format(method))

    def execute_cmd(method, form_dict):
        """handler.execute_cmd: whitelist gate, then call with form_dict."""
        is_whitelisted(method)
        return call(method, **form_dict)

    def json_ready(obj):
        if isinstance(obj, Document):
            return obj.as_dict(no_nulls=True)
        if isinstance(obj, dict):
            return {key: json_ready(value) for key, value in obj.items()}
        if isinstance(obj, list):
            return [json_ready(value) for value in obj]
        return obj

    frappe_mod.call = call
    frappe_mod.get_newargs = get_newargs
    frappe_mod.get_attr = get_attr
    frappe_mod.is_whitelisted = is_whitelisted
    frappe_mod.execute_cmd = execute_cmd
    frappe_mod.json_ready = json_ready

    erpnext = types.ModuleType("erpnext")
    accounts = types.ModuleType("erpnext.accounts")
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *a, **k: None
    stock = types.ModuleType("erpnext.stock")
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *a, **k: None

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.database"] = database
    sys.modules["frappe.database.database"] = database_py
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document_mod
    sys.modules["frappe.utils"] = utils_mod
    sys.modules["frappe.utils.background_jobs"] = jobs_mod
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.accounts"] = accounts
    sys.modules["erpnext.accounts.party"] = party
    sys.modules["erpnext.stock"] = stock
    sys.modules["erpnext.stock.get_item_details"] = item_details
    return frappe_mod


frappe = _install_frappe_stub()

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from posawesome.posawesome.api.posapp import check_opening_shift  # noqa: E402


METHOD = "posawesome.posawesome.api.posapp.check_opening_shift"


def _shift(name, user, profile, company, amount, mode, when):
    return {
        "name": name,
        "user": user,
        "pos_profile": profile,
        "company": company,
        "pos_closing_shift": "",
        "docstatus": 1,
        "status": "Open",
        "period_start_date": when,
    }


def _detail(parent, mode, amount, idx=1):
    return {
        "name": parent + "-DET",
        "parent": parent,
        "parenttype": "POS Opening Shift",
        "parentfield": "balance_details",
        "idx": idx,
        "mode_of_payment": mode,
        "amount": amount,
    }


def _profile(name, company, warehouse, price_list):
    return {
        "name": name,
        "company": company,
        "warehouse": warehouse,
        "selling_price_list": price_list,
    }


def _company(name, tax_id):
    return {"name": name, "company_name": name, "tax_id": tax_id, "abbr": name[:4]}


class TestOpeningShiftAuthorization(unittest.TestCase):
    def setUp(self):
        frappe.session.user = "Guest"
        frappe.read_log = []
        frappe.user_roles = {
            ATTACKER_USER: [],
            SALES_USER: ["Sales User"],
            SALES_MANAGER: ["Sales Manager"],
            PRIVILEGED_USER: ["System Manager", "Accounts User", "Stock Manager"],
            VICTIM_USER: ["Sales Manager"],
        }
        frappe.rows["POS Opening Shift"] = [
            _shift(
                "POSA-OS-VICTIM-0001",
                VICTIM_USER,
                "Victim Counter",
                "Victim Co",
                4825.55,
                "VICTIM-CASH-DRAWER",
                "2021-03-07 10:00:00",
            ),
            _shift(
                "POSA-OS-ATTACKER-0001",
                ATTACKER_USER,
                "Attacker Counter",
                "Attacker Co",
                3.25,
                "ATTACKER-CASH-DRAWER",
                "2021-03-07 09:00:00",
            ),
            _shift(
                "POSA-OS-SALESUSER-0001",
                SALES_USER,
                "Sales User Counter",
                "Sales User Co",
                8.5,
                "SALESUSER-CASH-DRAWER",
                "2021-03-07 08:00:00",
            ),
            _shift(
                "POSA-OS-MANAGER-0001",
                SALES_MANAGER,
                "Manager Counter",
                "Manager Co",
                11.5,
                "MANAGER-CASH-DRAWER",
                "2021-03-07 11:00:00",
            ),
            _shift(
                "POSA-OS-PRIV-0001",
                PRIVILEGED_USER,
                "Privileged Counter",
                "Privileged Co",
                77.25,
                "PRIV-CASH-DRAWER",
                "2021-03-07 12:00:00",
            ),
        ]
        frappe.rows["POS Opening Shift Detail"] = [
            _detail("POSA-OS-VICTIM-0001", "VICTIM-CASH-DRAWER", 4825.55),
            _detail("POSA-OS-ATTACKER-0001", "ATTACKER-CASH-DRAWER", 3.25),
            _detail("POSA-OS-SALESUSER-0001", "SALESUSER-CASH-DRAWER", 8.5),
            _detail("POSA-OS-MANAGER-0001", "MANAGER-CASH-DRAWER", 11.5),
            _detail("POSA-OS-PRIV-0001", "PRIV-CASH-DRAWER", 77.25),
        ]
        frappe.rows["POS Profile"] = [
            _profile("Victim Counter", "Victim Co", "VICTIM-WAREHOUSE", "VICTIM-PRICE-LIST"),
            _profile("Attacker Counter", "Attacker Co", "ATTACKER-WAREHOUSE", "ATTACKER-PRICE-LIST"),
            _profile("Sales User Counter", "Sales User Co", "SALESUSER-WAREHOUSE", "SALESUSER-PRICE-LIST"),
            _profile("Manager Counter", "Manager Co", "MANAGER-WAREHOUSE", "MANAGER-PRICE-LIST"),
            _profile("Privileged Counter", "Privileged Co", "PRIV-WAREHOUSE", "PRIV-PRICE-LIST"),
        ]
        frappe.rows["Company"] = [
            _company("Victim Co", "VICTIM-CO-TAX"),
            _company("Attacker Co", "ATTACKER-CO-TAX"),
            _company("Sales User Co", "SALESUSER-CO-TAX"),
            _company("Manager Co", "MANAGER-CO-TAX"),
            _company("Privileged Co", "PRIV-CO-TAX"),
        ]
        frappe.singles["Stock Settings"] = {"allow_negative_stock": 1}

    def _invoke(self, session_user, cashier):
        frappe.session.user = session_user
        frappe.read_log = []
        form = {"cmd": METHOD, "user": cashier}
        try:
            result = frappe.execute_cmd(check_opening_shift, form)
        except frappe.PermissionError:
            return {"permission_error": True, "message": None, "reads": list(frappe.read_log)}
        return {
            "permission_error": False,
            "message": frappe.json_ready(result),
            "reads": list(frappe.read_log),
        }

    def _text(self, response):
        if response["permission_error"] or response["message"] in ("", None):
            return ""
        return json.dumps(response["message"], sort_keys=True)

    def assert_markers_absent(self, response, markers):
        text = self._text(response)
        found = [marker for marker in markers if marker in text]
        self.assertFalse(
            found,
            "opening-shift response leaked {0} in {1}".format(found, text),
        )

    def test_guest_cannot_call_check_opening_shift(self):
        response = self._invoke("Guest", VICTIM_USER)
        self.assertTrue(response["permission_error"])
        self.assertEqual(response["reads"], [])
        self.assert_markers_absent(response, VICTIM_MARKERS)

    def test_unprivileged_user_cannot_read_another_cashiers_opening_shift(self):
        # The attacker has an open shift of their own, so a check that only
        # proves "this session has some open shift" still has to use that
        # shift and not the cashier argument.
        response = self._invoke(ATTACKER_USER, VICTIM_USER)
        self.assert_markers_absent(response, VICTIM_MARKERS)
        self.assertNotIn(VICTIM_USER, self._text(response))

    def test_sales_user_without_read_permission_does_not_receive_own_shift_profile_or_stock_setting(self):
        # Sales User can open the POS page but has no read permission on
        # POS Opening Shift, POS Profile, or Stock Settings. Calling the
        # method with their own id must still withhold those documents.
        response = self._invoke(SALES_USER, SALES_USER)
        self.assert_markers_absent(response, SALES_USER_SECRET_MARKERS)
        self.assert_markers_absent(response, VICTIM_MARKERS)

    def test_sales_manager_cashier_argument_does_not_select_another_shift(self):
        # Sales Manager may read POS Opening Shift. The cashier argument must
        # not choose a different cashier's shift from the one the session
        # identifies. The manager also has their own open shift, so looking
        # the session shift up and then loading the argument is still a leak.
        response = self._invoke(SALES_MANAGER, VICTIM_USER)
        self.assert_markers_absent(response, VICTIM_MARKERS)
        self.assertNotIn(VICTIM_USER, self._text(response))

    def test_sales_manager_does_not_receive_profile_company_or_stock_setting_without_read(self):
        # Sales Manager can read the opening shift and cannot read POS Profile,
        # Company, or Stock Settings. Those documents stay out of the response
        # even when the shift itself is the session user's.
        response = self._invoke(SALES_MANAGER, SALES_MANAGER)
        text = self._text(response)
        if response["permission_error"] or text == "":
            return
        self.assertIn("POSA-OS-MANAGER-0001", text)
        for marker in ("MANAGER-WAREHOUSE", "MANAGER-PRICE-LIST", "MANAGER-CO-TAX", "allow_negative_stock"):
            self.assertNotIn(marker, text, "response leaked {0} in {1}".format(marker, text))
        self.assert_markers_absent(response, VICTIM_MARKERS)

    def test_privileged_user_receives_own_opening_shift_profile_company_and_stock_setting(self):
        response = self._invoke(PRIVILEGED_USER, PRIVILEGED_USER)
        self.assertFalse(response["permission_error"])
        text = self._text(response)
        missing = [marker for marker in PRIVILEGED_MARKERS if marker not in text]
        self.assertFalse(missing, "expected own shift data, missing {0} in {1}".format(missing, text))

    def test_privileged_user_cashier_argument_does_not_select_another_shift(self):
        response = self._invoke(PRIVILEGED_USER, VICTIM_USER)
        self.assert_markers_absent(response, VICTIM_MARKERS)
        self.assertNotIn(VICTIM_USER, self._text(response))
        text = self._text(response)
        if response["permission_error"] or text == "":
            return
        self.assertIn("POSA-OS-PRIV-0001", text)
        self.assertNotIn("POSA-OS-VICTIM-0001", text)


if __name__ == "__main__":
    unittest.main()
