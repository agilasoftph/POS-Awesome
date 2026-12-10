# -*- coding: utf-8 -*-
# Copyright (c) 2020, Youssef Restom and Contributors
# See license.txt
"""Authorization tests for the customer directory method.

These tests fail while get_customer_names returns customer name, mobile number,
email, and tax id to a signed-in user who was not granted Customer read, or
returns customers outside that user's user-permission boundary.

Run from the repository root:

    python3 posawesome/posawesome/api/test_get_customer_names_authorization.py

The Frappe and ERPNext permission steps below are a stand-in of the versions
this app declares (Frappe/ERPNext 12 and 13). The customer directory function
itself is the real posawesome.posawesome.api.posapp.get_customer_names.
"""

from __future__ import unicode_literals

import importlib
import inspect
import json
import os
import sqlite3
import sys
import types
import unittest

# Importing the posawesome package loads frappe. Install nothing yet, but make
# the repository root importable when this file is executed directly. Do not
# load it through `python -m unittest posawesome....`: that imports the package
# before this module and fails without a Frappe site. Use the command in the
# module docstring.
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


METHOD = "posawesome.posawesome.api.posapp.get_customer_names"

# DocPerm rows with read=1 at permlevel 0 on Customer.
# ERPNext v12.14.0 and v13.0.0 erpnext/selling/doctype/customer/customer.json
CUSTOMER_READ_ROLES = {
    "Sales User",
    "Sales Manager",
    "Sales Master Manager",
    "Stock User",
    "Stock Manager",
    "Accounts User",
    "Accounts Manager",
}

HIDDEN_TAX_ID = "TAX-HIDDEN"
ALLOWED_TAX_ID = "TAX-ALLOWED"
HIDDEN_EMAIL = "hidden@example.com"
HIDDEN_MOBILE = "555-0199"


def _module(name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class _dict(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


class PermissionError(Exception):
    http_status_code = 403


class ValidationError(Exception):
    http_status_code = 417


class AppNotInstalledError(Exception):
    pass


class CSRFTokenError(Exception):
    http_status_code = 400


class Session(_dict):
    """Matches frappe.sessions.Session.data: user on the outer dict, csrf on .data."""

    def __init__(self, user):
        super(Session, self).__init__()
        self.user = user
        self.data = _dict()
        self.sid = "session-for-" + user


def install_framework_standin():
    """Install the request and permission steps the directory call actually crosses.

    Built from:
    - frappe v12.14.0 frappe/__init__.py whitelist (495-526), call/get_newargs
      (1057-1086), get_attr (1047-1055), get_installed_apps (898-916), init flags
      (125-138), throw (372-377)
    - frappe v12.14.0 frappe/handler.py execute_cmd (37-64), is_whitelisted (66-83),
      is_valid_http_method (85-90). v13.0.0 frappe/handler.py is the same gate.
    - frappe v12.14.0 frappe/api.py handle method branch (57-59)
    - frappe v12.14.0 frappe/app.py application routing (64-67) and make_form_dict (163-180)
    - frappe v12.14.0 frappe/auth.py HTTPRequest.validate_csrf_token (66-82)
    - frappe v12.14.0 frappe/database/database.py sql (89-212) and fetch_as_dict (263-278):
      the query runs with no permission predicate
    - frappe v12.14.0 frappe/__init__.py get_list (1278-1300) and get_all (1302-1327)
    - frappe v12.14.0 frappe/model/db_query.py DatabaseQuery.execute (41-43) and
      build_conditions (330-340) / add_user_permissions (595-653)
    - frappe v12.14.0 frappe/permissions.py has_permission (38-100) and
      get_role_permissions (145-199)
    - frappe v12.14.0 frappe/public/js/frappe/request.js frappe.call POST + CSRF (80-88, 199-209)
    """
    if getattr(install_framework_standin, "done", False):
        return sys.modules["frappe"]

    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE `tabCustomer` (
            name TEXT,
            mobile_no TEXT,
            email_id TEXT,
            tax_id TEXT,
            customer_name TEXT
        )
        """
    )
    connection.executemany(
        "INSERT INTO `tabCustomer` (name, mobile_no, email_id, tax_id, customer_name) VALUES (?, ?, ?, ?, ?)",
        [
            ("CUST-ALLOWED", "555-0101", "allowed@example.com", ALLOWED_TAX_ID, "Allowed Customer"),
            ("CUST-HIDDEN", HIDDEN_MOBILE, HIDDEN_EMAIL, HIDDEN_TAX_ID, "Hidden Customer"),
        ],
    )
    connection.commit()

    executed = []
    defaults = {
        ("__global", "installed_apps"): json.dumps(["frappe", "erpnext", "posawesome"])
    }
    # Has Role rows. get_roles appends All and Guest for every non-Guest user
    # (frappe v12.14.0 frappe/permissions.py get_roles 341-361).
    role_rows = {
        "portal.user@example.com": ["Customer"],
        "employee.user@example.com": ["Employee"],
        "sales.user@example.com": ["Sales User"],
        "restricted.sales@example.com": ["Sales User"],
    }
    # User Permission rows for restricted.sales@example.com, applicable_for empty,
    # which add_user_permissions treats as applying to Customer.name.
    user_permission_rows = {
        "restricted.sales@example.com": [
            {"allow": "Customer", "doc": "CUST-ALLOWED", "applicable_for": None}
        ]
    }

    frappe = _module("frappe")
    frappe.whitelisted = []
    frappe.guest_methods = []
    frappe.xss_safe_methods = []
    frappe.allowed_http_methods_for_whitelisted_func = {}
    frappe._dict = _dict
    frappe.PermissionError = PermissionError
    frappe.ValidationError = ValidationError
    frappe.AppNotInstalledError = AppNotInstalledError
    frappe.CSRFTokenError = CSRFTokenError
    frappe.local = types.SimpleNamespace()
    frappe.local.flags = _dict({
        "in_install_db": False,
        "in_install": False,
        "in_test": True,
    })
    frappe.local.form_dict = _dict()
    frappe.local.session = Session("Guest")
    frappe.local.request = None
    frappe.local.conf = _dict()
    frappe.flags = frappe.local.flags
    frappe.session = frappe.local.session
    frappe.form_dict = frappe.local.form_dict
    frappe._ = lambda message: message
    frappe.executed_sql = executed
    frappe._defaults = defaults
    frappe._role_rows = role_rows
    frappe._user_permission_rows = user_permission_rows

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

    def raise_exception(msg, exc=ValidationError, title=None, is_minimizable=None):
        raise exc(msg)

    def get_roles(username=None):
        user = username or frappe.session.user
        if user == "Guest":
            return ["Guest"]
        if user == "Administrator":
            return ["Administrator", "All", "Guest"] + sorted(CUSTOMER_READ_ROLES)
        return list(frappe._role_rows.get(user, [])) + ["All", "Guest"]

    def get_role_permissions(doctype, user=None):
        user = user or frappe.session.user
        if user == "Administrator":
            return _dict({"read": 1})
        roles = set(get_roles(user))
        if doctype == "Customer" and roles.intersection(CUSTOMER_READ_ROLES):
            return _dict({"read": 1, "if_owner": {}})
        return _dict({"read": 0, "if_owner": {}})

    def _user_permission_docs(user, doctype):
        docs = []
        for permission in frappe._user_permission_rows.get(user, []):
            if permission.get("allow") != doctype:
                continue
            applicable_for = permission.get("applicable_for")
            if not applicable_for or applicable_for == doctype:
                docs.append(permission.get("doc"))
        return docs

    def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
        user = user or frappe.session.user
        if user == "Administrator":
            allowed = True
        else:
            allowed = bool(get_role_permissions(doctype, user=user).get(ptype))
            if allowed and doc is not None and doctype == "Customer" and ptype == "read":
                docname = doc.get("name") if hasattr(doc, "get") else doc
                limited = _user_permission_docs(user, "Customer")
                if limited and docname not in limited:
                    allowed = False
        if throw and not allowed:
            raise_exception("No permission for {0}".format(doctype), PermissionError)
        return allowed

    def get_hooks(hook=None, default="_keep"):
        import posawesome.hooks as hooks_module
        if hook is None:
            return {}
        if hasattr(hooks_module, hook):
            value = getattr(hooks_module, hook)
            return value
        if default == "_keep":
            return {}
        return default

    def get_installed_apps():
        if getattr(frappe.flags, "in_install_db", True):
            return []
        raw = frappe.db.get_global("installed_apps") or "[]"
        return json.loads(raw)

    def get_module(module_name):
        return importlib.import_module(module_name)

    def get_attr(method_string):
        app_name = method_string.split(".")[0]
        if not frappe.local.flags.in_install and app_name not in get_installed_apps():
            raise_exception("App {0} is not installed".format(app_name), AppNotInstalledError)
        module_name = ".".join(method_string.split(".")[:-1])
        method_name = method_string.split(".")[-1]
        return getattr(get_module(module_name), method_name)

    def get_newargs(fn, kwargs):
        try:
            fnargs, varargs, varkw, defaults_ = inspect.getargspec(fn)
        except (AttributeError, ValueError):
            spec = inspect.getfullargspec(fn)
            fnargs = spec.args
            varkw = spec.varkw
        newargs = {}
        for key in kwargs:
            if key in fnargs or varkw:
                newargs[key] = kwargs.get(key)
        newargs.pop("ignore_permissions", None)
        newargs.pop("flags", None)
        return newargs

    def call(fn, *args, **kwargs):
        if isinstance(fn, str):
            fn = get_attr(fn)
        return fn(*args, **get_newargs(fn, kwargs))

    def get_request_header(key, default=None):
        headers = {}
        request = frappe.local.request
        if request is not None:
            headers = getattr(request, "headers", {}) or {}
        for header_name, value in headers.items():
            if header_name.lower() == key.lower():
                return value
        return default

    class Database(object):
        def get_global(self, key, user="__global"):
            return frappe._defaults.get((user, key))

        def sql(self, query, values=(), as_dict=0, as_list=0, formatted=0,
                debug=0, ignore_ddl=0, as_utf8=0, auto_commit=0, update=None, explain=False):
            # No DocPerm, user-permission, or role check. The statement is executed as given.
            executed.append(query)
            cursor = connection.execute(query, values or ())
            if cursor.description is None:
                return ()
            if as_dict:
                keys = [column[0] for column in cursor.description]
                return [_dict(zip(keys, row)) for row in cursor.fetchall()]
            return cursor.fetchall()

        def get_list(self, *args, **kwargs):
            return get_list(*args, **kwargs)

        def get_all(self, *args, **kwargs):
            return get_all(*args, **kwargs)

    def get_list(doctype, *args, **kwargs):
        ignore_permissions = kwargs.get("ignore_permissions", False)
        user = kwargs.get("user") or frappe.session.user
        if not ignore_permissions and not has_permission(doctype, "read", user=user):
            frappe.flags.error_message = "Insufficient Permission for {0}".format(doctype)
            raise PermissionError(doctype)

        fields = kwargs.get("fields") or ["name"]
        if fields == "*":
            field_sql = "*"
        else:
            field_sql = ", ".join("`{0}`".format(field) for field in fields)
        query = "select {0} from `tab{1}`".format(field_sql, doctype)
        values = []
        if not ignore_permissions:
            limited = _user_permission_docs(user, doctype)
            if limited:
                placeholders = ", ".join(["?"] * len(limited))
                query += " where `name` in ({0})".format(placeholders)
                values.extend(limited)
        order_by = kwargs.get("order_by")
        if order_by:
            query += " order by {0}".format(order_by)
        limit = kwargs.get("limit_page_length")
        if limit:
            query += " limit {0}".format(int(limit))
        return frappe.db.sql(query, tuple(values), as_dict=1)

    def get_all(doctype, *args, **kwargs):
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return get_list(doctype, *args, **kwargs)

    def is_whitelisted(method):
        if frappe.session["user"] == "Guest":
            if method not in frappe.guest_methods:
                raise PermissionError("Not Allowed, {0}".format(method))
        else:
            if method not in frappe.whitelisted:
                raise PermissionError("Not Allowed, {0}".format(method))

    def is_valid_http_method(method):
        http_method = frappe.local.request.method
        if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
            raise PermissionError("Not Allowed, {0}".format(method))

    def validate_csrf_token():
        request = frappe.local.request
        if request is None or request.method not in ("POST", "PUT", "DELETE"):
            return
        if not frappe.local.session:
            return
        if (not frappe.local.session.data.csrf_token
                or frappe.local.session.data.get("device") == "mobile"
                or frappe.local.conf.get("ignore_csrf", None)):
            return
        csrf_token = get_request_header("X-Frappe-CSRF-Token")
        if not csrf_token and "csrf_token" in frappe.local.form_dict:
            csrf_token = frappe.local.form_dict.csrf_token
            del frappe.local.form_dict["csrf_token"]
        if frappe.local.session.data.csrf_token != csrf_token:
            raise CSRFTokenError("Invalid Request")

    def execute_cmd(cmd):
        for hook in get_hooks("override_whitelisted_methods", {}).get(cmd, []):
            cmd = hook
            break
        # No Server Script is shipped for this method, so run_server_script_api
        # would return without replacing the call (server_script_utils.py 21-26).
        method = get_attr(cmd)
        is_whitelisted(method)
        is_valid_http_method(method)
        return call(method, **frappe.form_dict)

    def dispatch_api_method(user, http_method, csrf_token=None):
        """POST/GET /api/method/<method> with an empty argument list."""
        frappe.executed_sql[:] = []
        session = Session(user)
        if user != "Guest":
            session.data.csrf_token = "caller-csrf-token"
            session.data.device = "desktop"
        frappe.local.session = session
        frappe.session = session
        headers = {}
        if csrf_token:
            headers["X-Frappe-CSRF-Token"] = csrf_token
        frappe.local.request = types.SimpleNamespace(method=http_method, headers=headers, path="/api/method/" + METHOD)
        # api.handle copies the method path into form_dict.cmd. An empty argument
        # list leaves no other keys (app.py make_form_dict, api.py 57-59).
        frappe.local.form_dict = _dict({"cmd": METHOD})
        frappe.form_dict = frappe.local.form_dict
        validate_csrf_token()
        data = execute_cmd(frappe.local.form_dict.cmd)
        return data

    frappe.whitelist = whitelist
    frappe.throw = raise_exception
    frappe.get_roles = get_roles
    frappe.has_permission = has_permission
    frappe.get_hooks = get_hooks
    frappe.get_installed_apps = get_installed_apps
    frappe.get_attr = get_attr
    frappe.get_module = get_module
    frappe.call = call
    frappe.get_request_header = get_request_header
    frappe.get_list = get_list
    frappe.get_all = get_all
    frappe.db = Database()
    frappe.publish_realtime = lambda *args, **kwargs: None
    frappe.dispatch_api_method = dispatch_api_method

    utils = _module("frappe.utils", getdate=lambda *a, **k: None, now_datetime=lambda *a, **k: None,
                    nowdate=lambda *a, **k: None, flt=lambda value=0, *a, **k: value,
                    cint=lambda value=0, *a, **k: int(value or 0),
                    get_datetime_str=lambda *a, **k: "")
    _module("frappe.utils.background_jobs", enqueue=lambda *a, **k: None)
    _module("frappe.model")
    _module("frappe.model.document", Document=object)
    _module("erpnext")
    _module("erpnext.accounts")
    _module("erpnext.accounts.party", get_party_account=lambda *a, **k: None)
    _module("erpnext.stock")
    _module("erpnext.stock.get_item_details", get_item_details=lambda *a, **k: None)
    utils.background_jobs = sys.modules["frappe.utils.background_jobs"]

    install_framework_standin.done = True
    return frappe


install_framework_standin()
import frappe  # noqa: E402
import posawesome.posawesome.api.posapp as posapp  # noqa: E402


def _sensitive_values(rows):
    found = set()
    for row in rows or []:
        for key in ("name", "customer_name", "mobile_no", "email_id", "tax_id"):
            value = row.get(key) if hasattr(row, "get") else None
            if value:
                found.add(value)
    return found


class TestCustomerDirectoryAuthorization(unittest.TestCase):
    def assert_directory_hides(self, user, http_method, csrf_token=None, forbidden=None):
        forbidden = set(forbidden or [HIDDEN_TAX_ID, HIDDEN_EMAIL, HIDDEN_MOBILE, "CUST-HIDDEN", "Hidden Customer"])
        try:
            rows = frappe.dispatch_api_method(user, http_method, csrf_token=csrf_token)
        except frappe.PermissionError as exc:
            self.assertTrue(forbidden.isdisjoint(set([str(exc)])))
            return
        leaked = _sensitive_values(rows).intersection(forbidden)
        self.assertFalse(
            leaked,
            "directory returned customer data the caller is not allowed to read: {0}".format(sorted(leaked)),
        )

    def test_guest_is_rejected_before_the_customer_query(self):
        with self.assertRaises(frappe.PermissionError):
            frappe.dispatch_api_method("Guest", "GET")
        self.assertEqual(frappe.executed_sql, [])

    def test_website_user_get_with_empty_args_does_not_receive_customer_directory(self):
        # Website / portal account. Customer role is not in Customer DocPerm.
        # GET needs no CSRF token (auth.py validate_csrf_token only checks POST/PUT/DELETE).
        self.assert_directory_hides("portal.user@example.com", "GET")

    def test_employee_post_with_empty_args_does_not_receive_customer_directory(self):
        # Desk employee outside the POS page roles and outside Customer read roles.
        # frappe.call posts the method with that user's CSRF token and no arguments.
        self.assert_directory_hides(
            "employee.user@example.com",
            "POST",
            csrf_token="caller-csrf-token",
        )

    def test_sales_user_limited_by_user_permission_does_not_receive_other_customers(self):
        # Role read is granted, but User Permission authorizes only CUST-ALLOWED.
        # A doctype-level check followed by the unfiltered query must still fail.
        try:
            rows = frappe.dispatch_api_method(
                "restricted.sales@example.com",
                "POST",
                csrf_token="caller-csrf-token",
            )
        except frappe.PermissionError:
            return
        names = [row.get("name") for row in rows]
        self.assertIn("CUST-ALLOWED", names)
        self.assertNotIn("CUST-HIDDEN", names)
        self.assertNotIn(HIDDEN_TAX_ID, [row.get("tax_id") for row in rows])

    def test_sales_user_with_customer_read_still_receives_the_directory(self):
        rows = frappe.dispatch_api_method(
            "sales.user@example.com",
            "POST",
            csrf_token="caller-csrf-token",
        )
        tax_ids = [row.get("tax_id") for row in rows]
        self.assertIn(ALLOWED_TAX_ID, tax_ids)
        self.assertIn(HIDDEN_TAX_ID, tax_ids)

    def test_whitelisted_method_is_the_real_directory_function(self):
        self.assertIn(posapp.get_customer_names, frappe.whitelisted)
        self.assertNotIn(posapp.get_customer_names, frappe.guest_methods)


if __name__ == "__main__":
    unittest.main()
