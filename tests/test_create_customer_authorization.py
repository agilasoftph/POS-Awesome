# -*- coding: utf-8 -*-
# Authorization tests for posawesome.posawesome.api.posapp.create_customer.
#
# These tests fail while create_customer inserts a Customer with
# ignore_permissions=True. They pass once a caller who lacks Customer
# create permission cannot write a Customer, and a caller who has it
# inserts only the same document the create check allowed.
#
# Run:
#   python3 -m pytest tests/test_create_customer_authorization.py -q
#
# The Frappe and ERPNext objects below follow the versions this app targets
# (Frappe ae360132bced0827fdde13db1a7af37cda9ba177 and ERPNext
# 48b0f0da96d7ed70bbbd03299fa768c9b483ff0f, version-13 on 2021-03-07).
# They are not a substitute for an unrelated code path: create_customer
# itself is the application function under test.

from __future__ import unicode_literals

import inspect
import sys
import types

import pytest


CUSTOMER_PERMISSIONS = (
    # erpnext/selling/doctype/customer/customer.json permissions
    {"role": "Sales User", "create": 1, "read": 1, "write": 1, "email": 1, "print": 1, "report": 1, "share": 1},
    {"role": "Sales User", "permlevel": 1, "read": 1},
    {"role": "Sales Manager", "read": 1, "email": 1, "print": 1, "report": 1},
    {"role": "Sales Master Manager", "create": 1, "delete": 1, "read": 1, "write": 1, "email": 1, "print": 1, "report": 1, "export": 1, "import": 1, "share": 1, "set_user_permissions": 1},
    {"role": "Sales Master Manager", "permlevel": 1, "read": 1, "write": 1},
    {"role": "Stock User", "read": 1, "email": 1, "print": 1, "report": 1},
    {"role": "Stock Manager", "read": 1, "email": 1, "print": 1, "report": 1},
    {"role": "Accounts User", "read": 1, "email": 1, "print": 1, "report": 1},
    {"role": "Accounts Manager", "read": 1, "email": 1, "print": 1, "report": 1},
)

CONTACT_PERMISSIONS = (
    # frappe/contacts/doctype/contact/contact.json permissions
    {"role": "System Manager", "create": 1, "read": 1, "write": 1, "delete": 1},
    {"role": "Sales Master Manager", "create": 1, "read": 1, "write": 1, "delete": 1},
    {"role": "Purchase Master Manager", "create": 1, "read": 1, "write": 1, "delete": 1},
    {"role": "Sales Manager", "create": 1, "read": 1, "write": 1},
    {"role": "Purchase Manager", "create": 1, "read": 1, "write": 1},
    {"role": "Maintenance Manager", "create": 1, "read": 1, "write": 1},
    {"role": "Accounts Manager", "create": 1, "read": 1, "write": 1},
    {"role": "Sales User", "create": 1, "read": 1, "write": 1},
    {"role": "Purchase User", "create": 1, "read": 1, "write": 1},
    {"role": "Maintenance User", "create": 1, "read": 1, "write": 1},
    {"role": "Accounts User", "create": 1, "read": 1, "write": 1},
    {"role": "All", "permlevel": 1, "read": 1},
)

RIGHTS = ("select", "read", "write", "create", "delete", "submit", "cancel", "amend",
          "print", "email", "report", "import", "export", "set_user_permissions", "share")

# Selling Settings after ERPNext setup. install_fixtures.set_more_defaults saves
# Selling Settings, whose validate() calls frappe.db.set_default for these keys.
SITE_DEFAULTS = {
    "customer_group": "All Customer Groups",
    "territory": "All Territories",
    "cust_master_name": "Customer Name",
}

CALLER_FIELDS = ("customer_name", "tax_id", "mobile_no", "email_id")


class PermissionError(Exception):
    pass


class MandatoryError(Exception):
    pass


class LinkValidationError(Exception):
    pass


class NameError_(Exception):
    pass


class Flags(object):
    def __init__(self):
        self.ignore_permissions = False
        self.ignore_mandatory = False
        self.ignore_links = False
        self.in_insert = False
        self.currently_saving = []


class Database(object):
    def __init__(self):
        self.committed = []
        self.pending = []
        self.attempted = []

    def begin(self):
        self.pending = []
        self.attempted = []

    def commit(self):
        self.committed.extend(self.pending)
        self.pending = []

    def rollback(self):
        self.pending = []

    def visible(self):
        return list(self.committed) + list(self.pending)

    def exists(self, doctype, name_or_filters=None):
        rows = [row for row in self.visible() if row.get("doctype") == doctype]
        if name_or_filters is None:
            return bool(rows)
        if isinstance(name_or_filters, dict):
            for row in rows:
                if all(row.get(key) == value for key, value in name_or_filters.items()):
                    return row.get("name") or True
            return None
        for row in rows:
            if row.get("name") == name_or_filters:
                return row.get("name")
        return None

    def insert_row(self, row):
        stored = dict(row)
        self.attempted.append(stored)
        self.pending.append(stored)
        return stored

    def set_value(self, doctype, name, field, value):
        for bucket in (self.pending, self.committed):
            for row in bucket:
                if row.get("doctype") == doctype and row.get("name") == name:
                    if isinstance(field, dict):
                        row.update(field)
                    else:
                        row[field] = value
                    self.attempted.append(dict(row))
                    return

    def customers(self):
        return [row for row in self.committed if row.get("doctype") == "Customer"]

    def attempted_customers(self):
        return [row for row in self.attempted if row.get("doctype") == "Customer"]


class Field(object):
    def __init__(self, **kwargs):
        self.fieldname = kwargs["fieldname"]
        self.fieldtype = kwargs.get("fieldtype")
        self.label = kwargs.get("label") or self.fieldname
        self.options = kwargs.get("options")
        self.reqd = kwargs.get("reqd") or 0
        self.default = kwargs.get("default")
        self.permlevel = kwargs.get("permlevel") or 0

    def get(self, key, default=None):
        return getattr(self, key, default)


class Meta(object):
    def __init__(self, name, fields, permissions):
        self.name = name
        self.fields = [Field(**field) for field in fields]
        self.permissions = [dict(row) for row in permissions]
        self.istable = 0
        self.is_submittable = 0

    def get_table_fields(self):
        return [field for field in self.fields if field.fieldtype in ("Table", "Table MultiSelect")]

    def get_link_fields(self):
        return [field for field in self.fields if field.fieldtype == "Link"]

    def get(self, key, filters=None):
        if key != "fields":
            return []
        rows = list(self.fields)
        if not filters:
            return rows
        selected = []
        for field in rows:
            matched = True
            for fname, cond in filters.items():
                op, expected = cond
                actual = getattr(field, fname, None)
                if op == "=" and actual != expected:
                    matched = False
            if matched:
                selected.append(field)
        return selected


CUSTOMER_FIELDS = (
    {"fieldname": "customer_name", "fieldtype": "Data", "reqd": 1, "label": "Full Name"},
    {"fieldname": "customer_type", "fieldtype": "Select", "reqd": 1, "default": "Company", "label": "Type"},
    {"fieldname": "customer_group", "fieldtype": "Link", "reqd": 1, "options": "Customer Group", "label": "Customer Group"},
    {"fieldname": "territory", "fieldtype": "Link", "reqd": 1, "options": "Territory", "label": "Territory"},
    {"fieldname": "tax_id", "fieldtype": "Data", "label": "Tax ID"},
    {"fieldname": "mobile_no", "fieldtype": "Data", "label": "Mobile No"},
    {"fieldname": "email_id", "fieldtype": "Data", "label": "Email Id"},
    {"fieldname": "lead_name", "fieldtype": "Link", "options": "Lead"},
    {"fieldname": "default_bank_account", "fieldtype": "Link", "options": "Bank Account"},
    {"fieldname": "loyalty_program", "fieldtype": "Link", "options": "Loyalty Program"},
    {"fieldname": "customer_primary_contact", "fieldtype": "Link", "options": "Contact"},
    {"fieldname": "accounts", "fieldtype": "Table", "options": "Party Account"},
    {"fieldname": "sales_team", "fieldtype": "Table", "options": "Sales Team"},
)

CONTACT_FIELDS = (
    {"fieldname": "first_name", "fieldtype": "Data", "reqd": 1, "label": "First Name"},
    {"fieldname": "status", "fieldtype": "Select", "default": "Passive"},
    {"fieldname": "is_primary_contact", "fieldtype": "Check", "default": "0"},
    {"fieldname": "email_id", "fieldtype": "Data"},
    {"fieldname": "mobile_no", "fieldtype": "Data"},
    {"fieldname": "links", "fieldtype": "Table", "options": "Dynamic Link"},
)


class Document(object):
    """Insert path from frappe/model/document.py Document.insert.

    check_permission runs before defaults, validation, and db_insert.
    ignore_permissions makes has_permission return True without a role grant.
    """

    def __init__(self, data):
        self.flags = Flags()
        self.doctype = data.get("doctype")
        self.name = data.get("name")
        self._data = dict(data)
        self._last_permission_check = None
        self.owner = data.get("owner")
        self.docstatus = 0
        for field in self.meta.fields:
            if field.fieldname not in self._data:
                self._data[field.fieldname] = None

    @property
    def meta(self):
        return runtime.metas[self.doctype]

    def get(self, key, default=None):
        if key is None:
            return dict(self._data)
        value = self._data.get(key, default)
        if value is None and any(field.fieldname == key and field.fieldtype in ("Table", "Table MultiSelect") for field in self.meta.fields):
            self._data[key] = []
            value = self._data[key]
        return value

    def set(self, key, value):
        self._data[key] = value

    def __getattr__(self, key):
        if key.startswith("_") or key in ("flags", "doctype", "meta"):
            raise AttributeError(key)
        try:
            data = object.__getattribute__(self, "_data")
        except AttributeError:
            raise AttributeError(key)
        if key in data:
            return data[key]
        raise AttributeError(key)

    def update(self, values):
        for key, value in values.items():
            self.set(key, value)

    def has_permission(self, permtype="read", verbose=False):
        # document.py Document.has_permission: a bypass returns True
        # before frappe.has_permission consults role permissions.
        if self.flags.ignore_permissions:
            return True
        return runtime.has_permission(self.doctype, permtype, self)

    def check_permission(self, permtype="read", permlevel=None):
        bypassed = bool(self.flags.ignore_permissions)
        granted = bool(self.has_permission(permtype))
        snapshot = {"doctype": self.doctype}
        for field in CALLER_FIELDS:
            snapshot[field] = self.get(field)
        event = {
            "doc_id": id(self),
            "doctype": self.doctype,
            "ptype": permtype,
            "bypassed": bypassed,
            "granted": granted,
            "snapshot": snapshot,
        }
        runtime.events.append(("check", event))
        self._last_permission_check = event
        if not granted:
            raise runtime.PermissionError

    def _set_defaults(self):
        # create_new.set_user_and_static_default_values: user/global default,
        # then the DocField default. Link defaults are kept only when the
        # target exists.
        defaults = dict(runtime.defaults)
        for field in self.meta.fields:
            if self.get(field.fieldname) not in (None, ""):
                continue
            user_default = defaults.get(field.fieldname)
            if user_default:
                if field.fieldtype != "Link" or runtime.db.exists(field.options, user_default):
                    self.set(field.fieldname, user_default)
                continue
            if field.default and not str(field.default).startswith(":"):
                self.set(field.fieldname, field.default)

    def _validate_links(self):
        if self.flags.ignore_links:
            return
        for field in self.meta.get_link_fields():
            value = self.get(field.fieldname)
            if value and field.options and not runtime.db.exists(field.options, value):
                raise runtime.LinkValidationError(field.fieldname)

    def _validate_mandatory(self):
        if self.flags.ignore_mandatory:
            return
        missing = []
        for field in self.meta.fields:
            if not field.reqd:
                continue
            value = self.get(field.fieldname)
            if value in (None, []) or not str(value).strip():
                missing.append(field.fieldname)
        if missing:
            raise runtime.MandatoryError(missing)

    def set_new_name(self):
        if self.name:
            return
        if self.doctype == "Customer" and runtime.defaults.get("cust_master_name") == "Customer Name":
            # Customer.autoname / get_customer_name when Selling Settings
            # names customers by Customer Name.
            self.name = self.get("customer_name")
        elif self.doctype == "Contact":
            self.name = self.get("first_name")
        else:
            self.name = self.doctype + "-0001"
        self._data["name"] = self.name

    def run_method(self, method):
        if self.doctype == "Customer":
            hook = CUSTOMER_HOOKS.get(method)
            if hook:
                hook(self)

    def insert(self, ignore_permissions=None, ignore_links=None, ignore_if_duplicate=False,
               ignore_mandatory=None, set_name=None, set_child_names=True):
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        if ignore_links is not None:
            self.flags.ignore_links = ignore_links
        if ignore_mandatory is not None:
            self.flags.ignore_mandatory = ignore_mandatory

        self.set("__islocal", True)
        self.check_permission("create")
        self._set_defaults()
        self.owner = self.owner or runtime.session.user
        self._action = "save"
        self._validate_links()
        self.set_new_name()
        self.run_method("validate")
        self._validate_mandatory()
        self.db_insert()
        self.run_method("after_insert")
        self.run_method("on_update")
        if hasattr(self, "__islocal"):
            self._data.pop("__islocal", None)
        return self

    def db_insert(self):
        row = {"doctype": self.doctype, "name": self.name, "owner": self.owner}
        for field in self.meta.fields:
            if field.fieldtype in ("Table", "Table MultiSelect"):
                continue
            row[field.fieldname] = self.get(field.fieldname)
        row["_doc_id"] = id(self)
        row["_permission_check"] = self._last_permission_check
        runtime.db.insert_row(row)
        runtime.events.append(("write", row))

    def as_dict(self):
        data = dict(self._data)
        data["doctype"] = self.doctype
        data["name"] = self.name
        return data


def customer_validate(doc):
    # Customer.validate -> validate_party_accounts returns immediately when
    # the accounts child table is empty. set_loyalty_program returns when no
    # loyalty program is configured. The other checks in that method do not
    # apply to a new customer that has no bank, lead, or sales team.
    accounts = doc.get("accounts") or []
    if accounts:
        raise AssertionError("this payload has no party accounts")


def customer_on_update(doc):
    # Customer.on_update -> create_primary_contact -> make_contact.
    # make_contact calls contact.insert() with no ignore_permissions flag.
    if runtime.db.exists("Customer Group", doc.name):
        raise runtime.NameError_("customer group name clash")
    if not doc.get("customer_primary_contact") and not doc.get("lead_name"):
        if doc.get("mobile_no") or doc.get("email_id"):
            contact = runtime.get_doc({
                "doctype": "Contact",
                "first_name": doc.get("name"),
                "is_primary_contact": 1,
            })
            contact.insert()
            doc.set("customer_primary_contact", contact.name)
            runtime.db.set_value("Customer", doc.name, "customer_primary_contact", contact.name)


CUSTOMER_HOOKS = {
    "validate": customer_validate,
    "on_update": customer_on_update,
}


class Session(object):
    def __init__(self):
        self.user = "Guest"


class Runtime(object):
    def __init__(self):
        self.db = Database()
        self.session = Session()
        self.flags = Flags()
        self.events = []
        self.whitelisted = []
        self.guest_methods = []
        self.defaults = dict(SITE_DEFAULTS)
        self.users = {}
        self.PermissionError = PermissionError
        self.MandatoryError = MandatoryError
        self.LinkValidationError = LinkValidationError
        self.NameError = NameError_
        self.metas = {
            "Customer": Meta("Customer", CUSTOMER_FIELDS, CUSTOMER_PERMISSIONS),
            "Contact": Meta("Contact", CONTACT_FIELDS, CONTACT_PERMISSIONS),
        }
        self._install_site_records()

    def _install_site_records(self):
        # install_fixtures creates these roots before Selling Settings
        # points the global defaults at them.
        self.db.committed.append({"doctype": "Customer Group", "name": "All Customer Groups"})
        self.db.committed.append({"doctype": "Territory", "name": "All Territories"})

    def reset_request(self):
        self.db.begin()
        self.events = []

    def add_user(self, user, roles):
        self.users[user] = list(roles)

    def get_roles(self, user=None):
        user = user or self.session.user
        if user == "Guest":
            return ["Guest"]
        if user == "Administrator":
            return ["Administrator", "All", "Guest"]
        # permissions.get_roles appends All and Guest for every non-guest user.
        return list(self.users.get(user, [])) + ["All", "Guest"]

    def role_permissions(self, doctype, user):
        roles = set(self.get_roles(user))
        granted = {right: 0 for right in RIGHTS}
        meta = self.metas.get(doctype)
        if not meta:
            return granted
        for row in meta.permissions:
            if row.get("role") in roles and int(row.get("permlevel") or 0) == 0:
                for right in RIGHTS:
                    if row.get(right):
                        granted[right] = 1
        return granted

    def has_permission(self, doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
        # frappe.has_permission -> frappe.permissions.has_permission.
        # Administrator is allowed. Otherwise the doctype role rows decide.
        # Share cannot grant create. Customer is not a child table.
        if doc is not None and not isinstance(doc, str) and doctype is None:
            doctype = doc.doctype
        user = user or self.session.user
        if user == "Administrator":
            allowed = True
        else:
            allowed = bool(self.role_permissions(doctype, user).get(ptype))
        if throw and not allowed:
            raise self.PermissionError
        return allowed

    def get_doc(self, data):
        if isinstance(data, Document):
            return data
        return Document(data)

    def whitelist(self, allow_guest=False, xss_safe=False, methods=None):
        # frappe.whitelist records the function and does not check a doctype permission.
        def inner(fn):
            self.whitelisted.append(fn)
            if allow_guest:
                self.guest_methods.append(fn)
            return fn
        return inner

    def call(self, fn, **kwargs):
        # frappe.call -> get_newargs keeps only real parameters and drops
        # ignore_permissions and flags supplied by the request.
        try:
            argspec = inspect.getfullargspec(fn)
            fnargs = argspec.args
            varkw = argspec.varkw
        except TypeError:
            fnargs = []
            varkw = None
        newargs = {}
        for key, value in kwargs.items():
            if key in fnargs or varkw:
                newargs[key] = value
        newargs.pop("ignore_permissions", None)
        newargs.pop("flags", None)
        return fn(**newargs)

    def throw(self, message, exc=None):
        raise exc or self.PermissionError(message)


runtime = Runtime()


def install_stubs():
    frappe = types.ModuleType("frappe")
    frappe.whitelist = runtime.whitelist
    frappe.get_doc = runtime.get_doc
    frappe.has_permission = runtime.has_permission
    frappe.throw = runtime.throw
    frappe.PermissionError = runtime.PermissionError
    frappe.MandatoryError = runtime.MandatoryError
    frappe.LinkValidationError = runtime.LinkValidationError
    frappe.NameError = runtime.NameError
    frappe.session = runtime.session
    frappe.flags = runtime.flags
    frappe.whitelisted = runtime.whitelisted
    frappe.guest_methods = runtime.guest_methods
    frappe.db = runtime.db
    frappe._ = lambda text, *args, **kwargs: text
    frappe.get_roles = runtime.get_roles
    frappe.publish_realtime = lambda *args, **kwargs: None
    frappe.as_unicode = lambda value: value

    model = types.ModuleType("frappe.model")
    document_mod = types.ModuleType("frappe.model.document")
    document_mod.Document = Document
    document_mod.get_doc = runtime.get_doc
    model.document = document_mod

    utils = types.ModuleType("frappe.utils")
    utils.getdate = lambda *args, **kwargs: None
    utils.now_datetime = lambda *args, **kwargs: None
    utils.nowdate = lambda *args, **kwargs: None
    utils.flt = lambda value=0, *args, **kwargs: float(value or 0)
    utils.cint = lambda value=0, *args, **kwargs: int(value or 0)
    utils.get_datetime_str = lambda value=None, *args, **kwargs: ""

    jobs = types.ModuleType("frappe.utils.background_jobs")
    jobs.enqueue = lambda *args, **kwargs: None
    utils.background_jobs = jobs

    defaults = types.ModuleType("frappe.defaults")
    defaults.get_defaults = lambda: dict(runtime.defaults)
    defaults.get_global_default = lambda key: runtime.defaults.get(key)

    frappe.model = model
    frappe.utils = utils
    frappe.defaults = defaults

    erpnext = types.ModuleType("erpnext")
    accounts = types.ModuleType("erpnext.accounts")
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *args, **kwargs: None
    stock = types.ModuleType("erpnext.stock")
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *args, **kwargs: None
    accounts.party = party
    stock.get_item_details = item_details
    erpnext.accounts = accounts
    erpnext.stock = stock

    sys.modules["frappe"] = frappe
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document_mod
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.utils.background_jobs"] = jobs
    sys.modules["frappe.defaults"] = defaults
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.accounts"] = accounts
    sys.modules["erpnext.accounts.party"] = party
    sys.modules["erpnext.stock"] = stock
    sys.modules["erpnext.stock.get_item_details"] = item_details
    return frappe


install_stubs()

from posawesome.posawesome.api.posapp import create_customer  # noqa: E402


def dispatch(method, form):
    """POST /api/method/<dotted.path> for a logged-in session.

    frappe/api.py handle() routes call=="method" to frappe.handler.handle.
    handler.is_whitelisted allows any non-Guest user when the function was
    decorated with @frappe.whitelist() and allow_guest is false. It does not
    consult DocPerm. frappe/app.py commits the request transaction only when
    the call returns, and rolls it back when the call raises.
    """
    runtime.reset_request()
    payload = dict(form)
    payload["cmd"] = "posawesome.posawesome.api.posapp.create_customer"
    rollback = True
    try:
        if runtime.session.user == "Guest":
            if method not in runtime.guest_methods:
                raise runtime.PermissionError
        elif method not in runtime.whitelisted:
            raise runtime.PermissionError
        result = runtime.call(method, **payload)
    except Exception:
        raise
    else:
        if runtime.db.attempted:
            runtime.db.commit()
            rollback = False
        return result
    finally:
        if rollback:
            runtime.db.rollback()


def login(user, roles):
    runtime.add_user(user, roles)
    runtime.session.user = user


@pytest.fixture(autouse=True)
def clean_site():
    # Each case starts from the same post-setup site. Customer and Contact
    # rows created by an earlier case are not part of that site.
    runtime.db.committed = [
        row for row in runtime.db.committed
        if row.get("doctype") in ("Customer Group", "Territory")
    ]
    runtime.db.pending = []
    runtime.db.attempted = []
    runtime.events = []
    runtime.session.user = "Guest"


def assert_no_customer_write():
    assert runtime.db.attempted_customers() == []
    assert runtime.db.customers() == []


def assert_same_document_authorized(result, form):
    assert result is not None
    check = result._last_permission_check
    assert check is not None
    assert check["bypassed"] is False
    assert check["granted"] is True
    assert check["doctype"] == "Customer"
    assert check["ptype"] == "create"
    assert check["doc_id"] == id(result)
    for field in CALLER_FIELDS:
        assert check["snapshot"][field] == form[field]
    writes = [event for kind, event in runtime.events if kind == "write" and event.get("doctype") == "Customer"]
    assert len(writes) == 1
    assert writes[0]["_doc_id"] == id(result)
    assert writes[0]["_permission_check"] is check
    stored = runtime.db.customers()
    assert len(stored) == 1
    for field in CALLER_FIELDS:
        assert stored[0][field] == form[field]
        assert writes[0][field] == form[field]
    assert stored[0]["customer_group"] == "All Customer Groups"
    assert stored[0]["territory"] == "All Territories"
    assert stored[0]["name"] == form["customer_name"]


FULL_CUSTOMER = {
    "customer_name": "Walk In Buyer",
    "tax_id": "TAX-100",
    "mobile_no": "5550100",
    "email_id": "buyer@example.com",
}

NAME_ONLY_CUSTOMER = {
    "customer_name": "Counter Buyer",
    "tax_id": "TAX-200",
    "mobile_no": "",
    "email_id": "",
}


def test_accounts_user_cannot_create_customer_with_contact_details():
    # Accounts User has Contact create and Customer read, not Customer create.
    # Contact creation in on_update therefore succeeds, and the request commits.
    login("accounts.user@example.com", ["Accounts User"])
    with pytest.raises(runtime.PermissionError):
        dispatch(create_customer, FULL_CUSTOMER)
    assert_no_customer_write()


def test_purchase_user_cannot_create_customer_with_contact_details():
    # Purchase User is not on Customer permissions at all, and can create Contact.
    login("purchase.user@example.com", ["Purchase User"])
    with pytest.raises(runtime.PermissionError):
        dispatch(create_customer, FULL_CUSTOMER)
    assert_no_customer_write()


def test_stock_user_cannot_create_customer_without_contact_details():
    # Stock User has Customer read and no Contact create. Empty mobile and
    # email skip make_contact, so nothing later rolls the customer back.
    login("stock.user@example.com", ["Stock User"])
    with pytest.raises(runtime.PermissionError):
        dispatch(create_customer, NAME_ONLY_CUSTOMER)
    assert_no_customer_write()


def test_stock_user_contact_details_do_not_insert_customer_before_refusal():
    # Non-empty mobile and email reach make_contact, which inserts Contact
    # under the caller's own Contact permission. The Customer row must not
    # be written before that, or before the Customer create check.
    login("stock.user@example.com", ["Stock User"])
    with pytest.raises(runtime.PermissionError):
        dispatch(create_customer, FULL_CUSTOMER)
    assert_no_customer_write()


def test_sales_user_inserts_only_the_customer_that_was_authorized():
    login("sales.user@example.com", ["Sales User"])
    result = dispatch(create_customer, FULL_CUSTOMER)
    assert_same_document_authorized(result, FULL_CUSTOMER)


def test_guest_cannot_call_whitelisted_customer_create():
    runtime.session.user = "Guest"
    with pytest.raises(runtime.PermissionError):
        dispatch(create_customer, FULL_CUSTOMER)
    assert_no_customer_write()
