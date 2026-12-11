# -*- coding: utf-8 -*-
"""Authorization tests for set_customer_info.

These tests call the real whitelisted method
``posawesome.posawesome.api.posapp.set_customer_info`` through the same
steps Frappe uses for ``/api/method/<dotted.path>``: resolve the command,
reject guests, call the function with the form arguments, and commit only
when the call returns.

The in-memory Frappe stand-in follows the v13 code this app declares support
for (frappe ae360132bced0827fdde13db1a7af37cda9ba177, erpnext
48b0f0da96d7ed70bbbd03299fa768c9b483ff0f, 2021-03-07) and the matching v12
permission split (frappe 57e3c88940544fd60866810387d768d716aed88c, erpnext
3aede7da61e6a7073c32affeaf90509495012c9f):

* ``@frappe.whitelist()`` is callable by any logged-in user and not by Guest
  (frappe/handler.py is_whitelisted).
* ``frappe.db.set_value`` updates the named row and does not check permissions
  (frappe/database/database.py Database.set_value).
* ``Document.save`` checks write permission, then link validation, then writes
  the loaded document (frappe/model/document.py Document._save and
  frappe/model/base_document.py BaseDocument.get_invalid_links).
* ``frappe.set_value`` loads the document and calls ``save``
  (frappe/client.py set_value).
* A raised error rolls the request back; a normal return commits
  (frappe/app.py application / after_request).

Role permissions are the permlevel-0 rows from Customer
(erpnext/selling/doctype/customer/customer.json) and Contact
(frappe/contacts/doctype/contact/contact.json). Purchase User, Sales Manager,
and Accounts User can create and write Contact and cannot write Customer.
Sales User can write Customer unless a User Permission excludes that customer
(frappe/permissions.py has_permission / has_user_permission). Contact's link
fields do not include Customer, so a Customer user permission does not block
saving the contact.

Run from the repository root:

    PYTHONPATH=. python -m unittest tests.test_set_customer_info_authorization

The denial tests fail while the direct writes are still present.
"""

from __future__ import unicode_literals

import copy
import importlib
import inspect
import sys
import types
import unittest


METHOD = "posawesome.posawesome.api.posapp.set_customer_info"

# permlevel 0 permissions copied from the DocType JSON cited above.
CUSTOMER_PERMS = [
    {"role": "Sales User", "read": 1, "write": 1, "create": 1},
    {"role": "Sales Manager", "read": 1, "write": 0, "create": 0},
    {"role": "Sales Master Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Stock User", "read": 1, "write": 0, "create": 0},
    {"role": "Stock Manager", "read": 1, "write": 0, "create": 0},
    {"role": "Accounts User", "read": 1, "write": 0, "create": 0},
    {"role": "Accounts Manager", "read": 1, "write": 0, "create": 0},
]
CONTACT_PERMS = [
    {"role": "System Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Sales Master Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Purchase Master Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Sales Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Purchase Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Maintenance Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Accounts Manager", "read": 1, "write": 1, "create": 1},
    {"role": "Sales User", "read": 1, "write": 1, "create": 1},
    {"role": "Purchase User", "read": 1, "write": 1, "create": 1},
    {"role": "Maintenance User", "read": 1, "write": 1, "create": 1},
    {"role": "Accounts User", "read": 1, "write": 1, "create": 1},
]
DOCTYPE_PERMS = {
    "Customer": CUSTOMER_PERMS,
    "Contact": CONTACT_PERMS,
}

# Link and table fields that set_customer_info and Document.save touch.
META = {
    "Customer": {
        "links": [
            {"fieldname": "loyalty_program", "fieldtype": "Link", "options": "Loyalty Program", "label": "Loyalty Program"},
            {"fieldname": "customer_primary_contact", "fieldtype": "Link", "options": "Contact", "label": "Customer Primary Contact"},
            {"fieldname": "customer_primary_address", "fieldtype": "Link", "options": "Address", "label": "Customer Primary Address"},
        ],
        "tables": [],
    },
    "Contact": {
        "links": [
            {"fieldname": "user", "fieldtype": "Link", "options": "User", "label": "User Id"},
            {"fieldname": "address", "fieldtype": "Link", "options": "Address", "label": "Address"},
            {"fieldname": "salutation", "fieldtype": "Link", "options": "Salutation", "label": "Salutation"},
            {"fieldname": "gender", "fieldtype": "Link", "options": "Gender", "label": "Gender"},
        ],
        "tables": [
            {"fieldname": "links", "options": "Dynamic Link"},
            {"fieldname": "email_ids", "options": "Contact Email"},
            {"fieldname": "phone_nos", "options": "Contact Phone"},
        ],
    },
    "Dynamic Link": {
        "links": [
            {"fieldname": "link_doctype", "fieldtype": "Link", "options": "DocType", "label": "Link Document Type"},
            {"fieldname": "link_name", "fieldtype": "Dynamic Link", "options": "link_doctype", "label": "Link Name"},
        ],
        "tables": [],
    },
    "Contact Email": {"links": [], "tables": []},
    "Contact Phone": {"links": [], "tables": []},
    "Loyalty Program": {"links": [], "tables": []},
    "DocType": {"links": [], "tables": []},
}


class _dict(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


class ValidationError(Exception):
    pass


class PermissionError(ValidationError):
    pass


class LinkValidationError(ValidationError):
    pass


class DoesNotExistError(ValidationError):
    pass


class Row(object):
    def __init__(self, row_id, fields):
        self.id = row_id
        self.fields = fields


class MemoryDB(object):
    """Transaction around an in-memory table.

    set_value matches Database.set_value: it updates the row currently stored
    under that name and does not consult permissions. commit and rollback match
    the request boundary in frappe/app.py.
    """

    def __init__(self):
        self.by_name = {}
        self.by_id = {}
        self._next_id = 1
        self.transaction_writes = 0
        self._snapshot = None
        self.value_cache = {}

    def begin(self):
        self._snapshot = self._dump()
        self.transaction_writes = 0

    def commit(self):
        self._snapshot = self._dump()
        self.transaction_writes = 0

    def rollback(self):
        if self._snapshot is not None:
            self._load(self._snapshot)
        self.transaction_writes = 0

    def _dump(self):
        return {
            "by_name": copy.deepcopy(self.by_name),
            "by_id": copy.deepcopy(self.by_id),
            "next_id": self._next_id,
        }

    def _load(self, snapshot):
        self.by_name = snapshot["by_name"]
        self.by_id = snapshot["by_id"]
        self._next_id = snapshot["next_id"]

    def insert(self, doctype, fields):
        row_id = self._next_id
        self._next_id += 1
        fields = dict(fields)
        fields["doctype"] = doctype
        row = Row(row_id, fields)
        self.by_name.setdefault(doctype, {})[fields["name"]] = row
        self.by_id[row_id] = row
        self.transaction_writes += 1
        return row

    def set_value(self, dt, dn, field, val=None, modified=None, modified_by=None,
                  update_modified=True, debug=False, for_update=True):
        # No permission check. The row is whoever currently has this name.
        row = self.by_name[dt][dn]
        if isinstance(field, dict):
            row.fields.update(field)
        else:
            row.fields[field] = val
        self.transaction_writes += 1
        return row

    def swap_name_index(self, doctype, name_a, name_b):
        """Point each name at the other row. The loaded row objects stay put."""
        table = self.by_name[doctype]
        row_a = table[name_a]
        row_b = table[name_b]
        table[name_a] = row_b
        table[name_b] = row_a

    def get_value(self, doctype, filters, fieldname="name", as_dict=False, **kwargs):
        rows = self._match(doctype, filters)
        if not rows:
            return None
        row = rows[0]
        if isinstance(fieldname, (list, tuple)):
            data = _dict((field, row.fields.get(field)) for field in fieldname)
            return data if as_dict else tuple(data[field] for field in fieldname)
        if as_dict:
            return _dict({fieldname: row.fields.get(fieldname)})
        return row.fields.get(fieldname)

    def exists(self, doctype, name_or_filters):
        if doctype == "Contact Email":
            return self._child_exists("email_ids", "email_id", name_or_filters)
        if doctype == "Contact Phone":
            return self._child_exists("phone_nos", "phone", name_or_filters)
        return bool(self._match(doctype, name_or_filters))

    def _child_exists(self, table_field, value_field, filters):
        if not isinstance(filters, dict):
            return False
        parent = filters.get("parent")
        expected = filters.get(value_field)
        for row in self.by_name.get("Contact", {}).values():
            if parent and row.fields.get("name") != parent:
                continue
            for child in row.fields.get(table_field) or []:
                child_fields = child.fields if isinstance(child, Row) else child
                if child_fields.get(value_field) == expected:
                    return True
        return False

    def _match(self, doctype, filters):
        table = self.by_name.get(doctype, {})
        if isinstance(filters, str):
            row = table.get(filters)
            return [row] if row else []
        if isinstance(filters, dict):
            matched = []
            for row in table.values():
                if all(row.fields.get(key) == value for key, value in filters.items()):
                    matched.append(row)
            return matched
        return []

    def id_of(self, doctype, name):
        return self.by_name[doctype][name].id

    def field_by_id(self, row_id, fieldname):
        return self.by_id[row_id].fields.get(fieldname)


def _role_permissions(doctype, roles):
    perms = {ptype: 0 for ptype in ("read", "write", "create", "delete")}
    for perm in DOCTYPE_PERMS.get(doctype, []):
        if perm["role"] in roles:
            for ptype in perms:
                if perm.get(ptype):
                    perms[ptype] = 1
    return perms


def _user_permissions_allow(doc, user):
    """frappe.permissions.has_user_permission for the rules these tests set.

    No rules means allow. A rule on the document's own DocType must name that
    document. Link fields are checked only when their options are a DocType the
    user is restricted to. Dynamic Link is not a Link field, so a Contact link
    to Customer does not apply a Customer user permission.
    """
    rules = frappe.user_permissions.get(user) or []
    if not rules:
        return True
    grouped = {}
    for rule in rules:
        grouped.setdefault(rule["doctype"], []).append(rule)

    doctype = doc.get("doctype")
    if doctype in grouped:
        allowed = [
            rule["doc"] for rule in grouped[doctype]
            if not rule.get("applicable_for") or rule.get("applicable_for") == doctype
        ]
        if allowed and doc.get("name") not in allowed:
            return False

    meta = META.get(doctype, {"links": [], "tables": []})
    for field in meta["links"]:
        if field["fieldtype"] != "Link":
            continue
        if field["options"] not in grouped:
            continue
        value = doc.get(field["fieldname"])
        if not value:
            continue
        allowed = [rule["doc"] for rule in grouped[field["options"]]]
        if allowed and value not in allowed:
            return False
    return True


def _validate_links(doc):
    """BaseDocument.get_invalid_links for the fields this request writes.

    A Link value must be the name of an existing target document. A missing
    target raises LinkValidationError, which is what Document._save does.
    """
    if doc.flags.get("ignore_links"):
        return
    doctype = doc.get("doctype")
    meta = META.get(doctype, {"links": [], "tables": []})
    for field in meta["links"]:
        value = doc.get(field["fieldname"])
        if not value:
            continue
        if field["fieldtype"] == "Link":
            target = field["options"]
        else:
            target = doc.get(field["options"])
            if not target:
                frappe.throw(
                    "{0} must be set first".format(field["options"]),
                    frappe.ValidationError,
                )
        if not frappe.db.get_value(target, value, "name"):
            frappe.throw(
                "Could not find {0}: {1}".format(field["label"], value),
                frappe.LinkValidationError,
            )
    for table in meta["tables"]:
        for child in doc.get(table["fieldname"]) or []:
            child_fields = child.fields if isinstance(child, Row) else child
            if not isinstance(child_fields, dict):
                continue
            child_fields = dict(child_fields)
            child_fields.setdefault("doctype", table["options"])
            child_doc = Document(Row(None, child_fields))
            _validate_links(child_doc)


class Document(object):
    """The document operations set_customer_info and a permission-checked fix use."""

    def __init__(self, row, is_new=False):
        object.__setattr__(self, "_row", row)
        object.__setattr__(self, "flags", _dict())
        object.__setattr__(self, "_is_new", is_new)

    def __getattr__(self, key):
        try:
            return self._row.fields[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        if key in ("_row", "flags", "_is_new"):
            object.__setattr__(self, key, value)
        else:
            self._row.fields[key] = value

    def get(self, key, default=None):
        return self._row.fields.get(key, default)

    def set(self, key, value, as_value=False):
        if isinstance(value, list) and not as_value:
            self._row.fields[key] = []
            for item in value:
                self.append(key, item)
        else:
            self._row.fields[key] = value

    def append(self, key, value=None):
        if value is None:
            value = {}
        value = dict(value)
        value.setdefault("doctype", {
            "links": "Dynamic Link",
            "email_ids": "Contact Email",
            "phone_nos": "Contact Phone",
        }.get(key, key))
        self._row.fields.setdefault(key, []).append(value)
        return value

    def update(self, values):
        for key, value in values.items():
            setattr(self, key, value)
        return self

    def as_dict(self):
        return dict(self._row.fields)

    def get_all_children(self):
        children = []
        for table in META.get(self.doctype, {}).get("tables", []):
            children.extend(self.get(table["fieldname"]) or [])
        return children

    def has_permission(self, permtype="read", verbose=False):
        if self.flags.get("ignore_permissions"):
            return True
        return frappe.has_permission(self.doctype, permtype, self)

    def check_permission(self, permtype="read", permlevel=None):
        if not self.has_permission(permtype):
            frappe.throw(
                "Insufficient Permission for {0}".format(self.doctype),
                frappe.PermissionError,
            )

    def _remember_saved(self):
        self._is_new = False
        self._row.fields["__islocal"] = 0
        frappe.db.transaction_writes += 1

    def insert(self, ignore_permissions=None, ignore_links=None, ignore_if_duplicate=False,
               ignore_mandatory=None, set_name=None, set_child_names=True):
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        if ignore_links is not None:
            self.flags.ignore_links = ignore_links
        if ignore_mandatory is not None:
            self.flags.ignore_mandatory = ignore_mandatory
        self.check_permission("create")
        _validate_links(self)
        if not self.get("name"):
            self.name = "{0}-{1}".format(self.doctype.upper().replace(" ", "-"), frappe.db._next_id)
        frappe.db.insert(self.doctype, self._row.fields)
        # insert() stored a copy of the fields. Keep this document on that row.
        stored = frappe.db.by_name[self.doctype][self.name]
        object.__setattr__(self, "_row", stored)
        self._remember_saved()
        return self

    def save(self, *args, **kwargs):
        ignore_permissions = kwargs.get("ignore_permissions")
        if ignore_permissions is not None:
            self.flags.ignore_permissions = ignore_permissions
        if self._is_new or not self.get("name"):
            return self.insert()
        # Permission is checked on this object. The following write updates this
        # object, not whatever row currently has its name.
        self.check_permission("write")
        _validate_links(self)
        self._remember_saved()
        return self

    def add_email(self, email_id, is_primary=0, autosave=False):
        # frappe.contacts.doctype.contact.contact.Contact.add_email
        if not frappe.db.exists("Contact Email", {"email_id": email_id, "parent": self.name}):
            self.append("email_ids", {"email_id": email_id, "is_primary": is_primary})
            if autosave:
                self.save(ignore_permissions=True)

    def add_phone(self, phone, is_primary_phone=0, is_primary_mobile_no=0, autosave=False):
        # frappe.contacts.doctype.contact.contact.Contact.add_phone
        if not frappe.db.exists("Contact Phone", {"phone": phone, "parent": self.name}):
            self.append("phone_nos", {
                "phone": phone,
                "is_primary_phone": is_primary_phone,
                "is_primary_mobile_no": is_primary_mobile_no,
            })
            if autosave:
                self.save(ignore_permissions=True)


def _has_permission(doctype, ptype="read", doc=None, verbose=False, user=None, raise_exception=True):
    if not user:
        user = frappe.session.user
    if hasattr(doctype, "doctype"):
        doc = doctype
        doctype = doc.doctype
    if user == "Administrator":
        return True
    if isinstance(doc, str):
        doc = frappe.get_doc(doctype, doc)
    if doc is not None:
        role_perm = _role_permissions(doc.get("doctype"), frappe.get_roles(user)).get(ptype)
        if role_perm and not _user_permissions_allow(doc, user):
            role_perm = 0
        result = bool(role_perm)
    else:
        result = bool(_role_permissions(doctype, frappe.get_roles(user)).get(ptype))

    # A successful Customer write check authorizes that loaded row. If the test
    # asked for it, the name is then pointed at a different row so a later
    # lookup by the same name is not the customer that was authorized.
    if (result and doc is not None and doc.get("doctype") == "Customer" and ptype == "write"
            and frappe.flags.get("swap_customer_on_write_check")
            and not frappe.flags.get("did_customer_name_swap")):
        frappe.db.swap_name_index("Customer", doc.get("name"), frappe.flags.swap_customer_with)
        frappe.flags.did_customer_name_swap = True
    return result


def _get_doc(*args, **kwargs):
    if args and isinstance(args[0], Document):
        return args[0]
    if args and isinstance(args[0], dict):
        kwargs = args[0]
    if args and isinstance(args[0], str) and len(args) > 1 and not isinstance(args[1], dict):
        doctype, name = args[0], args[1]
        try:
            row = frappe.db.by_name[doctype][name]
        except KeyError:
            frappe.throw("{0} {1} not found".format(doctype, name), frappe.DoesNotExistError)
        return Document(row)
    if kwargs:
        doctype = kwargs.get("doctype")
        fields = dict(kwargs)
        fields["__islocal"] = 1
        return Document(Row(None, fields), is_new=True)
    raise ValueError("Unsupported get_doc arguments")


def _new_doc(doctype, parent_doc=None, parentfield=None, as_dict=False):
    return Document(Row(None, {
        "doctype": doctype,
        "name": None,
        "__islocal": 1,
        "links": [],
        "email_ids": [],
        "phone_nos": [],
    }), is_new=True)


def _set_value(doctype, docname, fieldname, value=None):
    """frappe.client.set_value: load, update, save. save checks permission."""
    if not value:
        values = {fieldname: ""}
    else:
        values = {fieldname: value}
    parent = frappe.db.get_value(doctype, docname, ["parenttype", "parent"], as_dict=True)
    if parent and parent.parent and parent.parenttype:
        doc = frappe.get_doc(parent.parenttype, parent.parent)
        doc.update(values)
    else:
        doc = frappe.get_doc(doctype, docname)
        doc.update(values)
    doc.save()
    return doc.as_dict()


def _get_newargs(fn, kwargs):
    try:
        spec = inspect.getfullargspec(fn)
        fnargs = spec.args
        varkw = spec.varkw
    except TypeError:
        fnargs = []
        varkw = None
    newargs = {}
    for key in kwargs:
        if key in fnargs or varkw:
            newargs[key] = kwargs[key]
    newargs.pop("ignore_permissions", None)
    newargs.pop("flags", None)
    return newargs


def _call(fn, *args, **kwargs):
    if isinstance(fn, str):
        fn = frappe.get_attr(fn)
    return fn(*args, **_get_newargs(fn, kwargs))


def _get_attr(cmd):
    module_name, func_name = cmd.rsplit(".", 1)
    module = importlib.import_module(module_name)
    return getattr(module, func_name)


def _is_whitelisted(method):
    # frappe/handler.py is_whitelisted
    if frappe.session.user == "Guest":
        if method not in frappe.guest_methods:
            frappe.throw("Not permitted", frappe.PermissionError)
    elif method not in frappe.whitelisted:
        frappe.throw("Not permitted", frappe.PermissionError)


def _is_valid_http_method(method):
    http_method = frappe.local.request.method
    if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
        frappe.throw("Not permitted", frappe.PermissionError)


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def inner(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
        return fn

    return inner


def _throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
    raise exc(msg)


def _install_modules():
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.whitelist = _whitelist
    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.xss_safe_methods = []
    frappe_mod.allowed_http_methods_for_whitelisted_func = {}
    frappe_mod.ValidationError = ValidationError
    frappe_mod.PermissionError = PermissionError
    frappe_mod.LinkValidationError = LinkValidationError
    frappe_mod.DoesNotExistError = DoesNotExistError
    frappe_mod._ = lambda text, *args, **kwargs: text
    frappe_mod.throw = _throw
    frappe_mod.get_doc = _get_doc
    frappe_mod.new_doc = _new_doc
    frappe_mod.set_value = _set_value
    frappe_mod.has_permission = _has_permission
    frappe_mod.get_attr = _get_attr
    frappe_mod.call = _call
    frappe_mod.get_roles = lambda user=None: list(frappe_mod.user_roles.get(user or frappe_mod.session.user, []))
    frappe_mod.user_roles = {}
    frappe_mod.user_permissions = {}
    frappe_mod.flags = _dict()
    frappe_mod.session = _dict(user="Guest")
    frappe_mod.local = _dict(
        form_dict=_dict(),
        request=_dict(method="POST"),
        document_cache={},
    )
    frappe_mod.db = MemoryDB()
    frappe_mod.cache = lambda: _dict(hget=lambda *a, **k: None, hset=lambda *a, **k: None, hdel=lambda *a, **k: None)
    frappe_mod.get_cached_doc = lambda *args, **kwargs: _get_doc(*args, **kwargs)
    frappe_mod.clear_document_cache = lambda *args, **kwargs: None
    frappe_mod.publish_realtime = lambda *args, **kwargs: None
    frappe_mod.get_hooks = lambda *args, **kwargs: {}

    def get_cached_value(doctype, name, fieldname, as_dict=False):
        doc = frappe_mod.get_cached_doc(doctype, name)
        return doc.get(fieldname)

    frappe_mod.get_cached_value = get_cached_value

    utils = types.ModuleType("frappe.utils")
    utils.getdate = lambda *a, **k: None
    utils.now_datetime = lambda *a, **k: None
    utils.nowdate = lambda *a, **k: None
    utils.flt = lambda value=0, *a, **k: float(value or 0)
    utils.cint = lambda value=0, *a, **k: int(value or 0)
    utils.get_datetime_str = lambda value=None, *a, **k: "" if value is None else str(value)
    utils.sanitize_html = lambda value: value
    jobs = types.ModuleType("frappe.utils.background_jobs")
    jobs.enqueue = lambda *a, **k: None
    utils.background_jobs = jobs

    model = types.ModuleType("frappe.model")
    model_document = types.ModuleType("frappe.model.document")
    model_document.Document = Document
    model_document.get_doc = _get_doc
    model.document = model_document

    client = types.ModuleType("frappe.client")
    client.set_value = _set_value

    permissions = types.ModuleType("frappe.permissions")
    permissions.has_permission = _has_permission

    frappe_mod.utils = utils
    frappe_mod.model = model
    frappe_mod.client = client
    frappe_mod.permissions = permissions

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.utils.background_jobs"] = jobs
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = model_document
    sys.modules["frappe.client"] = client
    sys.modules["frappe.permissions"] = permissions

    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *a, **k: None
    item_details = types.ModuleType("erpnext.stock.get_item_details")
    item_details.get_item_details = lambda *a, **k: None
    accounts = types.ModuleType("erpnext.accounts")
    accounts.party = party
    stock = types.ModuleType("erpnext.stock")
    stock.get_item_details = item_details
    erpnext = types.ModuleType("erpnext")
    erpnext.accounts = accounts
    erpnext.stock = stock
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.accounts"] = accounts
    sys.modules["erpnext.accounts.party"] = party
    sys.modules["erpnext.stock"] = stock
    sys.modules["erpnext.stock.get_item_details"] = item_details
    return frappe_mod


frappe = _install_modules()
posapp = importlib.import_module("posawesome.posawesome.api.posapp")


def execute_request(user, form):
    """handler.execute_cmd plus the commit/rollback in app.application."""
    frappe.session.user = user
    frappe.local.form_dict = _dict(form)
    frappe.local.request.method = "POST"
    frappe.flags.did_customer_name_swap = False
    frappe.db.begin()
    try:
        cmd = form["cmd"]
        for hook in frappe.get_hooks("override_whitelisted_methods", {}).get(cmd, []):
            cmd = hook
            break
        method = frappe.get_attr(cmd)
        _is_whitelisted(method)
        _is_valid_http_method(method)
        result = frappe.call(method, **frappe.local.form_dict)
    except Exception:
        frappe.db.rollback()
        raise
    else:
        if frappe.db.transaction_writes:
            frappe.db.commit()
        return result


class CustomerUpdateAuthorizationTest(unittest.TestCase):
    def setUp(self):
        frappe.db = MemoryDB()
        frappe.user_roles = {}
        frappe.user_permissions = {}
        frappe.flags = _dict()
        frappe.session.user = "Guest"
        self.error = None
        for doctype_name in (
            "Customer", "Contact", "Loyalty Program", "DocType", "User", "Address",
            "Salutation", "Gender",
        ):
            frappe.db.insert("DocType", {"doctype": "DocType", "name": doctype_name})
        for program in ("REAL-PROGRAM", "ATTACK-PROGRAM"):
            frappe.db.insert("Loyalty Program", {"doctype": "Loyalty Program", "name": program})
        # insert() above counted as writes before any request. Start clean.
        frappe.db.transaction_writes = 0
        frappe.db._snapshot = frappe.db._dump()

    def seed_customer(self, name, with_contact=True, loyalty="REAL-PROGRAM",
                      email="customer@example.com", mobile="5550100"):
        contact_name = ""
        if with_contact:
            contact_name = "CONTACT-" + name
            frappe.db.insert("Contact", {
                "doctype": "Contact",
                "name": contact_name,
                "first_name": name,
                "email_id": email,
                "mobile_no": mobile,
                "email_ids": [{
                    "doctype": "Contact Email",
                    "email_id": email,
                    "is_primary": 1,
                    "parent": contact_name,
                }],
                "phone_nos": [{
                    "doctype": "Contact Phone",
                    "phone": mobile,
                    "is_primary_mobile_no": 1,
                    "parent": contact_name,
                }],
                "links": [{
                    "doctype": "Dynamic Link",
                    "link_doctype": "Customer",
                    "link_name": name,
                    "parent": contact_name,
                }],
            })
        frappe.db.insert("Customer", {
            "doctype": "Customer",
            "name": name,
            "customer_name": name,
            "loyalty_program": loyalty,
            "email_id": email if with_contact else "",
            "mobile_no": mobile if with_contact else "",
            "customer_primary_contact": contact_name,
        })
        frappe.db.transaction_writes = 0
        frappe.db._snapshot = frappe.db._dump()
        return contact_name

    def allow(self, user, roles, customer_names=None):
        frappe.user_roles[user] = list(roles)
        if customer_names is not None:
            frappe.user_permissions[user] = [
                {"doctype": "Customer", "doc": customer_name, "applicable_for": None}
                for customer_name in customer_names
            ]

    def update(self, user, fieldname, customer, value):
        self.error = None
        try:
            return execute_request(user, {
                "cmd": METHOD,
                "fieldname": fieldname,
                "customer": customer,
                "value": value,
            })
        except Exception as exc:
            self.error = exc
            return None

    def field(self, doctype, name, fieldname):
        return frappe.db.get_value(doctype, name, fieldname)

    def contact_values(self, contact_name, table, key):
        children = self.field("Contact", contact_name, table) or []
        return [child.get(key) if isinstance(child, dict) else child.fields.get(key) for child in children]

    def assert_customer_unchanged(self, name, loyalty, email, mobile, contact_name):
        self.assertEqual(self.field("Customer", name, "loyalty_program"), loyalty)
        self.assertEqual(self.field("Customer", name, "email_id"), email)
        self.assertEqual(self.field("Customer", name, "mobile_no"), mobile)
        self.assertEqual(self.field("Customer", name, "customer_primary_contact"), contact_name)

    def test_guest_cannot_call_customer_update(self):
        contact = self.seed_customer("TARGET")
        self.update("Guest", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assertIsInstance(self.error, PermissionError)
        self.assert_customer_unchanged("TARGET", "REAL-PROGRAM", "customer@example.com", "5550100", contact)

    def test_purchase_user_cannot_change_loyalty_program(self):
        # Purchase User can write Contact and has no Customer write.
        contact = self.seed_customer("TARGET")
        self.allow("purchase.user@example.com", ["Purchase User"])
        self.update("purchase.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assert_customer_unchanged("TARGET", "REAL-PROGRAM", "customer@example.com", "5550100", contact)
        self.assertEqual(self.contact_values(contact, "email_ids", "email_id"), ["customer@example.com"])

    def test_sales_manager_cannot_replace_customer_email(self):
        # Sales Manager can write Contact and can only read Customer.
        contact = self.seed_customer("TARGET")
        self.allow("sales.manager@example.com", ["Sales Manager"])
        self.update("sales.manager@example.com", "email_id", "TARGET", "attacker@example.com")
        self.assertEqual(self.field("Customer", "TARGET", "email_id"), "customer@example.com")
        self.assertEqual(self.contact_values(contact, "email_ids", "email_id"), ["customer@example.com"])
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "REAL-PROGRAM")

    def test_accounts_user_cannot_replace_customer_mobile(self):
        # Accounts User can write Contact and can only read Customer.
        contact = self.seed_customer("TARGET")
        self.allow("accounts.user@example.com", ["Accounts User"])
        self.update("accounts.user@example.com", "mobile_no", "TARGET", "5550199")
        self.assertEqual(self.field("Customer", "TARGET", "mobile_no"), "5550100")
        self.assertEqual(self.contact_values(contact, "phone_nos", "phone"), ["5550100"])
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "REAL-PROGRAM")

    def test_sales_user_restricted_to_another_customer_cannot_change_target(self):
        # Sales User has Customer write, but a User Permission allows only OTHER.
        self.seed_customer("OTHER", email="other@example.com", mobile="5550101")
        contact = self.seed_customer("TARGET")
        self.allow("sales.user@example.com", ["Sales User"], customer_names=["OTHER"])
        self.update("sales.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assert_customer_unchanged("TARGET", "REAL-PROGRAM", "customer@example.com", "5550100", contact)
        self.assertEqual(self.field("Customer", "OTHER", "loyalty_program"), "REAL-PROGRAM")
        self.update("sales.user@example.com", "email_id", "TARGET", "attacker@example.com")
        self.assertEqual(self.field("Customer", "TARGET", "email_id"), "customer@example.com")
        self.assertEqual(self.contact_values(contact, "email_ids", "email_id"), ["customer@example.com"])
        self.update("sales.user@example.com", "mobile_no", "TARGET", "5550199")
        self.assertEqual(self.field("Customer", "TARGET", "mobile_no"), "5550100")
        self.assertEqual(self.contact_values(contact, "phone_nos", "phone"), ["5550100"])

    def test_user_without_contact_or_customer_write_does_not_keep_a_direct_write(self):
        # Stock User can read Customer and cannot write Contact. The direct write
        # must not remain committed when the contact save is refused.
        contact = self.seed_customer("TARGET")
        self.allow("stock.user@example.com", ["Stock User"])
        self.update("stock.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assert_customer_unchanged("TARGET", "REAL-PROGRAM", "customer@example.com", "5550100", contact)

    def test_no_primary_contact_does_not_let_purchase_user_set_loyalty_or_create_contact(self):
        self.seed_customer("TARGET", with_contact=False, loyalty="REAL-PROGRAM", email="", mobile="")
        before = set(frappe.db.by_name.get("Contact", {}))
        self.allow("purchase.user@example.com", ["Purchase User"])
        self.update("purchase.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "REAL-PROGRAM")
        self.assertEqual(self.field("Customer", "TARGET", "customer_primary_contact"), "")
        self.assertEqual(set(frappe.db.by_name.get("Contact", {})), before)
        self.update("purchase.user@example.com", "email_id", "TARGET", "attacker@example.com")
        self.assertEqual(self.field("Customer", "TARGET", "email_id"), "")
        self.assertEqual(set(frappe.db.by_name.get("Contact", {})), before)
        self.update("purchase.user@example.com", "mobile_no", "TARGET", "5550199")
        self.assertEqual(self.field("Customer", "TARGET", "mobile_no"), "")
        self.assertEqual(set(frappe.db.by_name.get("Contact", {})), before)

    def test_sales_user_can_update_loyalty_email_and_mobile_for_an_allowed_customer(self):
        contact = self.seed_customer("TARGET")
        self.allow("sales.user@example.com", ["Sales User"])
        self.update("sales.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assertIsNone(self.error)
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "ATTACK-PROGRAM")
        self.update("sales.user@example.com", "email_id", "TARGET", "updated@example.com")
        self.assertIsNone(self.error)
        self.assertEqual(self.field("Customer", "TARGET", "email_id"), "updated@example.com")
        self.update("sales.user@example.com", "mobile_no", "TARGET", "5550188")
        self.assertIsNone(self.error)
        self.assertEqual(self.field("Customer", "TARGET", "mobile_no"), "5550188")
        self.assertEqual(self.field("Customer", "TARGET", "customer_primary_contact"), contact)

    def test_sales_user_with_user_permission_can_update_only_that_customer(self):
        self.seed_customer("TARGET")
        self.seed_customer("OTHER", email="other@example.com", mobile="5550101")
        self.allow("sales.user@example.com", ["Sales User"], customer_names=["TARGET"])
        self.update("sales.user@example.com", "loyalty_program", "TARGET", "ATTACK-PROGRAM")
        self.assertIsNone(self.error)
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "ATTACK-PROGRAM")
        self.assertEqual(self.field("Customer", "OTHER", "loyalty_program"), "REAL-PROGRAM")

    def test_authorized_loyalty_program_must_be_an_existing_loyalty_program(self):
        self.seed_customer("TARGET")
        self.allow("sales.user@example.com", ["Sales User"])
        self.update("sales.user@example.com", "loyalty_program", "TARGET", "MISSING-PROGRAM")
        self.assertIsInstance(self.error, LinkValidationError)
        self.assertEqual(self.field("Customer", "TARGET", "loyalty_program"), "REAL-PROGRAM")

    def test_write_updates_the_customer_that_was_authorized(self):
        # After a Customer write check succeeds, the name is pointed at a different
        # row. The update has to stay on the row that was authorized.
        self.seed_customer("TARGET", loyalty="OLD-TARGET")
        self.seed_customer("DECOY", loyalty="OLD-DECOY", email="decoy@example.com", mobile="5550102")
        # REAL-PROGRAM is what we write; seed used other values, so insert the rows
        # already. OLD-* are not links until the write. The authorized value exists.
        target_id = frappe.db.id_of("Customer", "TARGET")
        decoy_id = frappe.db.id_of("Customer", "DECOY")
        self.allow("sales.user@example.com", ["Sales User"])
        frappe.flags.swap_customer_on_write_check = True
        frappe.flags.swap_customer_with = "DECOY"
        self.update("sales.user@example.com", "loyalty_program", "TARGET", "REAL-PROGRAM")
        self.assertIsNone(self.error)
        self.assertEqual(frappe.db.field_by_id(target_id, "loyalty_program"), "REAL-PROGRAM")
        self.assertEqual(frappe.db.field_by_id(decoy_id, "loyalty_program"), "OLD-DECOY")


if __name__ == "__main__":
    unittest.main()
